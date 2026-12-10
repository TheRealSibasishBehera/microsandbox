//! Move a consumed restore closure out of its sandbox, then delete it off the create path.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::sandbox::remove_dir_if_exists;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Holds only consumed closures. Nothing reads an entry once it has been moved here.
const GARBAGE_DIRECTORY: &str = ".msb-restore-gc";

/// Set once this process has swept closures that an earlier exit left behind.
static SWEPT: AtomicBool = AtomicBool::new(false);

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Take `closure` out of its sandbox directory before returning; delete its files later.
///
/// The garbage directory sits beside every sandbox, so the move is a same-filesystem rename.
/// If the rename fails, the closure is removed in place before this returns. An error means
/// the closure may still be inside the sandbox directory.
pub(super) async fn discard(sandboxes_dir: &Path, closure: &Path) -> MicrosandboxResult<()> {
    let garbage = sandboxes_dir.join(GARBAGE_DIRECTORY);
    let retired = {
        let garbage = garbage.clone();
        let closure = closure.to_path_buf();
        tokio::task::spawn_blocking(move || retire_or_remove(&garbage, &closure))
            .await
            .map_err(|error| {
                MicrosandboxError::Runtime(format!("consumed checkpoint closure task: {error}"))
            })??
    };
    let Some(retired) = retired else {
        return Ok(());
    };
    let sweep = !SWEPT.swap(true, Ordering::Relaxed);
    // No caller waits for this deletion: the entry is unreachable garbage, and the next
    // process's first sweep removes whatever an interrupted deletion leaves behind.
    drop(tokio::task::spawn_blocking(move || {
        remove_logged(&retired);
        if sweep {
            sweep_garbage(&garbage);
        }
    }));
    Ok(())
}

fn retire_or_remove(garbage: &Path, closure: &Path) -> MicrosandboxResult<Option<PathBuf>> {
    match retire(garbage, closure) {
        Ok(retired) => Ok(Some(retired)),
        Err(error) => {
            tracing::debug!(
                error = %error,
                path = %closure.display(),
                "removing consumed checkpoint closure in place"
            );
            remove_dir_if_exists(closure).map(|()| None)
        }
    }
}

fn ensure_real_garbage_dir(garbage: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(garbage) {
        Ok(meta) if meta.file_type().is_dir() => Ok(()),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "restore garbage path is not a real directory",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn retire(garbage: &Path, closure: &Path) -> std::io::Result<PathBuf> {
    ensure_real_garbage_dir(garbage)?;
    microsandbox_utils::private_file::create_private_dir_all(garbage)?;
    // Re-check after creation in case a symlink appeared concurrently.
    let meta = std::fs::symlink_metadata(garbage)?;
    if !meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "restore garbage path is not a real directory",
        ));
    }
    let retired = garbage.join(format!("{:032x}", rand::random::<u128>()));
    std::fs::rename(closure, &retired)?;
    Ok(retired)
}

/// Delete every retired closure. Concurrent deleters of the same entry are harmless.
fn sweep_garbage(garbage: &Path) {
    match std::fs::symlink_metadata(garbage) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            tracing::warn!(
                path = %garbage.display(),
                "refusing to sweep non-directory restore garbage path"
            );
            return;
        }
        Err(error) => {
            tracing::debug!(error = %error, path = %garbage.display(), "restore garbage sweep skipped");
            return;
        }
    }
    let entries = match std::fs::read_dir(garbage) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::debug!(error = %error, path = %garbage.display(), "restore garbage sweep skipped");
            return;
        }
    };
    for entry in entries.flatten() {
        remove_logged(&entry.path());
    }
}

fn remove_logged(path: &Path) {
    if let Err(error) = remove_dir_if_exists(path) {
        tracing::warn!(error = %error, path = %path.display(), "failed to remove consumed checkpoint closure");
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn closure_in(sandbox: &Path) -> PathBuf {
        let closure = sandbox.join(".checkpoint-restore");
        std::fs::create_dir_all(closure.join("objects/ab")).unwrap();
        std::fs::create_dir_all(closure.join("layers")).unwrap();
        std::fs::write(closure.join("objects/ab/cd"), vec![7; 4096]).unwrap();
        std::fs::write(closure.join("layers/layer_base.raw"), vec![9; 4096]).unwrap();
        std::fs::write(closure.join("checkpoint.json"), b"{}").unwrap();
        closure
    }

    async fn garbage_drained(garbage: &Path) {
        for _ in 0..500 {
            if std::fs::read_dir(garbage).unwrap().next().is_none() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("retired closures were not deleted");
    }

    #[tokio::test]
    async fn closure_leaves_the_sandbox_before_discard_returns() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let sandbox = sandboxes.join("child");
        let closure = closure_in(&sandbox);
        std::fs::write(sandbox.join("upper.ext4"), b"disk").unwrap();
        // A closure an earlier process retired but never finished deleting.
        let garbage = sandboxes.join(GARBAGE_DIRECTORY);
        closure_in(&garbage.join("interrupted"));

        discard(&sandboxes, &closure).await.unwrap();

        assert!(!closure.exists());
        assert_eq!(
            std::fs::read_dir(&sandbox)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>(),
            vec![std::ffi::OsString::from("upper.ext4")]
        );
        garbage_drained(&garbage).await;
        // The garbage directory itself stays for later restores.
        assert!(garbage.is_dir());
    }

    #[tokio::test]
    async fn a_failed_rename_removes_the_closure_in_place() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let closure = closure_in(&sandboxes.join("child"));
        // A file where the garbage directory belongs makes the rename impossible.
        std::fs::write(sandboxes.join(GARBAGE_DIRECTORY), b"").unwrap();

        discard(&sandboxes, &closure).await.unwrap();

        assert!(!closure.exists());
        assert!(sandboxes.join(GARBAGE_DIRECTORY).is_file());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_garbage_dir_removes_in_place_and_leaves_target_intact() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let closure = closure_in(&sandboxes.join("child"));
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let sentinel = outside.join("keep.txt");
        std::fs::write(&sentinel, b"do-not-delete").unwrap();
        std::os::unix::fs::symlink(&outside, sandboxes.join(GARBAGE_DIRECTORY)).unwrap();

        discard(&sandboxes, &closure).await.unwrap();
        sweep_garbage(&sandboxes.join(GARBAGE_DIRECTORY));

        assert!(!closure.exists());
        assert!(sentinel.is_file());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"do-not-delete");
    }

    #[tokio::test]
    async fn a_missing_closure_is_not_an_error() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let sandbox = sandboxes.join("child");
        std::fs::create_dir_all(&sandbox).unwrap();

        discard(&sandboxes, &sandbox.join(".checkpoint-restore"))
            .await
            .unwrap();

        assert!(sandbox.is_dir());
    }
}
