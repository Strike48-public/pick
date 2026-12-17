//! Removes imported captures that an earlier run left behind (pick#693).
//!
//! Disconnecting and signing out delete the whole workspace. Closing the window
//! or a crash does not, so the desktop app calls [`start`] when it opens.

use crate::capture_import::{linked_folder, IMPORT_DIR};
use crate::workspace::workspace_root;
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

/// A file or folder that Pick should have deleted. The message is shown to the
/// user.
#[derive(Debug, thiserror::Error)]
#[error("Pick could not delete {}: {source}", .path.display())]
pub struct NotRemoved {
    pub path: PathBuf,
    pub source: io::Error,
}

/// Shows other copies of Pick that this one is running, until it is dropped.
#[derive(Debug)]
pub struct Running {
    _lock: File,
}

/// Mark this copy of Pick as running, and remove the captures an earlier run
/// left in any workspace on this machine.
///
/// Nothing is removed while another copy of Pick is running, because it may be
/// reading one of them. Keep the returned [`Running`] for as long as the app
/// can import captures. After an error nothing protects an import: another copy
/// that starts may remove it.
pub fn start() -> (io::Result<Running>, Vec<NotRemoved>) {
    start_in(&workspace_root())
}

fn start_in(workspaces: &Path) -> (io::Result<Running>, Vec<NotRemoved>) {
    let mut not_removed = Vec::new();
    let running = mark_running(workspaces, &mut not_removed);
    (running, not_removed)
}

/// Every running copy holds a shared lock, so getting the exclusive one proves
/// that there is no other.
fn mark_running(workspaces: &Path, not_removed: &mut Vec<NotRemoved>) -> io::Result<Running> {
    std::fs::create_dir_all(workspaces)?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(workspaces.with_extension("lock"))?;
    match lock.try_lock() {
        Ok(()) => {
            *not_removed = remove_all_imports(workspaces);
            // Changing a held lock to a shared one is not portable.
            lock.unlock()?;
        }
        Err(TryLockError::WouldBlock) => {
            tracing::info!("another Pick is running, so imported captures were kept");
        }
        Err(TryLockError::Error(error)) => return Err(error),
    }
    // Waits only while another copy that is starting does its cleanup.
    lock.lock_shared()?;
    Ok(Running { _lock: lock })
}

fn remove_all_imports(workspaces: &Path) -> Vec<NotRemoved> {
    let entries = match std::fs::read_dir(workspaces) {
        Ok(entries) => entries,
        Err(source) => {
            return vec![NotRemoved {
                path: workspaces.to_path_buf(),
                source,
            }]
        }
    };
    let mut not_removed = Vec::new();
    for entry in entries {
        match entry.and_then(|entry| Ok((entry.file_type()?, entry.path()))) {
            Ok((kind, workspace)) if kind.is_dir() => {
                not_removed.extend(remove_imports(&workspace));
            }
            Ok(_) => {}
            Err(source) => not_removed.push(NotRemoved {
                path: workspaces.to_path_buf(),
                source,
            }),
        }
    }
    not_removed
}

/// Remove the imported captures in one workspace and return what is left.
pub(crate) fn remove_imports(workspace: &Path) -> Vec<NotRemoved> {
    // The import refuses a linked folder, so the files behind it are not ours.
    if workspace.is_symlink() || linked_folder(workspace).is_some() {
        return Vec::new();
    }
    let dir = workspace.join(IMPORT_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if is_absent(&error) => return Vec::new(),
        Err(source) => return vec![NotRemoved { path: dir, source }],
    };
    let mut not_removed = Vec::new();
    for entry in entries {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(source) => {
                let path = dir.clone();
                not_removed.push(NotRemoved { path, source });
                continue;
            }
        };
        match std::fs::remove_file(&path) {
            Err(source) if !is_absent(&source) => not_removed.push(NotRemoved { path, source }),
            _ => {}
        }
    }
    not_removed
}

fn is_absent(error: &io::Error) -> bool {
    use io::ErrorKind::{NotADirectory, NotFound};
    matches!(error.kind(), NotFound | NotADirectory)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A workspaces folder inside a temporary one, so the lock file next to it
    /// is private to the test too.
    fn workspaces() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspaces");
        (dir, root)
    }

    fn write(path: PathBuf) -> PathBuf {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"capture").unwrap();
        path
    }

    #[test]
    fn start_removes_leftovers_from_every_studio_host() {
        let (_dir, root) = workspaces();
        let first = write(root.join("pick_host-a").join(IMPORT_DIR).join("a.pcap"));
        let second = write(root.join("pick_host-b").join(IMPORT_DIR).join("b.pcap"));

        let (running, not_removed) = start_in(&root);

        assert!(running.is_ok());
        assert!(not_removed.is_empty(), "{not_removed:?}");
        assert!(!first.exists());
        assert!(!second.exists());
    }

    #[test]
    fn start_keeps_files_the_import_did_not_create() {
        let (_dir, root) = workspaces();
        let by_hand = write(root.join("pick/captures/by-hand.pcap"));
        let report = write(root.join("pick/report.md"));
        let imported = write(root.join("pick").join(IMPORT_DIR).join("a.pcap"));

        start_in(&root);

        assert!(by_hand.exists());
        assert!(report.exists());
        assert!(!imported.exists());
    }

    #[test]
    fn start_keeps_a_capture_while_any_other_pick_is_running() {
        let (_dir, root) = workspaces();
        let (first, _) = start_in(&root);
        let (second, _) = start_in(&root);
        let in_use = write(root.join("pick").join(IMPORT_DIR).join("a.pcap"));

        // The second copy still runs after the first one closes.
        drop(first);
        let (third, not_removed) = start_in(&root);
        assert!(third.is_ok());
        assert!(not_removed.is_empty(), "{not_removed:?}");
        assert!(in_use.exists());

        drop((second, third));
        start_in(&root);
        assert!(!in_use.exists());
    }

    #[test]
    fn start_reports_what_it_cannot_delete_and_removes_the_rest() {
        let (_dir, root) = workspaces();
        let imports = root.join("pick").join(IMPORT_DIR);
        // Deleting a folder as a file fails on every platform, also as root.
        let stuck = imports.join("stuck.pcap");
        std::fs::create_dir_all(&stuck).unwrap();
        let other = write(imports.join("other.pcap"));

        let (running, not_removed) = start_in(&root);

        assert!(running.is_ok());
        assert_eq!(not_removed.len(), 1, "{not_removed:?}");
        assert_eq!(not_removed[0].path, stuck);
        let message = not_removed[0].to_string();
        assert!(
            message.contains(&stuck.display().to_string()),
            "the message must say where the file is: {message}"
        );
        assert!(!other.exists());
    }

    #[test]
    fn start_fails_and_keeps_everything_when_it_cannot_take_the_lock() {
        let (_dir, root) = workspaces();
        let capture = write(root.join("pick").join(IMPORT_DIR).join("a.pcap"));
        std::fs::create_dir(root.with_extension("lock")).unwrap();

        let (running, _) = start_in(&root);

        assert!(running.is_err());
        assert!(capture.exists());
    }

    #[cfg(unix)]
    #[test]
    fn remove_imports_does_not_follow_a_linked_workspace() {
        let (dir, root) = workspaces();
        let outside = write(dir.path().join("outside").join(IMPORT_DIR).join("a.pcap"));
        std::fs::create_dir_all(&root).unwrap();
        let workspace = root.join("pick");
        std::os::unix::fs::symlink(dir.path().join("outside"), &workspace).unwrap();

        assert!(remove_imports(&workspace).is_empty());
        assert!(outside.exists());
    }

    #[cfg(unix)]
    #[test]
    fn start_does_not_follow_links() {
        use std::os::unix::fs::symlink;
        let (dir, root) = workspaces();
        let outside = write(dir.path().join("outside").join(IMPORT_DIR).join("a.pcap"));
        std::fs::create_dir_all(root.join("linked_folder/captures")).unwrap();
        symlink(
            outside.parent().unwrap(),
            root.join("linked_folder").join(IMPORT_DIR),
        )
        .unwrap();
        symlink(dir.path().join("outside"), root.join("linked_workspace")).unwrap();

        let (_running, not_removed) = start_in(&root);

        assert!(not_removed.is_empty(), "{not_removed:?}");
        assert!(outside.exists());
    }
}
