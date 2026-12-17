//! Workspace lifecycle management and path sandboxing
//!
//! Each connected instance gets a managed workspace directory under
//! `~/.local/share/pentest-connector/workspaces/<instance_id>/`.
//! Paths are sandboxed to prevent directory traversal attacks.

use crate::capture_cleanup::{remove_imports, NotRemoved};
use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

/// Get the root directory for all workspaces.
pub fn workspace_root() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("pentest-connector")
        .join("workspaces")
}

/// Sanitize an instance ID to be safe for use as a directory name.
pub fn sanitize_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Create a workspace directory for the given instance ID.
/// Returns the canonicalized path to the workspace.
pub fn create_workspace(instance_id: &str) -> Result<PathBuf> {
    let safe_id = sanitize_id(instance_id);
    let workspace = workspace_root().join(&safe_id);
    std::fs::create_dir_all(&workspace)?;
    let canonical = workspace.canonicalize()?;
    Ok(canonical)
}

/// Remove the workspace directory for the given instance ID and return what
/// could not be removed.
#[must_use = "the user has to be told about a file that was left behind"]
pub fn cleanup_workspace(instance_id: &str) -> Vec<NotRemoved> {
    remove_workspace(&workspace_root().join(sanitize_id(instance_id)))
}

fn remove_workspace(workspace: &Path) -> Vec<NotRemoved> {
    let source = match std::fs::remove_dir_all(workspace) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => error,
        _ => return Vec::new(),
    };
    // That stops at the first failure, so an imported capture may be left only
    // because another file was in the way.
    let imports = remove_imports(workspace);
    if !imports.is_empty() {
        return imports;
    }
    vec![NotRemoved {
        path: workspace.to_path_buf(),
        source,
    }]
}

/// Resolve a user-provided path against the workspace directory.
///
/// Returns the canonicalized path if it is within the workspace.
/// Rejects directory traversal attempts (`../`, symlink escapes, absolute paths
/// outside the workspace).
pub fn resolve_path(workspace: &Path, user_path: &str) -> Result<PathBuf> {
    let workspace = workspace
        .canonicalize()
        .map_err(|e| Error::PermissionDenied(format!("Workspace does not exist: {}", e)))?;

    let joined = workspace.join(user_path);

    // For paths that exist, canonicalize and verify prefix
    if joined.exists() {
        let canonical = joined.canonicalize()?;
        if canonical.starts_with(&workspace) {
            return Ok(canonical);
        }
        return Err(Error::PermissionDenied(
            "Path escapes workspace boundary".to_string(),
        ));
    }

    // For paths that don't exist yet (e.g. write_file target),
    // canonicalize the longest existing ancestor then re-attach the remainder.
    safe_canonicalize(&workspace, &joined)
}

/// Canonicalize a path that may not fully exist yet.
///
/// Walks up from `target` until an existing ancestor is found, canonicalizes
/// that ancestor, re-appends the remaining components, and verifies the result
/// is still under `workspace`.
fn safe_canonicalize(workspace: &Path, target: &Path) -> Result<PathBuf> {
    let mut existing = target.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();

    while !existing.exists() {
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                existing.pop();
            }
            None => break,
        }
    }

    let mut canonical = existing.canonicalize()?;
    for component in tail.into_iter().rev() {
        // Reject path components that are traversal attempts
        let s = component.to_string_lossy();
        if s == ".." || s == "." {
            return Err(Error::PermissionDenied(
                "Path contains traversal components".to_string(),
            ));
        }
        canonical.push(component);
    }

    if canonical.starts_with(workspace) {
        Ok(canonical)
    } else {
        Err(Error::PermissionDenied(
            "Path escapes workspace boundary".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_import::IMPORT_DIR;

    #[test]
    fn remove_workspace_deletes_everything_and_reports_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("pick");
        std::fs::create_dir_all(workspace.join(IMPORT_DIR)).unwrap();
        std::fs::write(workspace.join(IMPORT_DIR).join("a.pcap"), b"capture").unwrap();

        assert!(remove_workspace(&workspace).is_empty());
        assert!(!workspace.exists());
        // Signing out after a disconnect finds no workspace.
        assert!(remove_workspace(&workspace).is_empty());
    }

    #[test]
    fn remove_workspace_reports_a_workspace_it_cannot_delete() {
        let dir = tempfile::tempdir().unwrap();
        // Deleting a file as a folder fails on every platform, also as root.
        let workspace = dir.path().join("pick");
        std::fs::write(&workspace, b"").unwrap();

        let not_removed = remove_workspace(&workspace);

        assert_eq!(not_removed.len(), 1, "{not_removed:?}");
        assert_eq!(not_removed[0].path, workspace);
    }

    #[cfg(unix)]
    #[test]
    fn remove_workspace_names_the_imported_capture_that_is_left() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        if dir.path().metadata().unwrap().uid() == 0 {
            eprintln!("skipped: root can delete from a read-only folder");
            return;
        }
        let workspace = dir.path().join("pick");
        let imports = workspace.join(IMPORT_DIR);
        std::fs::create_dir_all(&imports).unwrap();
        let capture = imports.join("a.pcap");
        std::fs::write(&capture, b"capture").unwrap();
        std::fs::set_permissions(&imports, std::fs::Permissions::from_mode(0o555)).unwrap();

        let not_removed = remove_workspace(&workspace);

        // Let the temporary folder be deleted.
        std::fs::set_permissions(&imports, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(not_removed.len(), 1, "{not_removed:?}");
        assert_eq!(not_removed[0].path, capture);
    }
}
