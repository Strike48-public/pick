//! Puts a finished PDF in the user's Downloads folder.

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::brand;

/// Longest report title used in a file name.
const MAX_TITLE: usize = 80;
/// Copies of one report in one folder before giving up.
const MAX_COPIES: u32 = 1000;

/// Where a PDF ended up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    pub path: PathBuf,
    /// What to tell the user: "Downloads", or the folder's full path when
    /// there is no Downloads folder.
    pub folder: String,
}

#[derive(Debug, thiserror::Error)]
pub enum SaveError {
    #[error("there is no folder to save it in")]
    NoFolder,
    #[error("{folder}: {source}")]
    Write { folder: String, source: io::Error },
}

/// Save under the report's title. An existing file is never overwritten; the
/// new one gets a number instead.
pub fn save_to_downloads(title: &str, timestamp: &str, pdf: &[u8]) -> Result<Saved, SaveError> {
    save_in_first(&folders(), &file_stem(title, timestamp), pdf)
}

/// Show the saved file in the computer's own PDF viewer.
pub fn open(path: &Path) -> io::Result<()> {
    open::that(path)
}

/// Downloads first; the home folder when there is none or it is read-only.
fn folders() -> Vec<(PathBuf, String)> {
    let downloads = dirs::download_dir().or_else(|| dirs::home_dir().map(|h| h.join("Downloads")));
    let mut out = Vec::new();
    if let Some(dir) = downloads.filter(|d| d.is_dir()) {
        out.push((dir, "Downloads".to_string()));
    }
    if let Some(home) = dirs::home_dir().filter(|d| d.is_dir()) {
        let name = home.display().to_string();
        out.push((home, name));
    }
    out
}

fn save_in_first(
    folders: &[(PathBuf, String)],
    stem: &str,
    pdf: &[u8],
) -> Result<Saved, SaveError> {
    let mut error = SaveError::NoFolder;
    for (dir, name) in folders {
        match write_new(dir, stem, pdf) {
            Ok(path) => {
                return Ok(Saved {
                    path,
                    folder: name.clone(),
                })
            }
            Err(source) => {
                tracing::warn!("could not save the PDF in {}: {source}", dir.display());
                // The first folder is the one the user expects; report that.
                if matches!(error, SaveError::NoFolder) {
                    error = SaveError::Write {
                        folder: name.clone(),
                        source,
                    };
                }
            }
        }
    }
    Err(error)
}

fn write_new(dir: &Path, stem: &str, pdf: &[u8]) -> io::Result<PathBuf> {
    for copy in 1..=MAX_COPIES {
        let name = if copy == 1 {
            format!("{stem}.pdf")
        } else {
            format!("{stem} ({copy}).pdf")
        };
        let path = dir.join(name);
        // `create_new` checks and creates in one step, so two saves at the
        // same moment cannot hit the same file, and links are not followed.
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => {
                if let Err(e) = write_all(file, pdf) {
                    // Ours and incomplete: do not leave half a PDF behind.
                    let _ = std::fs::remove_file(&path);
                    return Err(e);
                }
                return Ok(path);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "too many copies of this report",
    ))
}

fn write_all(mut file: File, pdf: &[u8]) -> io::Result<()> {
    file.write_all(pdf)?;
    file.sync_all()
}

/// `Pick - Network Discovery Report - 2027-01-01`, safe on every system. The
/// title comes from the server, so it must not be able to leave the folder.
fn file_stem(title: &str, timestamp: &str) -> String {
    let mut clean = String::new();
    for c in title.chars().take(MAX_TITLE) {
        let c = if c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '(' | ')') {
            c
        } else {
            ' '
        };
        if !(c == ' ' && (clean.is_empty() || clean.ends_with(' '))) {
            clean.push(c);
        }
    }
    let clean = clean.trim_matches(['.', ' ']);
    let mut stem = format!(
        "{} - {}",
        brand::SHORT_NAME,
        if clean.is_empty() { "Report" } else { clean }
    );
    if let Some(date) = crate::written_at(timestamp) {
        stem.push_str(&date.format(" - %Y-%m-%d").to_string());
    }
    stem
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(path: &Path) -> (PathBuf, String) {
        (path.to_path_buf(), path.display().to_string())
    }

    #[test]
    fn an_existing_file_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("r.pdf"), b"mine").unwrap();
        let first = save_in_first(&[folder(dir.path())], "r", b"new").unwrap();
        let second = save_in_first(&[folder(dir.path())], "r", b"newer").unwrap();
        assert_eq!(first.path, dir.path().join("r (2).pdf"));
        assert_eq!(second.path, dir.path().join("r (3).pdf"));
        assert_eq!(std::fs::read(dir.path().join("r.pdf")).unwrap(), b"mine");
        assert_eq!(std::fs::read(first.path).unwrap(), b"new");
    }

    #[test]
    fn falls_back_to_the_next_folder_and_says_which() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone");
        let saved = save_in_first(&[folder(&gone), folder(dir.path())], "r", b"x").unwrap();
        assert_eq!(saved.folder, dir.path().display().to_string());

        let error = save_in_first(&[folder(&gone)], "r", b"x").unwrap_err();
        assert!(error.to_string().contains("gone"), "{error}");
        assert!(matches!(
            save_in_first(&[], "r", b"x"),
            Err(SaveError::NoFolder)
        ));
    }

    #[test]
    fn a_title_cannot_leave_the_folder_or_break_the_name() {
        for (title, stem) in [
            (
                "Network Discovery Report",
                "Pick - Network Discovery Report",
            ),
            ("../../etc/passwd", "Pick - etc passwd"),
            ("C:\\x\\CON", "Pick - C x CON"),
            ("a/b:c*d?\"<>|\0e\n", "Pick - a b c d e"),
            ("Café Ω 网络", "Pick - Café Ω 网络"),
            ("", "Pick - Report"),
            ("...", "Pick - Report"),
        ] {
            assert_eq!(file_stem(title, ""), stem, "{title:?}");
        }
        assert!(file_stem(&"x".repeat(5000), "").len() < 100);
        assert_eq!(
            file_stem("Scan", "2027-01-01T12:00:00Z"),
            "Pick - Scan - 2027-01-01"
        );
    }
}
