//! Copies a saved packet capture into the workspace (pick#693).
//!
//! The tools can only see the workspace, so a capture the user picked has to be
//! copied there before `tshark` can read it.

use crate::error::Error;
use crate::workspace::resolve_path;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Imported captures, relative to the workspace. Only the import writes here,
/// so cleanup can empty it without touching a file the user put elsewhere.
pub const IMPORT_DIR: &str = "captures/imported";

/// The largest capture that can be imported.
pub const MAX_CAPTURE_BYTES: u64 = 200_000_000;

/// The longest stem kept from the original name, in bytes.
const MAX_STEM_BYTES: usize = 100;

/// A pcap file header is 24 bytes and a pcapng one at least 28.
const HEADER_BYTES: u64 = 24;

/// Why a capture was not imported. The messages are shown to the user.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("This is not a packet capture. Pick can read pcap and pcapng files")]
    NotACapture,
    #[error(
        "This capture is larger than {} MB. Save a smaller part of it and try again",
        .limit / 1_000_000
    )]
    TooLarge { limit: u64 },
    #[error("The capture could not be copied: {0}")]
    Copy(#[from] io::Error),
    #[error(transparent)]
    Workspace(#[from] Error),
}

/// Copy a capture into [`IMPORT_DIR`] and return its path relative to the
/// workspace.
///
/// `name` only makes the file name recognizable. A random part follows it: the
/// agent that reads captures can reach every Pick in the tenant, and must not
/// find another capture under the same path there. The content decides whether
/// the file is a capture. A failed import leaves no file behind. This
/// blocks while it copies.
pub fn import_capture(
    source: impl Read,
    name: &str,
    workspace: &Path,
) -> Result<String, ImportError> {
    import_with_limit(source, name, workspace, MAX_CAPTURE_BYTES)
}

fn import_with_limit(
    mut source: impl Read,
    name: &str,
    workspace: &Path,
    limit: u64,
) -> Result<String, ImportError> {
    let mut header = Vec::new();
    source
        .by_ref()
        .take(HEADER_BYTES)
        .read_to_end(&mut header)?;
    let extension = capture_extension(&header).ok_or(ImportError::NotACapture)?;

    let dir = import_dir(workspace)?;
    let (mut file, file_name) = create_unused(&dir, &safe_stem(name), extension, random_part)?;

    // One byte past the limit is enough to see that the file is too large.
    let mut content = header.as_slice().chain(source).take(limit + 1);
    let copied = io::copy(&mut content, &mut file).and_then(|bytes| {
        file.sync_all()?;
        Ok(bytes)
    });
    let failure = match copied {
        Ok(bytes) if bytes <= limit => return Ok(format!("{IMPORT_DIR}/{file_name}")),
        Ok(_) => ImportError::TooLarge { limit },
        Err(error) => error.into(),
    };

    // Windows cannot delete an open file.
    drop(file);
    if let Err(error) = std::fs::remove_file(dir.join(&file_name)) {
        tracing::warn!("could not remove the partial import {file_name}: {error}");
    }
    Err(failure)
}

/// Create [`IMPORT_DIR`] and return its full path.
///
/// Tools can write to the workspace, so a link may have been left in its place.
/// One that stays inside the workspace is refused as well: the import, and the
/// cleanup after it, would then work on another folder's files.
fn import_dir(workspace: &Path) -> Result<PathBuf, ImportError> {
    if let Some(folder) = linked_folder(workspace) {
        return Err(Error::PermissionDenied(format!(
            "{} in the workspace is a link. Remove it and try again",
            folder.display()
        ))
        .into());
    }
    let dir = resolve_path(workspace, IMPORT_DIR)?;
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// The part of [`IMPORT_DIR`] that is a link, if any.
pub(crate) fn linked_folder(workspace: &Path) -> Option<&'static Path> {
    Path::new(IMPORT_DIR)
        .ancestors()
        .find(|folder| !folder.as_os_str().is_empty() && workspace.join(folder).is_symlink())
}

/// The extension that fits the content, or `None` when it is not a capture.
fn capture_extension(header: &[u8]) -> Option<&'static str> {
    if (header.len() as u64) < HEADER_BYTES {
        return None;
    }
    match header[..4] {
        // Microsecond and nanosecond pcap, in both byte orders.
        [0xa1, 0xb2, 0xc3, 0xd4]
        | [0xd4, 0xc3, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0x3c, 0x4d]
        | [0x4d, 0x3c, 0xb2, 0xa1] => Some("pcap"),
        // A pcapng section header, with its byte-order magic.
        [0x0a, 0x0d, 0x0d, 0x0a]
            if matches!(
                header[8..12],
                [0x1a, 0x2b, 0x3c, 0x4d] | [0x4d, 0x3c, 0x2b, 0x1a]
            ) =>
        {
            Some("pcapng")
        }
        _ => None,
    }
}

/// Turn the original file name into one that is safe on every platform and in
/// a chat message, without its capture extension.
fn safe_stem(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let stem = match base.rsplit_once('.') {
        Some((stem, ext))
            if ["pcap", "pcapng", "cap"]
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known)) =>
        {
            stem
        }
        _ => base,
    };

    let mut safe = String::new();
    for c in stem.chars() {
        let c = if c.is_alphanumeric() || c == '-' {
            c
        } else {
            '_'
        };
        if safe.len() + c.len_utf8() > MAX_STEM_BYTES {
            break;
        }
        safe.push(c);
    }

    // No dot survives, so the whole stem is what Windows compares with its
    // reserved device names.
    if safe.is_empty() || is_windows_device(&safe) {
        safe.insert_str(0, "capture_");
    }
    safe
}

fn is_windows_device(stem: &str) -> bool {
    let stem = stem.to_ascii_uppercase();
    // Windows reserves the superscript digits too, as in `COM¹`.
    let numbered = |prefix| {
        stem.strip_prefix(prefix)
            .is_some_and(|n| n.chars().count() == 1 && n.chars().all(char::is_numeric))
    };
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || numbered("COM") || numbered("LPT")
}

fn random_part() -> String {
    let mut random = uuid::Uuid::new_v4().simple().to_string();
    random.truncate(8);
    random
}

/// Create `<stem>-<random>.<extension>`. Never opens a file that exists.
fn create_unused(
    dir: &Path,
    stem: &str,
    extension: &str,
    mut random: impl FnMut() -> String,
) -> io::Result<(File, String)> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // Traffic can hold passwords: keep other local users out.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);

    loop {
        let name = format!("{stem}-{}.{extension}", random());
        match options.open(dir.join(&name)) {
            Ok(file) => return Ok((file, name)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PCAP: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];

    /// A file of `len` bytes that starts with `magic`.
    fn file(magic: &[u8], len: usize) -> Vec<u8> {
        let mut bytes = magic.to_vec();
        bytes.resize(len, 0);
        bytes
    }

    fn workspace() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn imported(workspace: &Path) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(workspace.join(IMPORT_DIR)) else {
            return Vec::new();
        };
        entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[test]
    fn every_capture_format_is_recognized_by_content() {
        for magic in [
            [0xa1, 0xb2, 0xc3, 0xd4],
            [0xd4, 0xc3, 0xb2, 0xa1],
            [0xa1, 0xb2, 0x3c, 0x4d],
            [0x4d, 0x3c, 0xb2, 0xa1],
        ] {
            assert_eq!(capture_extension(&file(&magic, 24)), Some("pcap"));
        }
        for order in [[0x1a, 0x2b, 0x3c, 0x4d], [0x4d, 0x3c, 0x2b, 0x1a]] {
            let magic = [[0x0a, 0x0d, 0x0d, 0x0a], [0, 0, 0, 28], order].concat();
            assert_eq!(capture_extension(&file(&magic, 28)), Some("pcapng"));
        }
    }

    #[test]
    fn a_file_that_is_not_a_capture_is_refused_whatever_its_name() {
        let ws = workspace();
        let gzip = file(&[0x1f, 0x8b, 8, 0], 64);
        let not_pcapng = file(&[0x0a, 0x0d, 0x0d, 0x0a], 64);
        let text = b"just some text in a file with a capture name".to_vec();
        for content in [
            vec![],
            PCAP.to_vec(),
            file(&PCAP, 23),
            text,
            gzip,
            not_pcapng,
        ] {
            let error = import_capture(content.as_slice(), "trace.pcap", ws.path()).unwrap_err();
            assert!(matches!(error, ImportError::NotACapture), "{error:?}");
        }
        assert!(imported(ws.path()).is_empty());
    }

    #[test]
    fn an_import_keeps_the_content_and_gets_the_right_extension() {
        let ws = workspace();
        let content = file(&PCAP, 5000);
        for (name, stem) in [("trace", "trace"), ("other.CAP", "other")] {
            let path = import_capture(content.as_slice(), name, ws.path()).unwrap();
            let start = format!("captures/imported/{stem}-");
            assert!(path.starts_with(&start), "{path}");
            assert!(path.ends_with(".pcap"), "{path}");
            assert_eq!(std::fs::read(ws.path().join(path)).unwrap(), content);
        }
    }

    #[test]
    fn captures_of_the_same_name_get_different_paths_on_every_pick() {
        let (one, other) = (workspace(), workspace());
        let content = file(&PCAP, 30);
        let import = |ws: &Path| import_capture(content.as_slice(), "t.pcap", ws).unwrap();
        let first = import(one.path());
        assert_ne!(import(other.path()), first);
        assert_ne!(import(one.path()), first);
    }

    #[test]
    fn a_name_that_is_taken_is_not_overwritten() {
        let ws = workspace();
        std::fs::write(ws.path().join("t-a.pcap"), b"first").unwrap();
        let mut random = ["a", "b"].into_iter().map(String::from);
        let (_, name) = create_unused(ws.path(), "t", "pcap", || random.next().unwrap()).unwrap();
        assert_eq!(name, "t-b.pcap");
        assert_eq!(std::fs::read(ws.path().join("t-a.pcap")).unwrap(), b"first");
    }

    #[test]
    fn the_stored_name_is_safe() {
        for (name, expected) in [
            ("../../etc/passwd", "passwd"),
            (r"C:\Users\me\my trace.pcapng", "my_trace"),
            ("a\nignore\u{202e}b.pcap", "a_ignore_b"),
            ("..", "__"),
            ("", "capture_"),
            (".pcap", "capture_"),
            ("con.pcap", "capture_con"),
            ("LPT1.cap", "capture_LPT1"),
            ("com\u{b9}.pcap", "capture_com\u{b9}"),
            ("nul.txt.pcap", "nul_txt"),
            ("console.pcap", "console"),
            ("B\u{fc}ro-1.pcap", "B\u{fc}ro-1"),
        ] {
            assert_eq!(safe_stem(name), expected, "{name:?}");
        }
        assert_eq!(safe_stem(&"\u{fc}".repeat(300)).len(), MAX_STEM_BYTES);
    }

    #[test]
    fn the_size_limit_is_exact_and_leaves_nothing_behind() {
        let ws = workspace();
        let import =
            |len| import_with_limit(file(&PCAP, len).as_slice(), "t.pcap", ws.path(), 1000);

        let error = import(1001).unwrap_err();
        assert!(matches!(error, ImportError::TooLarge { limit: 1000 }));
        assert!(imported(ws.path()).is_empty());

        import(1000).unwrap();
        assert_eq!(imported(ws.path()).len(), 1);
    }

    #[test]
    fn the_limit_is_named_in_the_message() {
        let limit = MAX_CAPTURE_BYTES;
        let message = ImportError::TooLarge { limit }.to_string();
        assert!(message.contains("200 MB"), "{message}");
    }

    #[test]
    fn a_copy_that_fails_partway_leaves_nothing_behind() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("disk gone"))
            }
        }
        let ws = workspace();
        let content = file(&PCAP, 5000);
        let error =
            import_capture(content.as_slice().chain(Broken), "t.pcap", ws.path()).unwrap_err();
        assert!(error.to_string().contains("disk gone"), "{error}");
        assert!(imported(ws.path()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_import_folder_is_refused() {
        let outside = workspace();
        for link in ["captures", "captures/imported"] {
            for inside in [true, false] {
                let ws = workspace();
                let target = if inside {
                    ws.path().join("other")
                } else {
                    outside.path().to_path_buf()
                };
                std::fs::create_dir_all(&target).unwrap();
                let link = ws.path().join(link);
                std::fs::create_dir_all(link.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(&target, link).unwrap();

                let content = file(&PCAP, 30);
                let error = import_capture(content.as_slice(), "t.pcap", ws.path()).unwrap_err();
                assert!(error.to_string().contains("is a link"), "{error}");
                assert_eq!(std::fs::read_dir(target).unwrap().count(), 0);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn other_local_users_cannot_read_an_import() {
        use std::os::unix::fs::PermissionsExt;
        let ws = workspace();
        let path = import_capture(file(&PCAP, 30).as_slice(), "t.pcap", ws.path()).unwrap();
        let mode = std::fs::metadata(ws.path().join(path))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
