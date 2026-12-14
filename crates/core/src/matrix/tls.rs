//! The one place that decides whether TLS certificate checks are skipped.
//!
//! DEV ONLY, for the local mkcert dev cluster's self-signed chain. Every
//! first-party HTTP client that talks to Studio calls [`insecure_tls`]; do not
//! read the variables anywhere else, so that the release guard and the warning
//! below cover every client.

use std::sync::Once;

/// The flag compiled into this binary, or `None` in a release build.
///
/// Mobile apps have no runtime environment, so a debug build can carry the flag
/// from build time instead. A release build must never do that: it would trust
/// forged certificates permanently, with no way for the user to turn it off,
/// and expose the bearer token and the one-time registration token.
pub fn baked_tls_insecure() -> Option<&'static str> {
    honored_bake(
        cfg!(debug_assertions),
        option_env!("MATRIX_TLS_INSECURE").or(option_env!("MATRIX_INSECURE")),
    )
}

/// Whether to skip TLS certificate checks. Warns once when the answer is yes.
///
/// Resolves the build-time flag first (debug builds only, see
/// [`baked_tls_insecure`]), then `MATRIX_TLS_INSECURE` and `MATRIX_INSECURE`
/// from the runtime environment, which release builds still honor.
pub fn insecure_tls() -> bool {
    static WARNED: Once = Once::new();

    let runtime = std::env::var("MATRIX_TLS_INSECURE")
        .or_else(|_| std::env::var("MATRIX_INSECURE"))
        .ok();
    let insecure = resolve(baked_tls_insecure(), runtime.as_deref());
    if insecure {
        warn_once(&WARNED);
    }
    insecure
}

fn honored_bake(debug_build: bool, baked: Option<&'static str>) -> Option<&'static str> {
    baked.filter(|_| debug_build)
}

fn resolve(baked: Option<&str>, runtime: Option<&str>) -> bool {
    baked.is_some_and(is_truthy) || runtime.is_some_and(is_truthy)
}

/// Same rule as the connector SDK (`tls_insecure` in its `grpc.rs`), so both
/// agree on whether a given value turns certificate checks off.
fn is_truthy(value: &str) -> bool {
    value.eq_ignore_ascii_case("true") || value == "1"
}

fn warn_once(once: &Once) {
    once.call_once(|| {
        tracing::warn!(
            "TLS certificate verification is DISABLED (MATRIX_TLS_INSECURE or MATRIX_INSECURE). \
             Anyone on the network path can read the session token. Do NOT use in production."
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    #[test]
    fn release_build_ignores_the_baked_flag() {
        assert_eq!(honored_bake(false, Some("true")), None);
        assert!(!resolve(honored_bake(false, Some("true")), None));
    }

    #[test]
    fn debug_build_honors_the_baked_flag() {
        assert!(resolve(honored_bake(true, Some("true")), None));
        assert!(!resolve(honored_bake(true, Some("false")), None));
    }

    #[test]
    fn runtime_flag_is_honored_without_a_bake() {
        for on in ["true", "TRUE", "True", "1"] {
            assert!(resolve(None, Some(on)), "{on} should turn checks off");
        }
        for off in ["false", "0", "yes", "", " true"] {
            assert!(!resolve(None, Some(off)), "{off:?} must keep checks on");
        }
        assert!(!resolve(None, None));
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn disabled_verification_warns_exactly_once() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            // Another test may have hit this callsite with no subscriber set,
            // which caches it as disabled.
            tracing::callsite::rebuild_interest_cache();
            let once = Once::new();
            warn_once(&once);
            warn_once(&once);
        });
        let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert_eq!(log.matches("verification is DISABLED").count(), 1, "{log}");
        assert!(log.contains("WARN"), "{log}");
    }

    /// Three copies of this logic once drifted, and two of them let a release
    /// build keep the baked flag. Keep the build-time read in this file only.
    #[test]
    fn no_other_source_file_reads_the_build_time_flag() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = Vec::new();
        for dir in ["crates", "apps"] {
            rust_sources(&root.join(dir), &mut files);
        }
        assert!(files.len() > 100, "scanned only {} files", files.len());

        let offenders: Vec<_> = files
            .iter()
            .filter(|path| !path.ends_with("matrix/tls.rs"))
            .filter(|path| {
                let source: String = std::fs::read_to_string(path)
                    .unwrap()
                    .split_whitespace()
                    .collect();
                ["MATRIX_TLS_INSECURE", "MATRIX_INSECURE"]
                    .iter()
                    .any(|name| source.contains(&format!("env!(\"{name}\"")))
            })
            .collect();
        assert!(
            offenders.is_empty(),
            "call matrix::insecure_tls() or matrix::baked_tls_insecure() instead: {offenders:?}"
        );
    }

    fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name != "target") {
                    rust_sources(&path, out);
                }
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
}
