//! The one place that decides which certificates a Studio connection trusts.
//!
//! Every first-party client that talks to Studio is built here, so that a
//! private CA (`MATRIX_TLS_CA_CERT`), the release guard and the warnings below
//! cover all of them. Do not read the variables anywhere else.
//!
//! Skipping the checks ([`insecure_tls`]) is DEV ONLY, for the local mkcert dev
//! cluster's self-signed chain.

use std::sync::Once;

use base64::Engine;

const CA_CERT_VAR: &str = "MATRIX_TLS_CA_CERT";

/// Builder for an HTTP client that talks to Studio.
///
/// Trusts the system store plus the certificates in `MATRIX_TLS_CA_CERT`, the
/// same rule as the connector SDK.
pub fn studio_client_builder() -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder().danger_accept_invalid_certs(insecure_tls());
    extra_ca_certs()
        .iter()
        .filter_map(|der| reqwest::Certificate::from_der(der).ok())
        .fold(builder, reqwest::ClientBuilder::add_root_certificate)
}

/// HTTP client for Studio with no other options.
pub fn studio_client() -> reqwest::Client {
    studio_client_builder().build().unwrap_or_else(|e| {
        tracing::warn!("could not build the Studio HTTP client, using defaults: {e}");
        reqwest::Client::new()
    })
}

/// TLS connector for the Studio WebSocket, with the same trust rule as
/// [`studio_client_builder`].
pub(super) fn studio_ws_connector(
    insecure_tls: bool,
) -> native_tls::Result<native_tls::TlsConnector> {
    let mut builder = native_tls::TlsConnector::builder();
    builder.danger_accept_invalid_certs(insecure_tls);
    for der in extra_ca_certs() {
        builder.add_root_certificate(native_tls::Certificate::from_der(&der)?);
    }
    builder.build()
}

/// The certificates in `MATRIX_TLS_CA_CERT`, DER encoded. Empty when the
/// variable is unset or empty, or when the file is unusable (warns once).
fn extra_ca_certs() -> Vec<Vec<u8>> {
    static WARNED: Once = Once::new();

    let Some(path) = std::env::var_os(CA_CERT_VAR).filter(|path| !path.is_empty()) else {
        return Vec::new();
    };
    load_ca_bundle(path.as_ref()).unwrap_or_else(|reason| {
        WARNED.call_once(|| {
            tracing::warn!(
                "{CA_CERT_VAR} is ignored for Studio requests, only the system certificates are \
                 trusted: {}: {reason}",
                path.to_string_lossy()
            );
        });
        Vec::new()
    })
}

/// Read a PEM bundle and check every certificate in it. One bad certificate
/// rejects the file, so that a damaged bundle is never half used.
///
/// Decodes the PEM here because `native_tls::Certificate::from_pem` panics on
/// iOS.
fn load_ca_bundle(path: &std::path::Path) -> Result<Vec<Vec<u8>>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&bytes);
    let mut rest = text.as_ref();
    let mut certs = Vec::new();
    while let Some((_, block)) = rest.split_once(BEGIN) {
        let (body, tail) = block
            .split_once(END)
            .ok_or("a certificate has no END line")?;
        let body: String = body.split_whitespace().collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|e| format!("invalid certificate: {e}"))?;
        native_tls::Certificate::from_der(&der).map_err(|e| format!("invalid certificate: {e}"))?;
        certs.push(der);
        rest = tail;
    }
    if certs.is_empty() {
        return Err("no PEM certificate found".to_string());
    }
    Ok(certs)
}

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

    /// A self-signed certificate. Its key was never kept.
    const CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBZDCCAQqgAwIBAgIUKwawoHg9TSEN+lsH4uLoOt3iolswCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMUGljayB0ZXN0IENBMCAXDTI2MTIxNDIzMzkzNFoYDzIxMjYx\n\
MTIwMjMzOTM0WjAXMRUwEwYDVQQDDAxQaWNrIHRlc3QgQ0EwWTATBgcqhkjOPQIB\n\
BggqhkjOPQMBBwNCAASYiEHXY94ewdP28YfDiju+oxYAeSDO+dHG4Xe7TzNzvZGj\n\
rziSM4Y/IsywIxgyGCcd+Ro8gVZtfcYJH7m8JoYFozIwMDAdBgNVHQ4EFgQUQfaE\n\
gMCrkLIG7WLfDrGW2wQvM4cwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNI\n\
ADBFAiEAvFcVno0GFm09oYtJv+mc/DkgB5RdyXbC3fyrpBfqGsICIGu6d2V0Fn75\n\
DPuNr2zDuRBelhYnMd9NBBTjxziYZFla\n\
-----END CERTIFICATE-----\n\
";
    const GARBAGE: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    fn bundle(content: &str) -> Result<Vec<Vec<u8>>, String> {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ca.pem");
        std::fs::write(&file, content).unwrap();
        load_ca_bundle(&file)
    }

    #[test]
    fn ca_bundle_yields_every_certificate() {
        let one = bundle(CA_PEM).unwrap();
        assert_eq!(one.len(), 1);

        let commented = format!("# Corp CA\n{CA_PEM}\n# Second CA\n{CA_PEM}");
        for content in [commented.replace('\n', "\r\n"), commented] {
            let two = bundle(&content).unwrap();
            assert_eq!(two, [one[0].clone(), one[0].clone()], "{content:?}");
        }
    }

    #[test]
    fn unusable_ca_file_is_an_error() {
        assert!(load_ca_bundle(Path::new("/nonexistent/ca.pem")).is_err());

        let unterminated = CA_PEM.split("-----END").next().unwrap();
        for (content, reason) in [
            (String::new(), "no PEM certificate found"),
            ("not a certificate".to_string(), "no PEM certificate found"),
            (unterminated.to_string(), "no END line"),
            (GARBAGE.to_string(), "invalid certificate"),
            (GARBAGE.replace("AAAA", "?"), "invalid certificate"),
            (format!("{CA_PEM}{GARBAGE}"), "invalid certificate"),
            (format!("{CA_PEM}{unterminated}"), "no END line"),
        ] {
            let err = bundle(&content).unwrap_err();
            assert!(err.contains(reason), "{content:?}: {err}");
        }
    }

    /// A client built elsewhere would ignore `MATRIX_TLS_CA_CERT`.
    #[test]
    fn studio_clients_are_built_in_this_file_only() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = vec![root.join("crates/core/src/onboarding.rs")];
        for dir in ["crates/core/src/matrix", "crates/ui/src"] {
            rust_sources(&root.join(dir), &mut files);
        }
        assert!(files.len() > 50, "scanned only {} files", files.len());

        let offenders: Vec<_> = files
            .iter()
            .filter(|path| !path.ends_with("matrix/tls.rs"))
            .filter(|path| {
                let source: String = std::fs::read_to_string(path)
                    .unwrap()
                    .split_whitespace()
                    .collect();
                [
                    "Client::builder()",
                    "Client::new()",
                    "ClientBuilder::new()",
                    "TlsConnector::builder()",
                    "TlsConnector::new()",
                ]
                .iter()
                .any(|call| source.contains(call))
            })
            .collect();
        assert!(
            offenders.is_empty(),
            "use matrix::studio_client() or matrix::studio_client_builder() instead: {offenders:?}"
        );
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
