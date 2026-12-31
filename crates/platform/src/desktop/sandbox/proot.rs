//! Proot sandbox executor
//!
//! Universal fallback using ptrace-based filesystem remapping.
//! Works on any POSIX system without special privileges.

use super::config::{SandboxConfig, SandboxError, SandboxResult};
use crate::traits::CommandResult;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;

/// Release tag hosting the openat2-capable proot binaries (#248/#252). The
/// `build-proot.yml` workflow publishes `proot-<arch>` + `proot-<arch>.sha256`
/// under this tag on Strike48-public/pick. Bump this (and the SHA-256 values in
/// [`PROOT_DOWNLOADS`]) when republishing under a new `proot-openat2-vN` tag.
#[cfg(target_os = "linux")]
const PROOT_RELEASE_TAG: &str = "proot-openat2-v2";

/// Per-architecture proot download: (arch, url, expected SHA-256 hex).
///
/// The SHA-256 is verified after download and before the binary is made
/// executable; a mismatch (or an empty placeholder) fails the download rather
/// than running an unverified binary — closing the supply-chain gap the old
/// unchecked `reqwest::get -> write -> chmod` had.
#[cfg(target_os = "linux")]
struct ProotDownload {
    arch: &'static str,
    url: &'static str,
    /// Lowercase hex SHA-256. EMPTY = not yet filled from a published build;
    /// treated as "unverifiable" and refused by `verify_sha256`.
    sha256: &'static str,
}

#[cfg(target_os = "linux")]
const PROOT_DOWNLOADS: &[ProotDownload] = &[
    ProotDownload {
        arch: "x86_64",
        url: "https://github.com/Strike48-public/pick/releases/download/proot-openat2-v2/proot-x86_64",
        // Published by build-proot.yml (run 50358637286); verified against the
        // release's proot-x86_64.sha256 and the binary itself.
        sha256: "4e3992829064ec1c7a462d7856040a645cdf2bd25eadf1f1820dac58d4e7d767",
    },
    ProotDownload {
        arch: "aarch64",
        url: "https://github.com/Strike48-public/pick/releases/download/proot-openat2-v2/proot-aarch64",
        // Published by build-proot.yml (run 50358637286); verified against the
        // release's proot-aarch64.sha256 and the binary itself.
        sha256: "6739fce4e7d90f5d3bf9e98cf49d2a797885039129d4d50af70676c3e087ed88",
    },
];

/// Verify `bytes` hashes to the expected lowercase-hex SHA-256. An empty
/// `expected` means the checksum has not been pinned yet (see #252); we refuse
/// rather than run an unverified binary.
#[cfg(target_os = "linux")]
fn verify_sha256(bytes: &[u8], expected: &str, arch: &str) -> SandboxResult<()> {
    if expected.is_empty() {
        return Err(SandboxError::Download(format!(
            "no pinned SHA-256 for proot ({arch}); refusing to run an unverified binary. \
             See #252: fill PROOT_DOWNLOADS[{arch}].sha256 from the published build."
        )));
    }
    use sha2::{Digest, Sha256};
    let actual = format!("{:x}", Sha256::digest(bytes));
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(SandboxError::Download(format!(
            "proot ({arch}) SHA-256 mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

/// Fetch the pinned proot build for `download`. Network only: nothing is
/// written here, and the caller verifies the bytes before installing them.
#[cfg(target_os = "linux")]
async fn fetch_proot_bytes(download: &ProotDownload) -> SandboxResult<Vec<u8>> {
    tracing::info!(
        "Downloading openat2-capable proot ({}) from {} [{}]",
        download.arch,
        download.url,
        PROOT_RELEASE_TAG
    );

    // Download using reqwest with explicit timeouts. A bare
    // `reqwest::get` has no timeout, so a stalled connect or read hangs
    // the caller forever (fail-hang) — it manifested as a 6-hour CI
    // hang once the pins were filled and this path actually ran. Bound
    // both the connect and the whole request so a stall fails closed
    // (SandboxError::Download) instead of blocking indefinitely (#294).
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|e| SandboxError::Download(e.to_string()))?;
    let response = client
        .get(download.url)
        .send()
        .await
        .map_err(|e| SandboxError::Download(e.to_string()))?;

    if !response.status().is_success() {
        return Err(SandboxError::Download(format!(
            "HTTP error: {}",
            response.status()
        )));
    }

    let bytes = response
        .bytes()
        .await
        .map_err(|e| SandboxError::Download(e.to_string()))?;
    Ok(bytes.to_vec())
}

/// Verify `bytes` against the pin, then install them at `dest`.
///
/// The bytes go to a sibling temp file that is renamed over `dest`. A proot
/// already running from `dest` keeps its old inode, where a write in place can
/// fail with ETXTBSY, and a reader never sees a half-written binary.
#[cfg(target_os = "linux")]
async fn install_proot_bytes(
    dest: &Path,
    bytes: &[u8],
    expected: &str,
    arch: &str,
) -> SandboxResult<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);

    // Verify the SHA-256 BEFORE writing/executing. Fails closed on an
    // unpinned or mismatched checksum — never run an unverified binary.
    verify_sha256(bytes, expected, arch)?;

    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    // Unique per call, so two installs at once cannot share a temp file.
    let tmp = dest.with_file_name(format!(
        ".proot.{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));

    let written: SandboxResult<()> = async {
        tokio::fs::write(&tmp, bytes).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = tokio::fs::metadata(&tmp).await?.permissions();
            perms.set_mode(0o755);
            tokio::fs::set_permissions(&tmp, perms).await?;
        }
        tokio::fs::rename(&tmp, dest).await?;
        Ok(())
    }
    .await;

    if written.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    written
}

/// True when a proot is saved at `path` and it is not the pinned build.
///
/// A missing or unreadable file is not stale: there is nothing to replace, and
/// `get_proot_path` decides what happens next. An empty pin cannot be compared.
#[cfg(target_os = "linux")]
async fn saved_proot_is_stale(path: &Path, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    match tokio::fs::read(path).await {
        Ok(bytes) => {
            use sha2::{Digest, Sha256};
            let actual = format!("{:x}", Sha256::digest(&bytes));
            !actual.eq_ignore_ascii_case(expected)
        }
        Err(_) => false,
    }
}

/// Replace the proot saved at `dest` when it is not the pinned build, using
/// `fetch` to get the pinned bytes. Returns true when the file was replaced.
///
/// A failed fetch or install keeps the saved file: an older proot still runs,
/// and a machine that is offline must not lose its sandbox over a refresh.
#[cfg(target_os = "linux")]
async fn refresh_stale_proot_with<F, Fut>(dest: &Path, expected: &str, arch: &str, fetch: F) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = SandboxResult<Vec<u8>>>,
{
    if !saved_proot_is_stale(dest, expected).await {
        return false;
    }
    tracing::info!(
        "Saved proot at {} is not the pinned build [{}]; replacing it",
        dest.display(),
        PROOT_RELEASE_TAG
    );
    let installed = match fetch().await {
        Ok(bytes) => install_proot_bytes(dest, &bytes, expected, arch).await,
        Err(e) => Err(e),
    };
    match installed {
        Ok(()) => {
            tracing::info!("Replaced the saved proot at {}", dest.display());
            true
        }
        Err(e) => {
            tracing::warn!(
                "Could not replace the saved proot at {}, keeping it: {e}",
                dest.display()
            );
            false
        }
    }
}

/// Proot executor for universal sandbox support
pub struct ProotExecutor {
    config: SandboxConfig,
    proot_binary: PathBuf,
}

/// Whether this proot lists `--kill-on-exit` in its help.
async fn accepts_kill_on_exit(proot: &Path) -> bool {
    let help = Command::new(proot)
        .arg("--help")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_secs(10), help).await {
        Ok(Ok(help)) => [help.stdout, help.stderr]
            .iter()
            .any(|text| String::from_utf8_lossy(text).contains("--kill-on-exit")),
        _ => false,
    }
}

impl ProotExecutor {
    /// Create a new proot executor with the given config
    pub fn new(config: SandboxConfig, proot_binary: PathBuf) -> Self {
        Self {
            config,
            proot_binary,
        }
    }

    /// Check if proot is available (system or downloaded)
    pub async fn is_available(config: &SandboxConfig) -> bool {
        // Check system proot first
        if Self::system_proot_exists().await {
            return true;
        }

        // Check for downloaded proot
        config.proot_binary_path().exists()
    }

    /// Check if system proot exists
    async fn system_proot_exists() -> bool {
        Command::new("which")
            .arg("proot")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Get the proot binary path (system or downloaded)
    pub async fn get_proot_path(config: &SandboxConfig) -> SandboxResult<PathBuf> {
        // Try system proot first
        if Self::system_proot_exists().await {
            return Ok(PathBuf::from("proot"));
        }

        // Check for downloaded proot
        let downloaded = config.proot_binary_path();
        if downloaded.exists() {
            return Ok(downloaded);
        }

        // Need to download
        Err(SandboxError::NoBackendAvailable)
    }

    /// Download a static proot binary for the current architecture.
    /// Only works on Linux — proot binaries are Linux ELF executables.
    pub async fn download_proot(config: &SandboxConfig) -> SandboxResult<PathBuf> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err(SandboxError::Download(
                "proot download is only supported on Linux".to_string(),
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let arch = std::env::consts::ARCH;
            let download = PROOT_DOWNLOADS
                .iter()
                .find(|d| d.arch == arch)
                .ok_or_else(|| {
                    SandboxError::Download(format!("No proot binary available for arch: {arch}"))
                })?;

            let dest = config.proot_binary_path();

            let bytes = fetch_proot_bytes(download).await?;
            install_proot_bytes(&dest, &bytes, download.sha256, arch).await?;

            tracing::info!("Downloaded + verified proot to {}", dest.display());

            Ok(dest)
        }
    }

    /// Replace a downloaded proot that is not the pinned build.
    ///
    /// `get_proot_path` reuses whatever is saved, so without this a machine
    /// that downloaded an older build keeps it after an upgrade moves the pin.
    /// A proot on `PATH` is the operator's own and is left alone. Failures are
    /// logged and the saved file stays in place.
    ///
    /// The check runs once per process. A second caller waits for the first
    /// and does not retry, so a machine that cannot reach the release pays for
    /// one failed download per start, not one per caller.
    pub async fn refresh_stale_proot(config: &SandboxConfig) {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
        }

        #[cfg(target_os = "linux")]
        {
            static ATTEMPTED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
            ATTEMPTED
                .get_or_init(|| async {
                    if Self::system_proot_exists().await {
                        return;
                    }
                    let arch = std::env::consts::ARCH;
                    let Some(download) = PROOT_DOWNLOADS.iter().find(|d| d.arch == arch) else {
                        return;
                    };
                    refresh_stale_proot_with(
                        &config.proot_binary_path(),
                        download.sha256,
                        arch,
                        || fetch_proot_bytes(download),
                    )
                    .await;
                })
                .await;
        }
    }

    /// Ensure proot is available, downloading if necessary
    pub async fn ensure_proot(config: &SandboxConfig) -> SandboxResult<PathBuf> {
        Self::refresh_stale_proot(config).await;
        match Self::get_proot_path(config).await {
            Ok(path) => Ok(path),
            Err(_) => Self::download_proot(config).await,
        }
    }

    /// The proot to run rootfs setup steps with, and whether it accepts
    /// `--kill-on-exit`.
    ///
    /// Without that flag proot waits for every process the step left behind,
    /// and `pacman-key` leaves a gpg-agent that never exits (pick#719). A
    /// distribution's proot can be too old for it (Debian 13 ships 5.1.0, which
    /// refuses the unknown option), so setup then uses the pinned build. The
    /// proot on `PATH` stays the one used for tool commands.
    pub(super) async fn proot_for_setup(config: &SandboxConfig) -> SandboxResult<(PathBuf, bool)> {
        let proot = Self::ensure_proot(config).await?;
        if accepts_kill_on_exit(&proot).await {
            return Ok((proot, true));
        }
        let saved = config.proot_binary_path();
        let pinned = if saved.exists() {
            Ok(saved)
        } else {
            Self::download_proot(config).await
        };
        match pinned {
            Ok(pinned) if accepts_kill_on_exit(&pinned).await => Ok((pinned, true)),
            _ => {
                tracing::warn!(
                    "{} has no --kill-on-exit and the pinned proot is not available; a setup step that leaves a process running will wait for its time limit",
                    proot.display()
                );
                Ok((proot, false))
            }
        }
    }

    /// Execute a command inside the proot sandbox
    ///
    /// `known_secrets` is accepted for signature parity with the other executors
    /// (the bwrap executor redacts its inner-command log line with it, pick#335);
    /// this executor does not log the inner command, so it is unused here.
    pub async fn execute(
        &self,
        cmd: &str,
        timeout: Duration,
        working_dir: Option<&Path>,
        _known_secrets: &[&str],
    ) -> SandboxResult<CommandResult> {
        let rootfs = self.config.rootfs_dir();
        if !rootfs.join("bin").join("sh").exists() {
            return Err(SandboxError::RootfsSetupFailed(
                "Rootfs not initialized".to_string(),
            ));
        }

        let start = Instant::now();

        // Build proot arguments
        let mut args = vec![
            // Fake root (uid/gid 0)
            "-0".to_string(),
            // Set rootfs
            "-r".to_string(),
            rootfs.to_string_lossy().to_string(),
            // Bind necessary directories
            "-b".to_string(),
            "/dev".to_string(),
            "-b".to_string(),
            "/proc".to_string(),
            "-b".to_string(),
            "/sys".to_string(),
            // DNS resolution
            "-b".to_string(),
            "/etc/resolv.conf".to_string(),
        ];

        // Bind .pick/resources for shared wordlists/tools between host and proot
        if let Ok(home) = std::env::var("HOME") {
            let host_resources = PathBuf::from(&home).join(".pick").join("resources");
            // Create directory if it doesn't exist
            if !host_resources.exists() {
                let _ = std::fs::create_dir_all(&host_resources);
            }
            if host_resources.exists() {
                args.push("-b".to_string());
                args.push(format!(
                    "{}:/root/.pick/resources",
                    host_resources.to_string_lossy()
                ));
            }
        }

        // Mount workspace if specified
        let workspace_mount = working_dir.or(self.config.workspace_dir.as_deref());
        if let Some(workspace) = workspace_mount {
            if workspace.exists() {
                args.push("-b".to_string());
                args.push(format!("{}:/workspace", workspace.to_string_lossy()));
            }
        }

        // Set working directory
        args.push("-w".to_string());
        if workspace_mount.is_some() {
            args.push("/workspace".to_string());
        } else {
            args.push("/root".to_string());
        }

        // Execute with bash
        args.push("/bin/bash".to_string());
        args.push("-c".to_string());
        args.push(cmd.to_string());

        // Spawn the process
        let mut command = Command::new(&self.proot_binary);
        command
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // Set environment variables
        for (key, value) in &self.config.env_vars {
            command.env(key, value);
        }

        // Kill the process if this future is dropped (job cancel, server
        // deadline or the timeout below); otherwise it outlives the job.
        //
        // KNOWN GAP (Strike48/matrix#4684): `kill_on_drop` SIGKILLs only the
        // `proot` process. proot runs the guest `bash -c "<cmd>"` and its tool
        // children under ptrace; when the tracer (proot) is killed the kernel
        // detaches the tracees, which are reparented to init and can keep
        // running — the same grandchild-leak the direct `sh -c` path had. The
        // robust fix is the one applied to the direct path: put proot in its own
        // process group (`setpgid` in `pre_exec`) and `killpg` the group on
        // drop/timeout. It is left as a follow-up for this backend because proot
        // execution cannot be exercised in CI here (no proot/BlackArch rootfs),
        // so the change would ship unverified. bwrap is unaffected (it uses
        // `--die-with-parent`). Tracked in
        // https://github.com/Strike48-public/pick/issues/603.
        command.kill_on_drop(true);
        let child = command.spawn().map_err(SandboxError::Io)?;

        // Wait with timeout. A timed-out run keeps what it printed before the
        // limit, flagged `timed_out`.
        let output = crate::desktop::wait_for_child_output_within(child, timeout).await?;
        Ok(output.into_result(start))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_proot_availability_check() {
        let config = SandboxConfig::default();
        let available = ProotExecutor::is_available(&config).await;
        println!("proot available: {}", available);
    }

    // SHA-256 of the 5 bytes "hello", precomputed:
    //   printf 'hello' | sha256sum
    #[cfg(target_os = "linux")]
    const HELLO_SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_sha256_accepts_matching_digest() {
        assert!(verify_sha256(b"hello", HELLO_SHA256, "x86_64").is_ok());
        // Case-insensitive hex comparison.
        assert!(verify_sha256(b"hello", &HELLO_SHA256.to_uppercase(), "x86_64").is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_sha256_rejects_mismatch() {
        let bad = "0000000000000000000000000000000000000000000000000000000000000000";
        assert!(verify_sha256(b"hello", bad, "x86_64").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_sha256_refuses_empty_pin() {
        // An unpinned checksum must fail closed, never run unverified.
        assert!(verify_sha256(b"hello", "", "x86_64").is_err());
    }

    // Guard the shipped pins: every PROOT_DOWNLOADS entry must carry a
    // well-formed (64-hex-char, lowercase) SHA-256. Catches a regression to the
    // empty placeholder or a truncated/typo'd hash at test time — before it
    // degrades the connector to "refuses to run an unverified binary" in the
    // field. (Does not fetch the network; it only asserts the pins are shaped
    // like real digests.)
    #[cfg(target_os = "linux")]
    #[test]
    fn every_proot_download_has_a_wellformed_pinned_sha256() {
        assert!(!PROOT_DOWNLOADS.is_empty(), "no proot downloads configured");
        for d in PROOT_DOWNLOADS {
            assert_eq!(
                d.sha256.len(),
                64,
                "proot ({}) SHA-256 must be 64 hex chars, got {}",
                d.arch,
                d.sha256.len()
            );
            assert!(
                d.sha256.chars().all(|c| c.is_ascii_hexdigit()),
                "proot ({}) SHA-256 has non-hex chars: {}",
                d.arch,
                d.sha256
            );
            assert!(
                d.sha256.chars().all(|c| !c.is_ascii_uppercase()),
                "proot ({}) SHA-256 should be lowercase hex",
                d.arch
            );
            // And it must actually satisfy verify_sha256's own well-formedness
            // path (non-empty pin) — i.e. it would not fail closed.
            let mismatch = verify_sha256(b"not the real binary", d.sha256, d.arch);
            assert!(
                matches!(mismatch, Err(SandboxError::Download(_))),
                "expected a mismatch error (pin is well-formed but data differs)"
            );
        }
    }

    /// A fetch that must not run: the test fails if the refresh downloads.
    #[cfg(target_os = "linux")]
    async fn fetch_must_not_run() -> SandboxResult<Vec<u8>> {
        panic!("the refresh fetched although nothing was stale");
    }

    #[cfg(target_os = "linux")]
    fn leftover_temp_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn saved_proot_with_another_checksum_is_replaced_by_the_pinned_build() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("proot");
        std::fs::write(&dest, b"an older build").unwrap();

        let replaced = refresh_stale_proot_with(&dest, HELLO_SHA256, "x86_64", || async {
            Ok(b"hello".to_vec())
        })
        .await;

        assert!(replaced);
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello");
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755, "the replacement must be executable");
        assert!(leftover_temp_files(dir.path()).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn saved_proot_with_the_pinned_checksum_is_reused_without_a_download() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("proot");
        std::fs::write(&dest, b"hello").unwrap();

        let replaced =
            refresh_stale_proot_with(&dest, HELLO_SHA256, "x86_64", fetch_must_not_run).await;

        assert!(!replaced);
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn missing_proot_is_not_downloaded_by_the_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("proot");

        let replaced =
            refresh_stale_proot_with(&dest, HELLO_SHA256, "x86_64", fetch_must_not_run).await;

        assert!(!replaced);
        assert!(!dest.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn saved_proot_is_not_stale_when_the_architecture_has_no_pin() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("proot");
        std::fs::write(&dest, b"an older build").unwrap();

        let replaced = refresh_stale_proot_with(&dest, "", "x86_64", fetch_must_not_run).await;

        assert!(!replaced);
        assert_eq!(std::fs::read(&dest).unwrap(), b"an older build");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn failed_download_keeps_the_saved_proot() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("proot");
        std::fs::write(&dest, b"an older build").unwrap();

        let replaced = refresh_stale_proot_with(&dest, HELLO_SHA256, "x86_64", || async {
            Err(SandboxError::Download("offline".to_string()))
        })
        .await;

        assert!(!replaced);
        assert_eq!(std::fs::read(&dest).unwrap(), b"an older build");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn download_that_fails_the_checksum_keeps_the_saved_proot() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("proot");
        std::fs::write(&dest, b"an older build").unwrap();

        let replaced = refresh_stale_proot_with(&dest, HELLO_SHA256, "x86_64", || async {
            Ok(b"not the pinned build".to_vec())
        })
        .await;

        assert!(!replaced);
        assert_eq!(std::fs::read(&dest).unwrap(), b"an older build");
        assert!(leftover_temp_files(dir.path()).is_empty());
    }

    /// Needs the network: downloads the real pinned build for this machine.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "downloads the pinned proot release"]
    async fn stale_proot_is_replaced_by_the_real_pinned_download() {
        let arch = std::env::consts::ARCH;
        let download = PROOT_DOWNLOADS
            .iter()
            .find(|d| d.arch == arch)
            .expect("a pinned proot for this architecture");
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("proot");
        std::fs::write(&dest, b"an older build").unwrap();

        let replaced =
            refresh_stale_proot_with(&dest, download.sha256, arch, || fetch_proot_bytes(download))
                .await;

        assert!(replaced);
        assert!(!saved_proot_is_stale(&dest, download.sha256).await);
        let version = std::process::Command::new(&dest)
            .arg("--version")
            .output()
            .expect("the replaced proot runs");
        assert!(version.status.success());
    }

    /// `echo` stands in for a proot too old to list the flag.
    #[tokio::test]
    async fn a_proot_without_kill_on_exit_is_recognized() {
        assert!(!accepts_kill_on_exit(Path::new("/bin/echo")).await);
        assert!(!accepts_kill_on_exit(Path::new("/nonexistent/proot")).await);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn install_creates_the_parent_folder_and_an_executable_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("bin").join("proot");

        install_proot_bytes(&dest, b"hello", HELLO_SHA256, "x86_64")
            .await
            .unwrap();

        assert_eq!(std::fs::read(&dest).unwrap(), b"hello");
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert!(leftover_temp_files(dest.parent().unwrap()).is_empty());
    }
}
