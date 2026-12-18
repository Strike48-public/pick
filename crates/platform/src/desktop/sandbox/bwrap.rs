//! Bubblewrap (bwrap) sandbox executor
//!
//! Uses Linux namespaces for lightweight containerization.
//! Requires bwrap binary and user namespace support.

use super::config::{SandboxConfig, SandboxError, SandboxResult};
use crate::traits::CommandResult;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio::sync::OnceCell;

/// Cached result of the real bwrap usability probe. Computing it spawns a
/// throwaway bwrap process, and `is_available()` is called frequently (per tool
/// install, per shell spawn, during backend detection), so we probe once per
/// process. Availability does not change over a run.
static BWRAP_USABLE: OnceCell<bool> = OnceCell::const_new();

/// Bubblewrap executor for Linux namespace-based sandboxing
pub struct BwrapExecutor {
    config: SandboxConfig,
}

impl BwrapExecutor {
    /// Create a new bwrap executor
    pub fn new(config: SandboxConfig) -> Self {
        Self { config }
    }

    /// Check if bwrap is available and *actually usable*.
    ///
    /// This is authoritative: it always confirms with a real `bwrap` spawn
    /// rather than trusting `unprivileged_userns_clone` alone. On Ubuntu 24.04+
    /// that sysctl reads `1` while `kernel.apparmor_restrict_unprivileged_userns`
    /// separately denies the uid-map setup, so a sysctl-only check reports bwrap
    /// as available when every real invocation fails with "setting up uid map:
    /// Permission denied" (see #238). Getting this right lets `detect_backend`
    /// pick proot for *all* execution paths (shell and tool installs), instead of
    /// each path having to recover from a bwrap that never worked.
    pub async fn is_available() -> bool {
        *BWRAP_USABLE
            .get_or_init(|| async {
                // Cheap pre-filter: no binary => definitely unavailable.
                if !Self::bwrap_exists().await {
                    tracing::debug!("bwrap binary not found");
                    return false;
                }
                // Authoritative: attempt a real (unprivileged, uid-mapping) spawn.
                // This is the exact operation that AppArmor blocks, so it is the
                // only reliable signal.
                let usable = Self::test_bwrap().await;
                if !usable {
                    tracing::info!(
                        "bwrap present but not usable (user-namespace/uid-map setup denied); \
                         treating as unavailable so proot is used instead"
                    );
                }
                usable
            })
            .await
    }

    /// Check if bwrap binary exists
    async fn bwrap_exists() -> bool {
        Command::new("which")
            .arg("bwrap")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Test if bwrap can actually run an unprivileged user namespace.
    ///
    /// Uses `--unshare-user --uid 0 --gid 0` so the probe exercises the exact
    /// uid-map setup that real sandbox commands need — a plain `--ro-bind`
    /// invocation would succeed even where uid mapping is denied, giving a false
    /// positive on AppArmor-restricted hosts (#238).
    async fn test_bwrap() -> bool {
        Command::new("bwrap")
            .args([
                "--unshare-user",
                "--uid",
                "0",
                "--gid",
                "0",
                "--ro-bind",
                "/",
                "/",
                "true",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Execute a command inside the bwrap sandbox
    ///
    /// `known_secrets` are the credentials in `cmd` (an injected
    /// differential-authz identity, pick#314, or a tool's own password, hash,
    /// cookie or token); they are used ONLY to redact the inner-command log
    /// line below by value (pick#335). They do not affect execution.
    pub async fn execute(
        &self,
        cmd: &str,
        timeout: Duration,
        working_dir: Option<&Path>,
        known_secrets: &[&str],
    ) -> SandboxResult<CommandResult> {
        let rootfs = self.config.rootfs_dir();
        if !rootfs.join("bin").join("sh").exists() {
            return Err(SandboxError::RootfsSetupFailed(
                "Rootfs not initialized".to_string(),
            ));
        }

        super::rootfs::replace_resolv_conf_link(&rootfs);

        let start = Instant::now();

        // Check if we're running as real root (sudo) — skip user namespace, add
        // capabilities. Use geteuid(2) via the shared helper rather than shelling
        // out to `id -u`: this gate unlocks `--cap-add ALL`, so it must not be
        // spoofable by a planted `id` on PATH (see #238 review).
        let is_root = super::is_effective_root();

        let mut bwrap_args = vec![
            "--bind".to_string(),
            rootfs.to_string_lossy().to_string(),
            "/".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
            "--proc".to_string(),
            "/proc".to_string(),
            "--ro-bind".to_string(),
            "/etc/resolv.conf".to_string(),
            "/etc/resolv.conf".to_string(),
        ];

        if is_root {
            // Real root: grant all capabilities for raw sockets etc.
            bwrap_args.push("--cap-add".to_string());
            bwrap_args.push("ALL".to_string());
            tracing::info!("[bwrap::execute] Running as root with --cap-add ALL");
        } else {
            // Unprivileged: use user namespace to fake root
            bwrap_args.push("--unshare-user".to_string());
            bwrap_args.push("--uid".to_string());
            bwrap_args.push("0".to_string());
            bwrap_args.push("--gid".to_string());
            bwrap_args.push("0".to_string());
        }

        // Network access
        if self.config.network_access {
            bwrap_args.push("--share-net".to_string());
        } else {
            bwrap_args.push("--unshare-net".to_string());
        }

        // Mount workspace if specified
        let workspace_mount = working_dir.or(self.config.workspace_dir.as_deref());
        if let Some(workspace) = workspace_mount {
            if workspace.exists() {
                bwrap_args.push("--bind".to_string());
                bwrap_args.push(workspace.to_string_lossy().to_string());
                bwrap_args.push("/workspace".to_string());
            }
        }

        // Set working directory
        bwrap_args.push("--chdir".to_string());
        if workspace_mount.is_some() {
            bwrap_args.push("/workspace".to_string());
        } else {
            bwrap_args.push("/root".to_string());
        }

        bwrap_args.push("--die-with-parent".to_string());

        // Set environment variables
        for (key, value) in &self.config.env_vars {
            bwrap_args.push("--setenv".to_string());
            bwrap_args.push(key.clone());
            bwrap_args.push(value.clone());
        }

        // Execute with bash
        bwrap_args.push("/bin/bash".to_string());
        bwrap_args.push("-c".to_string());
        bwrap_args.push(cmd.to_string());

        // pick#335: this line used to log the raw inner command at info, which
        // on an identity run carried the injected credential VERBATIM into every
        // log sink (this site predates the redaction added to command.rs and was
        // missed by it). Redact by value when the secret is known, then by
        // pattern as defense in depth; non-secret structure stays visible.
        tracing::info!(
            "[bwrap::execute] inner cmd passed to /bin/bash -c (redacted): {:?}",
            pentest_core::provenance::redact_arg(cmd, known_secrets)
        );

        let mut command = Command::new("bwrap");
        command.args(&bwrap_args);

        command.stdout(Stdio::piped()).stderr(Stdio::piped());

        // Kill the process if this future is dropped (job cancel, server
        // deadline or the timeout below); otherwise it outlives the job.
        command.kill_on_drop(true);
        let child = command.spawn().map_err(SandboxError::Io)?;

        // Wait with timeout. A timed-out run keeps what it printed before the
        // limit, flagged `timed_out`; the process dies with its parent
        // (`--die-with-parent`) when the child handle is dropped.
        let output = crate::desktop::wait_for_child_output_within(child, timeout).await?;
        // Redact captured child output before logging (pick#335 review:
        // on an identity run curl -v reflects the injected Authorization
        // header into stderr, landing in the same sinks as argv logs).
        let stdout_head = log_head(&output.stdout, known_secrets);
        let stderr_head = log_head(&output.stderr, known_secrets);
        tracing::info!(
            "[bwrap::execute] exit_code={} timed_out={} stdout_len={} stderr_len={} stdout={:?} stderr={:?}",
            output.exit_code,
            output.timed_out,
            output.stdout.len(),
            output.stderr.len(),
            stdout_head,
            stderr_head,
        );
        Ok(output.into_result(start))
    }
}

/// The first 500 bytes of command output, redacted, for the log line.
///
/// The scrub runs on a window long enough to hold any known secret that starts
/// before the cut, and the cut comes after it, so a secret that straddles the
/// cut is not left behind as an unmatched prefix (pick#685).
fn log_head(output: &str, known_secrets: &[&str]) -> String {
    const HEAD: usize = 500;
    let longest = known_secrets.iter().map(|s| s.len()).max().unwrap_or(0);
    let window = &output[..output.floor_char_boundary(HEAD + longest)];
    let scrubbed = pentest_core::provenance::redact_arg(window, known_secrets);
    scrubbed[..scrubbed.floor_char_boundary(HEAD)].to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn log_head_scrubs_a_secret_that_straddles_the_cut() {
        let secret = "Summer2024x";
        // Spaced filler: one unbroken run would itself match the long-token
        // pattern and be replaced.
        let filler = "ab ".repeat(165);
        let output = format!("{filler}{secret} and more");
        let head = super::log_head(&output, &[secret]);
        assert!(head.starts_with(&filler), "filler kept: {head}");
        assert!(!head.contains("Summ"), "secret prefix survived: {head}");
        assert_eq!(head.len(), 500, "still cut at 500 bytes");
    }

    use super::*;

    #[tokio::test]
    async fn test_bwrap_availability_check() {
        // This test just checks the availability function runs
        let available = BwrapExecutor::is_available().await;
        println!("bwrap available: {}", available);
    }

    /// pick#699: the link has to be gone before bwrap is spawned. The fake
    /// rootfs cannot run a command, so only the state on disk is checked.
    #[cfg(unix)]
    #[tokio::test]
    async fn execute_replaces_a_resolv_conf_link_before_it_spawns_bwrap() {
        let tmp = tempfile::tempdir().unwrap();
        let config = SandboxConfig {
            data_dir: tmp.path().to_path_buf(),
            workspace_dir: None,
            preferred_backend: None,
            network_access: false,
            env_vars: vec![],
        };
        let rootfs = config.rootfs_dir();
        std::fs::create_dir_all(rootfs.join("bin")).unwrap();
        std::fs::create_dir_all(rootfs.join("etc")).unwrap();
        std::fs::write(rootfs.join("bin/sh"), "").unwrap();
        let resolv = rootfs.join("etc/resolv.conf");
        std::os::unix::fs::symlink("/run/systemd/resolve/resolv.conf", &resolv).unwrap();

        let _ = BwrapExecutor::new(config)
            .execute("true", Duration::from_secs(5), None, &[])
            .await;

        assert!(std::fs::symlink_metadata(&resolv)
            .unwrap()
            .file_type()
            .is_file());
    }
}
