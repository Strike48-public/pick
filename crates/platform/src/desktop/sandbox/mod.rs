//! Sandbox execution environment for desktop platforms
//!
//! Provides a sandboxed BlackArch Linux environment for executing
//! penetration testing commands. Uses bubblewrap (Linux namespaces)
//! as the primary backend, with proot as a universal fallback.

mod arch;
pub mod bwrap;
pub mod config;
pub mod docker;
pub mod probe;
pub mod proot;
pub mod rootfs;
mod setup_step;
pub mod wsl;
pub mod wsl_install;

use crate::traits::CommandResult;
use config::{SandboxBackend, SandboxConfig, SandboxError, SandboxResult};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::OnceCell;

/// Global sandbox manager instance
static SANDBOX_MANAGER: OnceCell<Arc<SandboxManager>> = OnceCell::const_new();

/// Return true if the current process is running as (effective) root.
///
/// Uses `geteuid(2)` directly rather than shelling out to `id -u`. The syscall
/// cannot be spoofed via `PATH` (an attacker-planted `id` on `PATH` printing
/// `0` previously could have flipped this to "root" and unlocked the
/// bwrap `--cap-add ALL` path), it never forks, and it can't fail. On non-Unix
/// desktops there is no uid concept, so we report non-root.
///
/// Shared with [`bwrap::BwrapExecutor::execute`], which uses the same check to
/// gate the `--cap-add ALL` capability grant — that gate is the one that most
/// needs a non-spoofable root check.
pub(crate) fn is_effective_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` is always safe to call — it takes no arguments,
        // reads no memory, and cannot fail (POSIX guarantees success).
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Decide the preferred sandbox backend based on privilege level.
///
/// - **root** -> force bwrap. Only root can grant real capabilities
///   (raw sockets via `--cap-add ALL`), and bwrap is the desktop backend
///   that carries them. Gated to Linux: bwrap is Linux-only, so on other
///   platforms we leave the preference unset and let `detect_backend` pick
///   the right backend (WSL, Docker, ...) instead of pinning an unavailable
///   one and logging a spurious "preferred backend not available" warning.
/// - **non-root** -> `None` (no forced preference). `detect_backend` then
///   auto-detects, and it prefers bwrap (fast native namespaces, works with
///   portable-pty) and uses proot only as a fallback when bwrap is
///   unavailable. This is the correct behavior even when the user selected
///   the "Proot" shell mode: that toggle means "run sandboxed" (vs "run on
///   the host"), not "use the proot binary specifically" — the UI never
///   exposes a bwrap-vs-proot choice. Pinning proot here is what broke the
///   interactive PTY shell with EACCES on non-root Linux desktops (see #238).
///
/// The residual risk of preferring bwrap — a host where bwrap passes
/// `is_available()` but fails to spawn at runtime — is covered by the
/// interactive shell's symmetric spawn fallback (bwrap <-> proot on EACCES),
/// so neither backend hard-fails when the other is usable.
fn preferred_backend_for(is_root: bool) -> Option<SandboxBackend> {
    if is_root {
        #[cfg(target_os = "linux")]
        {
            return Some(SandboxBackend::Bwrap);
        }
        #[cfg(not(target_os = "linux"))]
        {
            return None;
        }
    }
    None
}

/// The active backend if the sandbox manager has already initialized, without
/// initializing it. [`get_sandbox_manager`] can download proot or start
/// Docker/WSL on first call, which a read-only caller such as diagnostics must
/// not trigger.
pub fn current_backend() -> Option<config::SandboxBackend> {
    SANDBOX_MANAGER.get().map(|manager| manager.backend())
}

/// The backend that confines tool commands to their own workspace right now,
/// or `None` when commands run on the host (sandbox off), the manager has not
/// initialized yet, its environment has not been verified usable (see
/// [`verified_backend`]), or the backend leaves the host disk visible (WSL).
/// Fails closed: only a known, confining, verified backend counts. Like
/// [`current_backend`], it never initializes the manager.
pub fn workspace_confining_backend() -> Option<SandboxBackend> {
    confining(
        super::command::is_sandbox_enabled(),
        verified_backend(SANDBOX_MANAGER.get().map(Arc::as_ref)),
    )
}

/// The manager's backend, but only once a command has run on it (see
/// [`SandboxManager::verify`]). A backend whose environment cannot run a
/// command (the rootfs failed to extract, the Docker image or WSL distro is
/// missing, bwrap cannot create its namespaces) does not count: every command
/// on it fails, so it confines nothing usable and Pick must not claim
/// engagement isolation for it.
fn verified_backend(manager: Option<&SandboxManager>) -> Option<SandboxBackend> {
    manager.and_then(SandboxManager::verified_backend)
}

/// Initialize the sandbox manager, set up its environment now (for bwrap and
/// proot, download and provision the rootfs) instead of on the first tool
/// call, and run a command through it ([`SandboxManager::verify`]). Returns
/// the backend once a command ran on it. Pick calls this at connector start
/// when the sandbox is on, so it can advertise engagement isolation without
/// waiting for a call, and so a sandbox that cannot work is reported at start
/// rather than on every call.
pub async fn warm_up() -> SandboxResult<SandboxBackend> {
    let manager = get_sandbox_manager().await?;
    manager.verify().await
}

/// The command [`SandboxManager::verify`] runs to prove a backend can run
/// commands: `true`, through the same executor as tool calls.
const VERIFY_COMMAND: &str = "true";

/// How long the verification command may take. Generous: a cold WSL distro or
/// a `docker run` can take several seconds to start.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a tool call waits for a rootfs setup before it is told that the
/// sandbox is still being set up. A first setup takes minutes; a tool call that
/// waited for it would only hit its caller's own time limit, with no reason
/// given (pick#719).
const SETUP_GRACE: Duration = Duration::from_secs(20);

/// The outcome of running [`VERIFY_COMMAND`] on one backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Verification {
    backend: SandboxBackend,
    /// The command exited 0 (and did not time out).
    ran: bool,
}

fn confining(enabled: bool, backend: Option<SandboxBackend>) -> Option<SandboxBackend> {
    backend.filter(|backend| enabled && backend.confines_workspace())
}

/// Get or initialize the global sandbox manager
pub async fn get_sandbox_manager() -> SandboxResult<Arc<SandboxManager>> {
    tracing::debug!("[get_sandbox_manager] Attempting to get or initialize sandbox manager");
    let result = SANDBOX_MANAGER
        .get_or_try_init(|| async {
            tracing::info!("[get_sandbox_manager] Initializing new sandbox manager...");
            let mut config = SandboxConfig::default();

            // Choose the preferred backend from privilege level (see
            // `preferred_backend_for`). As real root we force bwrap for real
            // capabilities (raw sockets via --cap-add ALL). As non-root we leave
            // the preference unset so detect_backend auto-detects, preferring
            // bwrap and using proot only as a fallback. The interactive PTY
            // shell's symmetric EACCES fallback (see #238) rescues the rare case
            // where the selected backend can't actually spawn.
            let is_root = is_effective_root();
            config.preferred_backend = preferred_backend_for(is_root);
            tracing::info!(
                "[get_sandbox_manager] is_root={is_root} -> preferred_backend={:?}",
                config.preferred_backend
            );
            tracing::debug!(
                "[get_sandbox_manager] Config: data_dir={:?}, preferred_backend={:?}",
                config.data_dir,
                config.preferred_backend
            );
            let manager = SandboxManager::new(config).await?;
            tracing::info!("[get_sandbox_manager] Sandbox manager initialized successfully");
            Ok(Arc::new(manager))
        })
        .await
        .cloned();

    match &result {
        Ok(mgr) => tracing::debug!(
            "[get_sandbox_manager] Returning sandbox manager (backend={:?})",
            mgr.backend()
        ),
        Err(e) => tracing::error!("[get_sandbox_manager] Failed to initialize: {}", e),
    }
    result
}

/// Sandbox manager that orchestrates sandbox backend and rootfs
pub struct SandboxManager {
    config: SandboxConfig,
    rootfs_manager: rootfs::RootfsManager,
    state: Mutex<ManagerState>,
    /// The last [`VERIFY_COMMAND`] outcome, and the backend it ran on; a tool
    /// command that exits 0 also records the backend as verified. Only a
    /// command that ran on the current backend counts as verified (read by
    /// [`workspace_confining_backend`]); a backend switch or a failed setup
    /// clears it.
    verification: Mutex<Option<Verification>>,
    /// [`SETUP_GRACE`], shorter in tests.
    setup_grace: Duration,
}

#[derive(Debug)]
struct ManagerState {
    backend: SandboxBackend,
}

impl SandboxManager {
    fn lock_state(&self) -> SandboxResult<MutexGuard<'_, ManagerState>> {
        self.state
            .lock()
            .map_err(|e| SandboxError::StateLockPoisoned(e.to_string()))
    }

    /// Create a new sandbox manager with auto-detected backend
    pub async fn new(config: SandboxConfig) -> SandboxResult<Self> {
        let backend = Self::detect_backend(&config).await?;

        tracing::info!("Using sandbox backend: {}", backend);

        let rootfs_manager = rootfs::RootfsManager::new(config.clone());

        let state = Mutex::new(ManagerState { backend });

        Ok(Self {
            config,
            rootfs_manager,
            state,
            verification: Mutex::new(None),
            setup_grace: SETUP_GRACE,
        })
    }

    /// Build a manager pinned to `backend` without running backend detection.
    ///
    /// `new()` goes through `detect_backend`, which probes/downloads real
    /// backends and thus forces the fallback-propagation tests to be
    /// `#[ignore]`d (no green signal on CI). The `try_fallback_to` / `backend`
    /// logic is pure mutex-state mutation and does not depend on rootfs or a
    /// real executor, so this constructor lets those tests run in CI.
    #[cfg(test)]
    fn with_backend_for_test(backend: SandboxBackend) -> Self {
        Self::with_config_for_test(backend, SandboxConfig::default())
    }

    #[cfg(test)]
    fn with_config_for_test(backend: SandboxBackend, config: SandboxConfig) -> Self {
        let rootfs_manager = rootfs::RootfsManager::new(config.clone());
        Self {
            config,
            rootfs_manager,
            state: Mutex::new(ManagerState { backend }),
            verification: Mutex::new(None),
            setup_grace: SETUP_GRACE,
        }
    }

    /// Detect the best available sandbox backend
    ///
    /// Prefers bwrap on desktop for performance (native namespaces vs ptrace).
    /// Note: Raw sockets (CAP_NET_RAW) don't work in unprivileged sandboxes with either
    /// bwrap or proot. Tools like nmap -sS require actual root or setuid binaries.
    async fn detect_backend(config: &SandboxConfig) -> SandboxResult<SandboxBackend> {
        tracing::debug!(
            "[detect_backend] Starting backend detection, preferred={:?}",
            config.preferred_backend
        );

        // A proot saved by an older Pick may not be the pinned build. Replace it
        // before any backend is chosen: the proot paths below reuse the saved
        // file as it is.
        proot::ProotExecutor::refresh_stale_proot(config).await;

        if let Some(preferred) = config.preferred_backend {
            tracing::debug!("[detect_backend] Checking preferred backend: {}", preferred);
            match preferred {
                SandboxBackend::Bwrap if bwrap::BwrapExecutor::is_available().await => {
                    tracing::info!("[detect_backend] Using preferred backend: bwrap");
                    return Ok(SandboxBackend::Bwrap);
                }
                SandboxBackend::Proot if proot::ProotExecutor::is_available(config).await => {
                    tracing::info!("[detect_backend] Using preferred backend: proot");
                    return Ok(SandboxBackend::Proot);
                }
                SandboxBackend::Wsl if wsl::WslExecutor::is_available().await => {
                    tracing::info!("[detect_backend] Using preferred backend: wsl");
                    return Ok(SandboxBackend::Wsl);
                }
                SandboxBackend::Docker if docker::DockerExecutor::is_available().await => {
                    tracing::info!("[detect_backend] Using preferred backend: docker");
                    return Ok(SandboxBackend::Docker);
                }
                _ => {
                    tracing::warn!(
                        "[detect_backend] Preferred backend {} not available, auto-detecting",
                        preferred
                    );
                }
            }
        }

        // On Windows, prefer WSL2
        #[cfg(target_os = "windows")]
        {
            tracing::debug!("[detect_backend] Checking if WSL2 is available...");
            if wsl::WslExecutor::is_available().await {
                tracing::info!("[detect_backend] Detected WSL2, using it as backend");
                return Ok(SandboxBackend::Wsl);
            }
            tracing::debug!("[detect_backend] WSL2 not available");
        }

        // Prefer bwrap on desktop - it works with portable-pty and pacman
        tracing::debug!("[detect_backend] Checking if bwrap is available...");
        if bwrap::BwrapExecutor::is_available().await {
            tracing::info!("[detect_backend] Detected bwrap, using it as backend");
            return Ok(SandboxBackend::Bwrap);
        }
        tracing::debug!("[detect_backend] bwrap not available");

        // On Linux, prefer proot over Docker. proot uses ptrace (no per-command
        // container spin-up), works on normal desktops that lack Docker, and fits
        // the connector's many-small-commands pattern; selecting Docker here means
        // a `docker run` per `which`/tool probe. Docker stays as the last-resort
        // Linux fallback below. This block is Linux-only because proot is a Linux
        // ELF binary — other platforms (macOS) fall through to Docker.
        #[cfg(target_os = "linux")]
        {
            tracing::debug!("[detect_backend] Checking if proot is available...");
            if proot::ProotExecutor::is_available(config).await {
                tracing::info!("[detect_backend] Detected proot, using it as backend");
                return Ok(SandboxBackend::Proot);
            }
            tracing::debug!("[detect_backend] proot not available locally");

            // Download proot as the final local option before falling to Docker.
            tracing::info!("[detect_backend] proot not local, attempting to download proot...");
            if proot::ProotExecutor::download_proot(config).await.is_ok() {
                tracing::info!("[detect_backend] proot downloaded successfully");
                return Ok(SandboxBackend::Proot);
            }
            tracing::error!("[detect_backend] Failed to download proot");
        }

        // Docker: last-resort backend on Linux, and the primary sandbox on macOS
        // (where proot, a Linux ELF, cannot run). Works on any platform with a
        // running Docker daemon.
        tracing::debug!("[detect_backend] Checking if Docker is available...");
        if docker::DockerExecutor::is_available().await {
            tracing::info!("[detect_backend] Detected Docker, using it as backend");
            return Ok(SandboxBackend::Docker);
        }
        tracing::debug!("[detect_backend] Docker not available");

        #[cfg(target_os = "macos")]
        tracing::error!(
            "[detect_backend] No sandbox backend available on macOS. Docker is required — install Docker Desktop, OrbStack, or colima and ensure the daemon is running."
        );
        #[cfg(not(target_os = "macos"))]
        tracing::error!(
            "[detect_backend] No sandbox backend available (tried bwrap, docker, proot, wsl)"
        );
        Err(SandboxError::NoBackendAvailable)
    }

    /// Check if the sandbox is ready (rootfs initialized)
    pub fn is_ready(&self) -> bool {
        self.rootfs_manager.is_ready()
    }

    /// Get the current backend type.
    ///
    /// Infallible for caller convenience (spawn dispatch, logging). The only
    /// failure mode is a poisoned state lock, which is currently unreachable
    /// (no critical section can panic). If it ever happens we log loudly and
    /// fall back to `Bwrap` rather than fabricating it silently — the sibling
    /// `execute()`/`ensure_ready()` propagate the same poison via `?`.
    pub fn backend(&self) -> SandboxBackend {
        match self.lock_state() {
            Ok(state) => state.backend,
            Err(e) => {
                tracing::error!(
                    "[SandboxManager::backend] state lock poisoned ({e}); defaulting to Bwrap"
                );
                SandboxBackend::Bwrap
            }
        }
    }

    /// Attempt to switch the sandbox backend at runtime.
    ///
    /// This is called when the interactive PTY shell falls back from the
    /// originally selected backend (e.g. bwrap) to its namespace sibling
    /// (e.g. proot) after an EACCES spawn failure. Swapping here keeps the
    /// global manager in sync with the backend the shell is actually using,
    /// so non-interactive `execute_command` dispatch agrees with the
    /// interactive session.
    ///
    /// The swap is best-effort: if the caller is already on `new_backend`,
    /// this returns `Ok(())` immediately. Otherwise it updates the stored
    /// backend. If the update fails (e.g. lock poisoned), the manager is left
    /// on the original backend and the error is returned.
    ///
    /// The caller is responsible for having verified that `new_backend` can
    /// actually spawn (the PTY shell only calls this after a successful
    /// fallback spawn); this method just records that decision globally and
    /// performs no availability probe of its own.
    pub fn try_fallback_to(&self, new_backend: SandboxBackend) -> SandboxResult<()> {
        let mut state = self.lock_state()?;
        if state.backend == new_backend {
            return Ok(());
        }
        state.backend = new_backend;
        drop(state);
        // No command has run on the new backend yet; it counts as verified
        // once one does.
        self.set_verification(None);
        Ok(())
    }

    /// The backend a command was verified to run on ([`Self::verify`]), if it
    /// is still the current one. `None` before the first verification, after
    /// a failed one, after a failed setup, and after a switch to a backend
    /// that has not been verified.
    pub fn verified_backend(&self) -> Option<SandboxBackend> {
        let verification = self.verification()?;
        (verification.ran && verification.backend == self.backend()).then_some(verification.backend)
    }

    /// Whether a command was verified to run on the current backend
    /// ([`Self::verified_backend`]).
    pub fn is_verified(&self) -> bool {
        self.verified_backend().is_some()
    }

    fn verification(&self) -> Option<Verification> {
        match self.verification.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    fn set_verification(&self, verification: Option<Verification>) {
        match self.verification.lock() {
            Ok(mut guard) => *guard = verification,
            Err(poisoned) => *poisoned.into_inner() = verification,
        }
    }

    /// Set the environment up ([`Self::ensure_ready`]) and prove that a
    /// command runs on it: run [`VERIFY_COMMAND`] through the same executor as
    /// tool calls and count the backend as verified only when it exits 0.
    /// Setting up only proves the rootfs files are there; on a host where the
    /// executor cannot start (root without SYS_ADMIN: bwrap's availability
    /// probe passes with `--unshare-user`, but real commands as root leave that
    /// out and fail to create the namespace) every command still fails.
    ///
    /// Cached per backend: once a command ran on the current backend this
    /// does not run it again. Returns the verified backend, or why it is not.
    pub async fn verify(&self) -> SandboxResult<SandboxBackend> {
        self.verify_with(|backend| async move {
            self.run_on(backend, VERIFY_COMMAND, VERIFY_TIMEOUT, None, &[])
                .await
        })
        .await
    }

    /// [`Self::verify`] with the command runner passed in, so tests can stand
    /// in for an executor.
    async fn verify_with<F, Fut>(&self, run: F) -> SandboxResult<SandboxBackend>
    where
        F: FnOnce(SandboxBackend) -> Fut,
        Fut: std::future::Future<Output = SandboxResult<CommandResult>>,
    {
        let backend = self.backend();
        self.ensure_ready().await?;
        if self.verified_backend() == Some(backend) {
            return Ok(backend);
        }
        let outcome = run(backend).await;
        let ran = matches!(&outcome, Ok(r) if r.exit_code == 0 && !r.timed_out);
        // Recorded for the backend the command ran on: if the manager switched
        // backends meanwhile (a setup that started on bwrap and finished after
        // the PTY shell's switch to proot), the current backend is not the one
        // that ran it, so it does not count as verified.
        self.set_verification(Some(Verification { backend, ran }));
        if !ran {
            let detail = match &outcome {
                Ok(r) if r.timed_out => {
                    format!(
                        "`{VERIFY_COMMAND}` timed out after {}s",
                        VERIFY_TIMEOUT.as_secs()
                    )
                }
                Ok(r) => format!(
                    "`{VERIFY_COMMAND}` exited {}: {}",
                    r.exit_code,
                    r.stderr.trim()
                ),
                Err(e) => format!("`{VERIFY_COMMAND}` could not start: {e}"),
            };
            tracing::error!(
                "[SandboxManager::verify] the {backend} sandbox cannot run commands: {detail}"
            );
            return Err(SandboxError::NotVerified(format!("{backend}: {detail}")));
        }
        match self.verified_backend() {
            Some(verified) => {
                tracing::info!("[SandboxManager::verify] a command ran on the {verified} sandbox");
                Ok(verified)
            }
            None => Err(SandboxError::NotVerified(format!(
                "the sandbox switched from {backend} to {} while {backend} was being verified",
                self.backend()
            ))),
        }
    }

    /// Ensure the sandbox environment is fully set up. A failure, including
    /// one after an earlier success, clears the verification
    /// ([`Self::verified_backend`]) until a command runs again.
    pub async fn ensure_ready(&self) -> SandboxResult<()> {
        let result = self.set_up().await;
        if let Err(e) = &result {
            self.set_verification(None);
            tracing::error!(
                "[SandboxManager::ensure_ready] sandbox environment is not usable; commands fail closed: {e}"
            );
        }
        result
    }

    /// [`Self::ensure_ready`] for a tool call: waits at most the setup grace
    /// for the rootfs, then returns [`SandboxError::SettingUp`]. The setup goes
    /// on without the caller. Docker and WSL have no rootfs here and are waited
    /// for as before.
    async fn ensure_ready_for_call(&self) -> SandboxResult<()> {
        let uses_rootfs = matches!(
            self.lock_state()?.backend,
            SandboxBackend::Bwrap | SandboxBackend::Proot
        );
        if !uses_rootfs || self.is_ready() {
            return self.ensure_ready().await;
        }
        tokio::time::timeout(self.setup_grace, self.ensure_ready())
            .await
            .unwrap_or_else(|_| {
                Err(SandboxError::SettingUp {
                    last_failure: self.rootfs_manager.last_failure(),
                })
            })
    }

    async fn set_up(&self) -> SandboxResult<()> {
        let backend = self.lock_state()?.backend;

        match backend {
            SandboxBackend::Docker => {
                let docker = docker::DockerExecutor::new(self.config.clone());
                docker.ensure_image().await?;
                tracing::info!("[SandboxManager::ensure_ready] Docker image ready");
                Ok(())
            }
            SandboxBackend::Wsl => {
                let wsl = wsl::WslExecutor::new(self.config.clone());
                wsl.ensure_distro().await?;
                let marker_path = self.config.data_dir.join(".wsl-ready");
                if !marker_path.exists() {
                    let distro_name = self.config.wsl_distro_name();
                    match std::fs::write(&marker_path, distro_name) {
                        Ok(()) => tracing::info!(
                            "[SandboxManager::ensure_ready] Wrote WSL ready marker at {}",
                            marker_path.display()
                        ),
                        Err(e) => tracing::warn!(
                            "[SandboxManager::ensure_ready] Failed to write WSL ready marker: {e}"
                        ),
                    }
                }
                tracing::info!("[SandboxManager::ensure_ready] WSL distro ready");
                Ok(())
            }
            _ => {
                if !self.is_ready() {
                    tracing::warn!(
                        "[SandboxManager::ensure_ready] Rootfs not ready, downloading now..."
                    );
                    self.rootfs_manager.ensure_rootfs().await?;
                    tracing::info!("[SandboxManager::ensure_ready] Rootfs setup complete");
                } else {
                    tracing::debug!("[SandboxManager::ensure_ready] Rootfs already ready");
                }

                // The Arch bootstrap packs the rootfs ROOT dir as mode 0555, and pacman
                // provisioning (arch-chroot/bwrap running the `filesystem` package) can
                // re-assert that mode. But bwrap must create mount points (/proc, /dev,
                // /tmp) directly inside the bind root at spawn, and pacman must write
                // `.rootfs_version` / its DB there — a read-only root makes every command
                // fail with EPERM. Restore owner-write on the root each time we're about
                // to run, since provisioning may have reset it (bwrap only; WSL/Docker
                // manage their own filesystems and returned above).
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let root = self.config.rootfs_dir();
                    if let Ok(meta) = std::fs::metadata(&root) {
                        let mode = meta.permissions().mode();
                        if mode & 0o200 == 0 {
                            let mut perms = meta.permissions();
                            perms.set_mode(mode | 0o700);
                            if let Err(e) = std::fs::set_permissions(&root, perms) {
                                tracing::warn!(
                                    "[SandboxManager::ensure_ready] could not make rootfs root writable: {e}"
                                );
                            }
                        }
                    }
                }

                // Clear a stale pacman lock left by a previously-killed run (a scan whose
                // pacman was interrupted by a timeout/crash leaves `/var/lib/pacman/db.lck`
                // behind, which wedges EVERY later `pacman` with "unable to lock database"
                // until it's removed). pacman itself never auto-clears it. The interactive
                // PTY shell already does this; do it here too so the command-execution path
                // (execute_command -> tools) self-heals. Safe because SandboxManager runs
                // one command at a time and provisioning is serialized by SETUP_LOCK.
                let stale_lock = self.config.rootfs_dir().join("var/lib/pacman/db.lck");
                if stale_lock.exists() {
                    tracing::warn!(
                        "[SandboxManager::ensure_ready] Removing stale pacman lock {}",
                        stale_lock.display()
                    );
                    let _ = std::fs::remove_file(&stale_lock);
                }
                Ok(())
            }
        }
    }

    /// Execute a command in the sandbox
    ///
    /// `known_secrets` (the credentials in `cmd`: an injected differential-authz
    /// identity, pick#314, or a tool's own password, hash, cookie or token) are
    /// threaded through so executors that log the inner command can redact them
    /// BY VALUE from their tracing output (pick#335). They do not affect
    /// execution.
    pub async fn execute(
        &self,
        cmd: &str,
        timeout: Duration,
        working_dir: Option<&Path>,
        known_secrets: &[&str],
    ) -> SandboxResult<CommandResult> {
        tracing::debug!(
            "[SandboxManager::execute] Ensuring rootfs is ready for command: {}",
            pentest_core::provenance::redact_arg(cmd, known_secrets)
        );
        self.execute_with(
            || self.verify(),
            |backend| self.run_on(backend, cmd, timeout, working_dir, known_secrets),
        )
        .await
    }

    /// [`Self::execute`] with the verification and the command runner passed
    /// in, so tests can stand in for an executor.
    async fn execute_with<V, VFut, R, RFut>(
        &self,
        verify: V,
        run: R,
    ) -> SandboxResult<CommandResult>
    where
        V: FnOnce() -> VFut,
        VFut: std::future::Future<Output = SandboxResult<SandboxBackend>>,
        R: FnOnce(SandboxBackend) -> RFut,
        RFut: std::future::Future<Output = SandboxResult<CommandResult>>,
    {
        self.ensure_ready_for_call().await?;

        // Read the backend once and dispatch on that snapshot, so a concurrent
        // `try_fallback_to` cannot flip the value between the log line and the
        // match arm.
        let backend = self.lock_state()?.backend;

        // A backend nobody has checked yet (the sandbox was switched on after
        // start, so warm-up did not run): check it once, so engagement
        // isolation is advertised only for a backend a command ran on. The
        // outcome is cached per backend, success or failure, so this runs at
        // most once per backend; the tool command runs either way.
        if self.verification().map(|v| v.backend) != Some(backend) {
            let _ = verify().await;
        }

        tracing::debug!(
            "[SandboxManager::execute] Rootfs ready, executing command with backend: {backend}"
        );
        let result = run(backend).await;
        // A tool command that exits 0 ran through this backend's executor,
        // which is what the check proves. So it verifies the backend too: a
        // check that failed only because it was slow (a cold start past
        // VERIFY_TIMEOUT) does not keep isolation off until restart.
        if matches!(&result, Ok(r) if r.exit_code == 0 && !r.timed_out) {
            self.record_command_ran(backend);
        }
        result
    }

    /// Count `backend` as verified because a command exited 0 on it, unless
    /// the manager has switched away from it meanwhile.
    fn record_command_ran(&self, backend: SandboxBackend) {
        let verified = Some(Verification { backend, ran: true });
        let mut guard = match self.verification.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if *guard == verified || self.backend() != backend {
            return;
        }
        *guard = verified;
        drop(guard);
        tracing::info!(
            "[SandboxManager::execute] a command ran on the {backend} sandbox; it counts as verified"
        );
    }

    /// Run `cmd` on `backend`'s executor: the one dispatch shared by tool
    /// calls ([`Self::execute`]) and [`Self::verify`].
    async fn run_on(
        &self,
        backend: SandboxBackend,
        cmd: &str,
        timeout: Duration,
        working_dir: Option<&Path>,
        known_secrets: &[&str],
    ) -> SandboxResult<CommandResult> {
        match backend {
            SandboxBackend::Bwrap => {
                let executor = bwrap::BwrapExecutor::new(self.config.clone());
                executor
                    .execute(cmd, timeout, working_dir, known_secrets)
                    .await
            }
            SandboxBackend::Proot => {
                let proot_path = proot::ProotExecutor::get_proot_path(&self.config).await?;
                let executor = proot::ProotExecutor::new(self.config.clone(), proot_path);
                executor
                    .execute(cmd, timeout, working_dir, known_secrets)
                    .await
            }
            SandboxBackend::Wsl => {
                let executor = wsl::WslExecutor::new(self.config.clone());
                executor
                    .execute(cmd, timeout, working_dir, known_secrets)
                    .await
            }
            SandboxBackend::Docker => {
                let executor = docker::DockerExecutor::new(self.config.clone());
                executor
                    .execute(cmd, timeout, working_dir, known_secrets)
                    .await
            }
        }
    }

    /// Get the sandbox configuration
    pub fn config(&self) -> &SandboxConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Engagement isolation (pick#513) rests on this: only an enabled sandbox
    /// with a backend that hides the host disk counts. Treating WSL, a disabled
    /// sandbox or an uninitialized manager as confining turns this red.
    #[test]
    fn confining_requires_an_enabled_workspace_only_backend() {
        for backend in [
            SandboxBackend::Bwrap,
            SandboxBackend::Proot,
            SandboxBackend::Docker,
        ] {
            assert_eq!(confining(true, Some(backend)), Some(backend));
            assert_eq!(confining(false, Some(backend)), None, "{backend} while off");
        }
        assert_eq!(confining(true, Some(SandboxBackend::Wsl)), None);
        assert_eq!(confining(true, None), None);
    }

    /// A stand-in rootfs that passes setup (`set_up` finds `bin/bash`,
    /// `usr/bin/pacman` and the version marker) but holds no real programs:
    /// the files are empty, so no command can run inside it.
    fn stand_in_rootfs() -> (tempfile::TempDir, SandboxConfig) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = SandboxConfig {
            data_dir: dir.path().to_path_buf(),
            ..SandboxConfig::default()
        };
        let root = config.rootfs_dir();
        for file in ["bin/bash", "bin/sh", "usr/bin/pacman", ".rootfs_version"] {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"").unwrap();
        }
        (dir, config)
    }

    fn exited(exit_code: i32, stderr: &str) -> SandboxResult<CommandResult> {
        Ok(CommandResult::success(
            String::new(),
            stderr.to_string(),
            exit_code,
            5,
        ))
    }

    /// The case from the review of https://github.com/Strike48-public/pick/pull/665:
    /// root without SYS_ADMIN. bwrap's availability probe passes (it uses
    /// `--unshare-user`) and setup passes (the rootfs files are there), but a
    /// real command as root leaves `--unshare-user` out and fails to create
    /// the namespace. No command ran, so no isolation is advertised.
    #[tokio::test]
    async fn setup_passes_but_a_command_fails_so_no_isolation_is_advertised() {
        let (_dir, config) = stand_in_rootfs();
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);

        manager.ensure_ready().await.expect("setup passes");
        let err = manager
            .verify_with(|_| async {
                exited(
                    1,
                    "bwrap: Creating new namespace failed: Operation not permitted",
                )
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Creating new namespace failed"), "{err}");
        assert!(!manager.is_verified());
        assert_eq!(verified_backend(Some(&manager)), None);
        assert_eq!(confining(true, verified_backend(Some(&manager))), None);
    }

    /// The same, through the real executor tool calls use: on the stand-in
    /// rootfs `true` cannot run on any host (no bwrap, no namespaces, or an
    /// empty `/bin/bash`), so setup passing is not enough to count.
    #[tokio::test]
    async fn verify_runs_a_real_command_through_the_executor() {
        let (_dir, config) = stand_in_rootfs();
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);

        manager.ensure_ready().await.expect("setup passes");
        assert!(manager.verify().await.is_err());
        assert_eq!(confining(true, verified_backend(Some(&manager))), None);
    }

    /// A command that exits 0 verifies the backend, once: the result is
    /// cached per backend, so it does not run again before every call.
    #[tokio::test]
    async fn a_command_that_runs_verifies_the_backend_once() {
        let (_dir, config) = stand_in_rootfs();
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);
        let runs = std::sync::atomic::AtomicUsize::new(0);
        let run = |backend: SandboxBackend| {
            runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(backend, SandboxBackend::Bwrap);
            async { exited(0, "") }
        };

        assert_eq!(
            manager.verify_with(run).await.unwrap(),
            SandboxBackend::Bwrap
        );
        assert_eq!(
            manager.verify_with(run).await.unwrap(),
            SandboxBackend::Bwrap
        );
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            confining(true, verified_backend(Some(&manager))),
            Some(SandboxBackend::Bwrap)
        );
    }

    /// A timed-out command did not run to completion: not verified.
    #[tokio::test]
    async fn a_timed_out_command_does_not_verify() {
        let (_dir, config) = stand_in_rootfs();
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);
        let err = manager
            .verify_with(|_| async {
                Ok(CommandResult::timeout(
                    String::new(),
                    "Command timed out".into(),
                    60_000,
                ))
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out"), "{err}");
        assert!(!manager.is_verified());
    }

    /// Verification belongs to the backend the command ran on. A setup that
    /// started on bwrap and finished after the switch to proot (the PTY
    /// shell's EACCES fallback) proved bwrap, not proot: nothing counts.
    #[tokio::test]
    async fn a_switch_during_verification_does_not_count() {
        let (_dir, config) = stand_in_rootfs();
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);
        let err = manager
            .verify_with(|backend| {
                assert_eq!(backend, SandboxBackend::Bwrap);
                manager.try_fallback_to(SandboxBackend::Proot).unwrap();
                async { exited(0, "") }
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("switched from bwrap to proot"), "{err}");
        assert_eq!(manager.backend(), SandboxBackend::Proot);
        assert_eq!(verified_backend(Some(&manager)), None);
    }

    /// A backend switch after verification needs a new one; switching to the
    /// same backend keeps it.
    #[tokio::test]
    async fn a_backend_switch_needs_a_new_verification() {
        let (_dir, config) = stand_in_rootfs();
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);
        manager
            .verify_with(|_| async { exited(0, "") })
            .await
            .unwrap();

        manager.try_fallback_to(SandboxBackend::Bwrap).unwrap();
        assert!(manager.is_verified(), "same backend keeps its verification");

        manager.try_fallback_to(SandboxBackend::Proot).unwrap();
        assert!(!manager.is_verified());
        assert_eq!(verified_backend(Some(&manager)), None);
    }

    /// A tool call that arrives while another caller sets the rootfs up gets an
    /// answer instead of waiting for the whole setup (pick#719).
    #[tokio::test]
    async fn a_tool_call_during_setup_is_told_that_setup_is_running() {
        let dir = tempfile::tempdir().unwrap();
        let config = SandboxConfig {
            data_dir: dir.path().to_path_buf(),
            ..SandboxConfig::default()
        };
        let mut manager = SandboxManager::with_config_for_test(SandboxBackend::Proot, config);
        manager.setup_grace = Duration::from_millis(100);
        // Held for the whole call, so the call never starts a setup itself.
        let _setup = rootfs::RootfsManager::hold_setup_lock_for_test().await;

        let result = tokio::time::timeout(
            Duration::from_secs(20),
            manager.execute("true", Duration::from_secs(5), None, &[]),
        )
        .await
        .expect("the call must not wait for the setup");

        assert!(
            matches!(result, Err(SandboxError::SettingUp { last_failure: None })),
            "{result:?}"
        );
    }

    /// A manager whose setup fails (the k3s Pick image without `zstd` could
    /// not extract the rootfs) has no verified backend, and a setup that
    /// fails after an earlier verification clears it.
    #[tokio::test]
    async fn a_failed_setup_is_not_verified() {
        // A data dir under a regular file: rootfs setup fails at once, before
        // any download.
        let config = SandboxConfig {
            data_dir: std::path::PathBuf::from("/dev/null/pick-sandbox"),
            ..SandboxConfig::default()
        };
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);
        assert_eq!(verified_backend(Some(&manager)), None);

        let ran = std::sync::atomic::AtomicBool::new(false);
        let result = manager
            .verify_with(|_| {
                ran.store(true, std::sync::atomic::Ordering::SeqCst);
                async { exited(0, "") }
            })
            .await;
        assert!(result.is_err());
        assert!(
            !ran.load(std::sync::atomic::Ordering::SeqCst),
            "no command runs on a failed setup"
        );
        assert_eq!(confining(true, verified_backend(Some(&manager))), None);

        // Verified earlier, then setup fails (the rootfs went away).
        manager.set_verification(Some(Verification {
            backend: SandboxBackend::Bwrap,
            ran: true,
        }));
        assert!(manager.is_verified());
        assert!(manager.ensure_ready().await.is_err());
        assert_eq!(confining(true, verified_backend(Some(&manager))), None);
        assert_eq!(verified_backend(None), None);
    }

    /// A tool call on a backend nobody has checked yet (the sandbox was
    /// switched on after start, so warm-up did not run) checks it first, then
    /// runs the tool command. The check is cached per backend, so the next
    /// call does not run it again.
    #[tokio::test]
    async fn execute_checks_an_unchecked_backend_once() {
        let (_dir, config) = stand_in_rootfs();
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);
        let checks = std::sync::atomic::AtomicUsize::new(0);
        let check = || {
            checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            manager.verify_with(|_| async { exited(0, "") })
        };

        // The tool command fails, so only the check can verify the backend.
        let result = manager
            .execute_with(check, |_| async { exited(2, "no hosts up") })
            .await
            .unwrap();
        assert_eq!(result.exit_code, 2);
        assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            confining(true, verified_backend(Some(&manager))),
            Some(SandboxBackend::Bwrap)
        );

        manager
            .execute_with(check, |_| async { exited(2, "no hosts up") })
            .await
            .unwrap();
        assert_eq!(
            checks.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a checked backend is not checked again"
        );
    }

    /// A check that failed only because it was slow (a cold start past
    /// VERIFY_TIMEOUT) is cached, so the check does not run again. A later
    /// tool command that exits 0 ran through the same executor and verifies
    /// the backend, so isolation is not off until restart. A command that
    /// fails does not.
    #[tokio::test]
    async fn a_command_that_runs_verifies_a_backend_whose_check_failed() {
        let (_dir, config) = stand_in_rootfs();
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);
        manager
            .verify_with(|_| async {
                Ok(CommandResult::timeout(
                    String::new(),
                    "Command timed out".into(),
                    60_000,
                ))
            })
            .await
            .unwrap_err();
        assert!(!manager.is_verified());

        let no_check = || async { panic!("a failed check is cached, not run again") };

        manager
            .execute_with(no_check, |_| async { exited(1, "failed") })
            .await
            .unwrap();
        assert!(!manager.is_verified(), "a failing command proves nothing");

        manager
            .execute_with(no_check, |_| async {
                Ok(CommandResult::timeout(String::new(), String::new(), 1))
            })
            .await
            .unwrap();
        assert!(!manager.is_verified(), "a timed-out command proves nothing");

        manager
            .execute_with(no_check, |backend| {
                assert_eq!(backend, SandboxBackend::Bwrap);
                async { exited(0, "") }
            })
            .await
            .unwrap();
        assert_eq!(
            confining(true, verified_backend(Some(&manager))),
            Some(SandboxBackend::Bwrap)
        );
    }

    /// A command that ran on bwrap while the manager switched to proot (the
    /// PTY shell's EACCES fallback) proves bwrap, not proot, so it does not
    /// verify proot, and it does not overwrite a proot verification recorded
    /// meanwhile.
    #[tokio::test]
    async fn a_command_that_ran_before_a_switch_does_not_touch_the_new_backend() {
        let (_dir, config) = stand_in_rootfs();
        let manager = SandboxManager::with_config_for_test(SandboxBackend::Bwrap, config);
        manager.set_verification(Some(Verification {
            backend: SandboxBackend::Bwrap,
            ran: false,
        }));
        manager
            .execute_with(
                || async { panic!("bwrap was checked") },
                |backend| {
                    assert_eq!(backend, SandboxBackend::Bwrap);
                    manager.try_fallback_to(SandboxBackend::Proot).unwrap();
                    assert_eq!(verified_backend(Some(&manager)), None);
                    manager.set_verification(Some(Verification {
                        backend: SandboxBackend::Proot,
                        ran: true,
                    }));
                    async { exited(0, "") }
                },
            )
            .await
            .unwrap();
        assert_eq!(manager.backend(), SandboxBackend::Proot);
        assert_eq!(
            verified_backend(Some(&manager)),
            Some(SandboxBackend::Proot),
            "proot's own verification is kept"
        );
    }

    // Ignored: this touches the network. On a host without bwrap/proot (e.g. a
    // CI runner), `detect_backend` falls through to `download_proot`, which now
    // that the SHA pins are populated actually fetches the binary over HTTP.
    // The test has no assertions (it only prints the detected backend), so it
    // provides no regression value in CI while risking a slow/stalled download.
    // Run explicitly (`--ignored`) on a machine where a real backend probe is
    // wanted. The timeout added to `download_proot` bounds the stall regardless.
    #[tokio::test]
    #[ignore = "hits the network via download_proot; no assertions — run with --ignored"]
    async fn test_sandbox_backend_detection() {
        let config = SandboxConfig::default();
        let result = SandboxManager::detect_backend(&config).await;
        match result {
            Ok(backend) => println!("Detected backend: {}", backend),
            Err(e) => println!("No backend available: {}", e),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_prefers_bwrap_for_real_capabilities() {
        // Real root on Linux should force bwrap so tools get raw-socket
        // capabilities via --cap-add ALL.
        assert_eq!(preferred_backend_for(true), Some(SandboxBackend::Bwrap));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn root_does_not_pin_unavailable_bwrap_off_linux() {
        // bwrap is Linux-only; pinning it elsewhere would only produce a
        // spurious "preferred backend not available" warning. Leave it unset
        // so detect_backend can choose WSL/Docker/etc.
        assert_eq!(preferred_backend_for(true), None);
    }

    #[test]
    fn non_root_leaves_backend_unset_for_auto_detect() {
        // Non-root must NOT pin proot (regression guard for #238): returning
        // None lets detect_backend prefer bwrap (fast, works with portable-pty)
        // and fall back to proot only if bwrap is unavailable. Selecting the
        // "Proot" shell mode does not change this — the shell's symmetric EACCES
        // fallback covers a backend that is chosen but can't spawn.
        assert_eq!(preferred_backend_for(false), None);
    }

    // #243 regression guard: the shell's EACCES fallback must propagate into
    // the shared manager so `execute_command` dispatch agrees with the
    // interactive session. These use the detection-free test constructor so the
    // switch logic runs on CI (the `SandboxManager::new` variants would be
    // `#[ignore]`d because they probe/download real backends).
    #[test]
    fn try_fallback_to_switches_backend() {
        let manager = SandboxManager::with_backend_for_test(SandboxBackend::Bwrap);
        assert_eq!(manager.backend(), SandboxBackend::Bwrap);

        manager
            .try_fallback_to(SandboxBackend::Proot)
            .expect("try_fallback_to should succeed");
        assert_eq!(manager.backend(), SandboxBackend::Proot);
    }

    #[test]
    fn try_fallback_to_is_idempotent_when_already_on_backend() {
        let manager = SandboxManager::with_backend_for_test(SandboxBackend::Proot);

        manager
            .try_fallback_to(SandboxBackend::Proot)
            .expect("idempotent fallback should succeed");
        assert_eq!(manager.backend(), SandboxBackend::Proot);
    }
}
