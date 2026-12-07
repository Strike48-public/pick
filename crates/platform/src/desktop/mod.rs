//! Desktop platform implementation

mod capture;
pub mod clipboard;
pub mod command;
mod diagnostics;
mod network;
pub mod pty_shell;
pub mod sandbox;
pub mod secure;
mod system;
mod wifi_attack;

// Re-export sandbox control functions
pub use command::{is_sandbox_enabled, set_use_sandbox};

// Host facts for the support diagnostics bundle (pick#476).
pub use diagnostics::diagnostic_facts;

// Re-export the OS-credential-store secure token functions so the desktop app
// can register them with `pentest_core::secure_store` (mirrors the iOS/Android
// backends registered from `apps/mobile`).
pub use secure::{secure_delete, secure_get, secure_set};

// Re-export the native clipboard copy so the desktop app can register it with
// `pentest_core::clipboard` (WebView2 has no navigator.clipboard on Windows).
pub use clipboard::copy_text as clipboard_copy_text;

/// Returns all local non-loopback IPv4 addresses (synchronous).
/// Used by connectors to report their host interfaces during registration.
#[cfg(feature = "network-interface")]
pub fn get_local_ipv4_addresses() -> Option<Vec<String>> {
    use network_interface::{NetworkInterface as NI, NetworkInterfaceConfig};

    let interfaces = NI::show().ok()?;
    let ips: Vec<String> = interfaces
        .into_iter()
        .flat_map(|iface| iface.addr)
        .filter_map(|addr| {
            let ip = addr.ip();
            if ip.is_ipv4() && !ip.is_loopback() {
                Some(ip.to_string())
            } else {
                None
            }
        })
        .collect();

    if ips.is_empty() {
        None
    } else {
        Some(ips)
    }
}

#[cfg(not(feature = "network-interface"))]
pub fn get_local_ipv4_addresses() -> Option<Vec<String>> {
    None
}

// Re-export capture session management (single source of truth)
pub use capture::{
    get_current_packets, is_capture_active, is_pcap_available, start_current_capture,
    stop_current_capture,
};

use crate::traits::*;
use async_trait::async_trait;
use pentest_core::error::Result;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// Output cap per stream (stdout, stderr): 256 KB. The rest is drained and
/// dropped so a chatty child never blocks on a full pipe.
const MAX_OUTPUT: usize = 256 * 1024;

/// What a child process printed, and how it ended.
pub(crate) struct ChildOutput {
    pub stdout: String,
    pub stderr: String,
    /// The child's exit code; -1 when it was killed by a signal or timed out.
    pub exit_code: i32,
    /// The time limit ran out before the child exited. `stdout` and `stderr`
    /// then hold what it printed until then (its partial output), and
    /// `stderr` ends with "Command timed out".
    pub timed_out: bool,
}

impl ChildOutput {
    /// The [`CommandResult`] for this run, timed `start` to now.
    pub(crate) fn into_result(self, start: std::time::Instant) -> CommandResult {
        let duration_ms = start.elapsed().as_millis() as u64;
        if self.timed_out {
            CommandResult::timeout(self.stdout, self.stderr, duration_ms)
        } else {
            CommandResult::success(self.stdout, self.stderr, self.exit_code, duration_ms)
        }
    }
}

/// Wait at most `limit` for a child process to finish, collecting its output
/// as it is printed. Shared by command.rs and the sandbox executors.
///
/// Both streams are read concurrently into buffers that survive the time
/// limit: a child that runs past `limit` still returns what it had printed
/// (`timed_out: true`). A scanner that streams its findings (nuclei's JSONL)
/// keeps the findings it reported before the limit instead of losing them
/// all to "Command timed out". The caller kills the child (or its process
/// group, container, distro) when `timed_out` is set.
pub(crate) async fn wait_for_child_output_within(
    mut child: tokio::process::Child,
    limit: Duration,
) -> std::io::Result<ChildOutput> {
    let deadline = tokio::time::Instant::now() + limit;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut out_chunk = [0u8; 8192];
    let mut err_chunk = [0u8; 8192];

    let timed_out = loop {
        if stdout.is_none() && stderr.is_none() {
            break false;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break true,
            read = read_some(&mut stdout, &mut out_chunk) => {
                match read? {
                    0 => stdout = None,
                    n => keep_capped(&mut stdout_buf, &out_chunk[..n]),
                }
            }
            read = read_some(&mut stderr, &mut err_chunk) => {
                match read? {
                    0 => stderr = None,
                    n => keep_capped(&mut stderr_buf, &err_chunk[..n]),
                }
            }
        }
    };

    // Both pipes closed: the child is exiting (or a grandchild that inherited
    // them has exited); reap it within what is left of the limit.
    let exit_code = if timed_out {
        None
    } else {
        match tokio::time::timeout_at(deadline, child.wait()).await {
            Ok(status) => Some(status?.code().unwrap_or(-1)),
            Err(_) => None,
        }
    };

    let stdout = String::from_utf8_lossy(&stdout_buf).to_string();
    let mut stderr = String::from_utf8_lossy(&stderr_buf).to_string();

    Ok(match exit_code {
        Some(exit_code) => ChildOutput {
            stdout,
            stderr,
            exit_code,
            timed_out: false,
        },
        None => {
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str("Command timed out");
            ChildOutput {
                stdout,
                stderr,
                exit_code: -1,
                timed_out: true,
            }
        }
    })
}

/// One read from `stream`; never resolves once the stream is gone (closed).
/// `AsyncReadExt::read` is cancel-safe, so losing a `select!` race drops no data.
async fn read_some<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut Option<R>,
    chunk: &mut [u8],
) -> std::io::Result<usize> {
    match stream {
        Some(stream) => stream.read(chunk).await,
        None => std::future::pending().await,
    }
}

fn keep_capped(buf: &mut Vec<u8>, bytes: &[u8]) {
    let room = MAX_OUTPUT.saturating_sub(buf.len());
    buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
}

/// Synchronous "is a sandbox backend available?" probe for startup-time UI.
///
/// Run an async future to completion from a synchronous (possibly-already-in-a-
/// runtime) caller, on a DEDICATED thread with its own fresh multi-thread
/// runtime.
///
/// Why a dedicated thread rather than `block_in_place` + `Handle::block_on` on
/// the caller's runtime: these futures spawn `wsl.exe`/`docker` via
/// `tokio::process::Command`, whose child-exit reaping is driven by the runtime
/// that owns the process. Blocking on the Dioxus UI thread's runtime from within
/// itself does not reliably drive that reaper, so `.output()`/`.status()` calls
/// stall until the probe timeout — which made the sandbox look unavailable even
/// when WSL was installed. A separate thread with its own runtime owns the child
/// processes and reaps them promptly. The thread is short-lived (one probe /
/// one install) and joined before returning.
fn run_blocking_on_dedicated_runtime<T, F>(make: F) -> std::result::Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = T>>> + Send + 'static,
{
    let joined: std::result::Result<std::result::Result<T, String>, _> =
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("failed to build runtime: {e}"))?;
            std::result::Result::<T, String>::Ok(rt.block_on(make()))
        })
        .join();
    match joined {
        Ok(inner) => inner,
        Err(_) => Err("probe thread panicked".to_string()),
    }
}

/// Wraps the async [`sandbox::probe::any_backend_available`] so it can be stored
/// in the cross-target `ConnectorAppConfig` as a `fn() -> bool`. Runs on a
/// dedicated-thread runtime (see [`run_blocking_on_dedicated_runtime`]) so the
/// `wsl.exe`/`docker` child processes it spawns are reaped promptly instead of
/// stalling. If the runtime can't be built we fail OPEN (return `true`) — this
/// only affects the availability *display*; execution stays fail-closed
/// elsewhere.
pub fn sandbox_available_blocking() -> bool {
    match run_blocking_on_dedicated_runtime(|| {
        Box::pin(async {
            let cfg = sandbox::config::SandboxConfig::default();
            sandbox::probe::any_backend_available(&cfg).await
        })
    }) {
        Ok(available) => available,
        Err(e) => {
            tracing::warn!("sandbox_available_blocking: {e}; assuming available");
            true
        }
    }
}

/// Run the guided WSL install synchronously, for the cross-target UI banner.
///
/// Stored in the cross-target `ConnectorAppConfig` as a
/// `fn() -> pentest_core::WslInstallStatus`, so `pentest-ui` never touches the
/// desktop-only `wsl_install` module directly. The flow: check elevation; if
/// NOT elevated, launch a UAC-elevating relaunch (the elevated helper does the
/// feature-enable + kernel-update out of process) and report
/// [`WslInstallStatus::ElevationLaunched`]; if already elevated, run the guided
/// install inline and map its [`wsl_install::InstallOutcome`] onto the
/// cross-target [`WslInstallStatus`].
///
/// Runs on a dedicated-thread runtime (see [`run_blocking_on_dedicated_runtime`])
/// so the `powershell.exe`/`wsl.exe` child processes it spawns are reaped
/// promptly instead of stalling on a nested runtime.
pub fn run_wsl_install_blocking() -> pentest_core::WslInstallStatus {
    use pentest_core::WslInstallStatus;

    // Async body: decide elevation, then either relaunch or install inline.
    async fn drive() -> WslInstallStatus {
        use sandbox::wsl_install::{
            is_elevated, relaunch_elevated, run_guided_install, InstallOutcome,
        };
        if is_elevated().await {
            match run_guided_install().await {
                InstallOutcome::Completed => WslInstallStatus::Completed,
                InstallOutcome::RebootRequired => WslInstallStatus::RebootRequired,
                // Already elevated, so this should not happen; treat as failure.
                InstallOutcome::NeedsElevation => {
                    WslInstallStatus::Failed("elevation lost mid-install".into())
                }
                InstallOutcome::Failed(msg) => WslInstallStatus::Failed(msg),
            }
        } else {
            // Not elevated: launch the UAC-elevating helper which finishes the
            // install out-of-process. The user must reboot afterwards.
            match relaunch_elevated() {
                Ok(()) => WslInstallStatus::ElevationLaunched,
                Err(e) => WslInstallStatus::Failed(e),
            }
        }
    }

    match run_blocking_on_dedicated_runtime(|| Box::pin(drive())) {
        Ok(status) => status,
        Err(e) => WslInstallStatus::Failed(e),
    }
}

/// Poll for the outcome of a previously-launched ELEVATED WSL install.
///
/// After [`run_wsl_install_blocking`] returns [`WslInstallStatus::ElevationLaunched`],
/// the actual feature-enable + kernel-update runs in a separate elevated
/// process. That child writes its result to a marker file; this reads (and
/// consumes) it. Returns `None` while the elevated run is still in flight (or if
/// the user dismissed the UAC prompt so nothing ran) — the UI should keep
/// polling for a bounded window. `Some(RebootRequired)`/`Some(Failed)` is the
/// terminal outcome. Stored in `ConnectorAppConfig` as an optional
/// `fn() -> Option<WslInstallStatus>` so `pentest-ui` never touches the
/// desktop-only `wsl_install` module directly.
pub fn poll_wsl_install_result() -> Option<pentest_core::WslInstallStatus> {
    use pentest_core::WslInstallStatus;
    use sandbox::wsl_install::{poll_install_result, InstallOutcome};
    match poll_install_result() {
        None => None,
        Some(InstallOutcome::RebootRequired) => Some(WslInstallStatus::RebootRequired),
        Some(InstallOutcome::Completed) => Some(WslInstallStatus::Completed),
        Some(InstallOutcome::Failed(msg)) => Some(WslInstallStatus::Failed(msg)),
        // The elevated marker only ever carries RebootRequired/Failed, but map
        // NeedsElevation defensively rather than silently dropping it.
        Some(InstallOutcome::NeedsElevation) => Some(WslInstallStatus::Failed(
            "elevation lost mid-install".into(),
        )),
    }
}

/// Desktop platform provider
pub struct DesktopPlatform;

impl DesktopPlatform {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DesktopPlatform {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl NetworkOps for DesktopPlatform {
    async fn port_scan(&self, config: ScanConfig) -> Result<ScanResult> {
        network::port_scan(config).await
    }

    async fn get_arp_table(&self) -> Result<Vec<ArpEntry>> {
        network::get_arp_table().await
    }

    async fn ssdp_discover(&self, timeout_ms: u64) -> Result<Vec<SsdpDevice>> {
        network::ssdp_discover(timeout_ms).await
    }

    async fn mdns_discover(&self, service_type: &str, timeout_ms: u64) -> Result<Vec<MdnsService>> {
        network::mdns_discover(service_type, timeout_ms).await
    }
}

#[async_trait]
impl SystemInfo for DesktopPlatform {
    async fn get_device_info(&self) -> Result<DeviceInfo> {
        system::get_device_info().await
    }

    async fn get_network_interfaces(&self) -> Result<Vec<NetworkInterface>> {
        system::get_network_interfaces().await
    }

    async fn get_wifi_networks(&self, interface: Option<String>) -> Result<Vec<WifiNetwork>> {
        system::get_wifi_networks(interface).await
    }

    async fn check_wifi_connection_status(
        &self,
        selected_adapter: Option<String>,
    ) -> Result<WifiConnectionStatus> {
        system::check_wifi_connection_status(selected_adapter).await
    }
}

#[async_trait]
impl CaptureOps for DesktopPlatform {
    async fn capture_screenshot(&self) -> Result<Vec<u8>> {
        capture::capture_screenshot().await
    }

    async fn start_traffic_capture(&self) -> Result<CaptureHandle> {
        capture::start_traffic_capture().await
    }

    async fn get_captured_packets(
        &self,
        handle: &CaptureHandle,
        limit: usize,
    ) -> Result<Vec<PacketInfo>> {
        capture::get_captured_packets(handle, limit).await
    }

    async fn stop_traffic_capture(&self, handle: CaptureHandle) -> Result<()> {
        capture::stop_traffic_capture(handle).await
    }
}

#[async_trait]
impl CommandExec for DesktopPlatform {
    async fn execute_command(
        &self,
        cmd: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CommandResult> {
        command::execute_command(cmd, args, timeout).await
    }

    async fn execute_command_in_dir(
        &self,
        cmd: &str,
        args: &[&str],
        timeout: Duration,
        working_dir: Option<&std::path::Path>,
    ) -> Result<CommandResult> {
        command::execute_command_in_dir(cmd, args, timeout, working_dir).await
    }

    async fn execute_command_with_secret(
        &self,
        cmd: &str,
        args: &[&str],
        timeout: Duration,
        working_dir: Option<&std::path::Path>,
        known_secret: Option<&str>,
    ) -> Result<CommandResult> {
        command::execute_command_in_dir_redacted(cmd, args, timeout, working_dir, known_secret)
            .await
    }
}

impl PlatformProvider for DesktopPlatform {}

#[cfg(all(test, unix))]
mod child_output_tests {
    use super::*;
    use std::process::Stdio;

    fn sh(script: &str) -> tokio::process::Child {
        tokio::process::Command::new("sh")
            .args(["-c", script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sh")
    }

    #[tokio::test]
    async fn a_finished_child_returns_its_output_and_exit_code() {
        let out = wait_for_child_output_within(
            sh("echo out; echo err >&2; exit 3"),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert!(!out.timed_out);
        assert_eq!(out.exit_code, 3);
        assert_eq!(out.stdout, "out\n");
        assert_eq!(out.stderr, "err\n");
    }

    #[tokio::test]
    async fn a_timed_out_child_keeps_the_output_printed_before_the_limit() {
        let start = std::time::Instant::now();
        let out = wait_for_child_output_within(
            sh("echo '{\"finding\":1}'; echo progress >&2; sleep 30"),
            Duration::from_millis(500),
        )
        .await
        .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.exit_code, -1);
        assert_eq!(out.stdout, "{\"finding\":1}\n");
        assert_eq!(out.stderr, "progress\nCommand timed out");
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "returned at the limit"
        );

        let result = out.into_result(start);
        assert!(result.timed_out);
        assert_eq!(result.stdout, "{\"finding\":1}\n");
    }

    #[tokio::test]
    async fn a_silent_timed_out_child_says_only_that_it_timed_out() {
        let out = wait_for_child_output_within(sh("sleep 30"), Duration::from_millis(200))
            .await
            .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.stdout, "");
        assert_eq!(out.stderr, "Command timed out");
    }

    #[tokio::test]
    async fn output_past_the_cap_is_drained_and_dropped() {
        // 512 KB on stdout: the child must not block on a full pipe.
        let out = wait_for_child_output_within(
            sh("head -c 524288 /dev/zero | tr '\\0' a"),
            Duration::from_secs(20),
        )
        .await
        .unwrap();
        assert!(!out.timed_out);
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout.len(), MAX_OUTPUT);
    }
}
