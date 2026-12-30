//! Shared ConnectorApp component used by all platform targets.
//!
//! Each app (desktop, mobile, web) provides a thin entry-point wrapper
//! that calls [`connector_app`] with a platform-specific [`ConnectorAppConfig`].
//!
//! `connector_app` is the top-level orchestrator (signals, effects, layout).
//! [`ConnectorPages`] handles routing between the individual page views.

use dioxus::prelude::*;
use std::sync::Arc;

use pentest_core::config::{BorderRadius, ConnectorConfig, Density, ShellMode, Theme};
use pentest_core::settings::{load_settings, save_settings};
use pentest_core::state::ConnectorStatus;
use pentest_core::terminal::TerminalLine;
use pentest_core::tools::ToolRegistry;

use crate::auth_flow::{self, reduce, AuthEvent, AuthFlow};
use crate::components::icons::MessageCircle;
use crate::components::{
    add_capture, add_not_removed, report_start, AppLayout, CaptureDialog, CaptureDropArea,
    CaptureStage, ChatPanel, ConfigForm, ConnectingScreen, ConnectingStep, Dashboard,
    EasyModeShell, FileBrowser, InteractiveShell, NavPage, NotRemovedNotice, PostExploitPanel,
    SettingsPage, Terminal, ToolsPage, WslInstallBanner, STRIKE48_SIDEBAR_LOGO_SVG,
};
use crate::download_manager::is_blackarch_ready;
use crate::logs_feed::use_ui_log_lines;
use crate::{
    compute_screen, mobile_css, run_event_loop, utils_css, AppScreen, ConnectorSession,
    EventLoopSignals, LiveViewConnector,
};

// ---------------------------------------------------------------------------
// Platform configuration
// ---------------------------------------------------------------------------

/// Platform-specific configuration for the shared connector app.
///
/// All fields are `Copy` so the config can be freely captured in closures.
#[derive(Clone, Copy)]
pub struct ConnectorAppConfig {
    /// Display name shown on the connect screen subtitle, e.g. "Mobile".
    pub platform_name: &'static str,
    /// CSS class for the outermost container div.
    pub container_class: &'static str,
    /// Shell mode passed to `shell_routes()` for the internal liveview server.
    pub shell_route_mode: ShellMode,
    /// If true, override default shell mode to `Proot` on first run (mobile).
    pub default_proot: bool,
    /// Whether to remove imported captures that an earlier run left behind when
    /// the app opens. Set it in every app that lets the user import a capture,
    /// because it also takes the lock that protects an import from other copies.
    pub remove_leftover_captures: bool,
    /// Whether the user can add a packet capture by dropping or choosing a file.
    /// Only for an app that runs on the user's own machine, and only together
    /// with `remove_leftover_captures`.
    pub capture_import: bool,
    /// Whether to start the internal liveview server when connecting.
    pub start_liveview_server: bool,
    /// Whether to inject CSS via inline `<style>` elements in the RSX.
    /// Desktop/Web handle CSS externally; Mobile needs inline injection.
    pub inject_css: bool,
    /// Extra init messages appended after the platform greeting.
    pub extra_init_messages: &'static [&'static str],
    /// Factory function that creates a `ToolRegistry`.
    pub create_tools: fn() -> ToolRegistry,
    /// Optional sandbox toggle. Desktop/Web pass `pentest_platform::set_use_sandbox`.
    pub set_sandbox: Option<fn(bool)>,
    /// Returns whether a sandbox backend is currently available. None (mobile/web) is treated as true.
    pub sandbox_available: Option<fn() -> bool>,
    /// Runs the guided Windows WSL install (blocking), returning a cross-target
    /// [`pentest_core::WslInstallStatus`]. Desktop supplies
    /// `pentest_platform::run_wsl_install_blocking`; `None` (mobile/web) means
    /// the install affordance is a no-op. Kept as an indirection hook so
    /// `pentest-ui` never depends on the desktop-only `wsl_install` module.
    pub run_wsl_install: Option<fn() -> pentest_core::config::WslInstallStatus>,
    /// Polls for the outcome of an ELEVATED WSL install after `run_wsl_install`
    /// returned `ElevationLaunched` (the real work then runs out-of-process).
    /// `Some(status)` is the terminal outcome (RebootRequired/Failed); `None`
    /// means still in flight (or the user dismissed the UAC prompt). Desktop
    /// supplies `pentest_platform::poll_wsl_install_result`; `None` (mobile/web)
    /// means no elevated path exists, so the UI does not poll.
    pub poll_wsl_install_result: Option<fn() -> Option<pentest_core::config::WslInstallStatus>>,
    /// When true, render the simplified "Easy Mode" shell (scan + chat) instead
    /// of the full dashboard/sidebar UI. Default target is mobile.
    pub easy_mode: bool,
}

// ---------------------------------------------------------------------------
// ConnectorPages — page router
// ---------------------------------------------------------------------------

/// Props for [`ConnectorPages`].
#[derive(Props, Clone, PartialEq)]
pub struct ConnectorPagesProps {
    /// Which page is currently active.
    active_page: NavPage,
    /// Connected host address (shown on Dashboard and Settings).
    host: String,
    /// Live terminal output lines (shared signal — Signal is Copy).
    terminal_lines: Signal<Vec<TerminalLine>>,
    /// Workspace root path, if available.
    workspace_path: Signal<Option<String>>,
    /// Current shell mode string ("native" or "proot").
    shell_mode: String,
    /// Whether BlackArch ISO has been downloaded.
    blackarch_downloaded: bool,
    /// Current download progress (0.0–1.0), or None if idle.
    download_progress: Option<f64>,
    /// Error message from the last setup attempt, if any.
    setup_error: Option<String>,
    /// Callback to navigate to the Shell page.
    on_open_shell: EventHandler<()>,
    /// Callback to open the chat panel, optionally with a pre-filled message.
    on_open_chat: EventHandler<String>,
    /// Callback to disconnect from the server.
    on_disconnect: EventHandler<()>,
    /// Callback to start the BlackArch ISO download.
    on_start_download: EventHandler<()>,
    /// Current shell mode enum for the Settings page.
    settings_shell_mode: ShellMode,
    /// Callback when the user changes the shell mode in Settings.
    on_shell_mode_change: EventHandler<ShellMode>,
    /// Whether a command-sandbox backend is usable on this machine. Gates the
    /// Sandboxed (Proot) shell mode toggle in Settings.
    #[props(default = true)]
    sandbox_available: bool,
    /// Selected WiFi adapter for scanning.
    #[props(default)]
    wifi_adapter: Option<String>,
    /// Callback when the user changes the WiFi adapter.
    #[props(default)]
    on_wifi_adapter_change: EventHandler<Option<String>>,
    /// Current theme for appearance settings.
    theme: Theme,
    /// Callback when the user changes the theme.
    on_theme_change: EventHandler<Theme>,
    /// Current border radius for appearance settings.
    border_radius: BorderRadius,
    /// Callback when the user changes the border radius.
    on_border_radius_change: EventHandler<BorderRadius>,
    /// Current density for appearance settings.
    density: Density,
    /// Callback when the user changes the density.
    on_density_change: EventHandler<Density>,
    /// Whether anonymous usage analytics are enabled (#278).
    #[props(default = true)]
    telemetry_enabled: bool,
    /// Callback when the user toggles usage analytics.
    #[props(default)]
    on_telemetry_change: EventHandler<bool>,
    /// Whether Easy Mode is currently active (for the Settings toggle).
    #[props(default)]
    easy_mode_on: bool,
    /// Callback when the user toggles Easy Mode in Settings.
    #[props(default)]
    on_easy_mode_change: EventHandler<bool>,
    /// Matrix API URL for chat.
    api_url: String,
    /// Auth token for chat.
    auth_token: String,
    /// Tenant/realm name for connector tool pattern resolution.
    tenant_id: String,
    /// Shared chat mailbox for pre-filled messages.
    chat_mailbox: Signal<Option<String>>,
    /// Mailbox for opening a specific conversation by ID.
    conversation_mailbox: Signal<Option<String>>,
    /// Takes packet captures from the Dashboard and Files pages. `None` hides
    /// the card and the drop area.
    #[props(default)]
    on_capture_files: Option<EventHandler<Vec<std::path::PathBuf>>>,
    /// How far adding a capture has come. The chat picks up an agreed one.
    #[props(default)]
    capture_stage: Option<Signal<CaptureStage>>,
    /// Chat-level auth events (ChatReady, ChatAuthDead) → auth-flow dispatch, so
    /// expert mode reacts to an expired chat token the same way easy mode does
    /// (surfacing the re-sign-in overlay). Defaults to a no-op.
    #[props(default)]
    on_chat_event: EventHandler<crate::auth_flow::AuthEvent>,
}

/// Routes between Dashboard, Tools, Files, Shell, Logs, and Settings.
///
/// This is a pure presentation component — all state lives in the parent
/// [`connector_app`] and is threaded through props.
#[component]
pub fn ConnectorPages(props: ConnectorPagesProps) -> Element {
    let page = props.active_page;
    let host = props.host;
    let terminal_lines = props.terminal_lines;
    let workspace_path = props.workspace_path;
    let shell_mode = props.shell_mode;
    let on_open_chat = props.on_open_chat;
    let on_open_shell = props.on_open_shell;

    rsx! {
        CaptureDropArea {
            class: "tab-content",
            active: matches!(page, NavPage::Dashboard | NavPage::Files)
                && props.capture_stage.is_some_and(|stage| stage() == CaptureStage::Idle),
            on_files: props.on_capture_files,

            // Dashboard
            if page == NavPage::Dashboard {
                Dashboard {
                    host: host.clone(),
                    on_open_chat: move |msg: String| on_open_chat.call(msg),
                    on_open_shell: move |_| on_open_shell.call(()),
                    recent_lines: terminal_lines.read().clone(),
                    wifi_adapter: props.wifi_adapter.clone(),
                    on_capture_files: props.on_capture_files,
                }
            }

            // Tools
            if page == NavPage::Tools {
                ToolsPage {
                    on_open_chat: move |msg: String| on_open_chat.call(msg),
                }
            }

            // Post-Exploitation findings (credentials, lateral movement, priv-esc)
            if page == NavPage::PostExploit {
                PostExploitPanel {}
            }

            // Files
            if page == NavPage::Files {
                {
                    let ws = workspace_path.read().clone().unwrap_or_default();
                    if ws.is_empty() {
                        rsx! {
                            div {
                                class: "empty-state",
                                "No workspace available"
                            }
                        }
                    } else {
                        rsx! {
                            FileBrowser { workspace_path: ws }
                        }
                    }
                }
            }

            // Shell — always rendered, hidden via CSS when not active
            div {
                class: if page == NavPage::Shell { "shell-pane-active" } else { "hidden" },
                InteractiveShell {
                    shell_mode: shell_mode.clone(),
                }
            }

            // Chat — full-page view
            if page == NavPage::Chat {
                ChatPanel {
                    visible: true,
                    api_url: props.api_url.clone(),
                    auth_token: props.auth_token.clone(),
                    tenant_id: props.tenant_id.clone(),
                    on_close: move |_| {},
                    send_mailbox: props.chat_mailbox,
                    capture_stage: props.capture_stage,
                    full_page: true,
                    open_conversation_id: props.conversation_mailbox,
                    on_chat_event: move |ev| props.on_chat_event.call(ev),
                }
            }

            // Logs
            if page == NavPage::Logs {
                div { class: "main-content",
                    Terminal { lines: terminal_lines.read().clone() }
                }
            }

            // Settings
            if page == NavPage::Settings {
                SettingsPage {
                    connected: true,
                    host: host.clone(),
                    on_disconnect: move |_| props.on_disconnect.call(()),
                    blackarch_downloaded: props.blackarch_downloaded,
                    download_progress: props.download_progress,
                    setup_error: props.setup_error.clone(),
                    on_start_download: move |_| props.on_start_download.call(()),
                    shell_mode: props.settings_shell_mode,
                    on_shell_mode_change: move |mode: ShellMode| props.on_shell_mode_change.call(mode),
                    sandbox_available: props.sandbox_available,
                    wifi_adapter: props.wifi_adapter.clone(),
                    on_wifi_adapter_change: move |adapter: Option<String>| props.on_wifi_adapter_change.call(adapter),
                    theme: props.theme,
                    on_theme_change: move |t: Theme| props.on_theme_change.call(t),
                    border_radius: props.border_radius,
                    on_border_radius_change: move |r: BorderRadius| props.on_border_radius_change.call(r),
                    density: props.density,
                    on_density_change: move |d: Density| props.on_density_change.call(d),
                    telemetry_enabled: props.telemetry_enabled,
                    on_telemetry_change: move |v: bool| props.on_telemetry_change.call(v),
                    easy_mode_on: props.easy_mode_on,
                    on_easy_mode_change: move |v: bool| props.on_easy_mode_change.call(v),
                    on_theme_imported: move |_| {
                        // Theme imported - could trigger UI refresh here if needed
                        tracing::info!("Custom theme imported successfully");
                    },
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared component
// ---------------------------------------------------------------------------

/// Derive the HTTPS(S) Matrix API URL from a connector host string.
/// Delegates to the shared [`pentest_core::connector_registration::derive_api_url`]
/// so the Dioxus app and the crux FFI use ONE implementation.
fn derive_api_url(host: &str, use_tls: bool) -> String {
    pentest_core::connector_registration::derive_api_url(host, use_tls)
}

/// The only writer of `flow` and `session_expired`.
fn apply_auth_event(
    mut flow: Signal<AuthFlow>,
    mut session_expired: Signal<bool>,
    event: AuthEvent,
) {
    let prev = flow.peek().clone();
    let next = reduce(prev.clone(), event.clone());
    // Debug-level trace of every auth-flow transition: invaluable for
    // diagnosing sign-in/logout issues; off unless RUST_LOG=debug.
    tracing::debug!("[AUTHFLOW] {:?} --{:?}--> {:?}", prev, event, next);
    let expired = auth_flow::session_expired(*session_expired.peek(), &next, &event);
    flow.set(next);
    if expired != *session_expired.peek() {
        session_expired.set(expired);
    }
}

/// Count one more connect, disconnect or sign-out and return its number.
fn next_attempt(mut attempts: Signal<u64>) -> u64 {
    let attempt = *attempts.peek() + 1;
    attempts.set(attempt);
    attempt
}

/// End the connection in the background, remove its workspace and tell the user
/// about a file that could not be removed.
fn end_connection(
    connector: Signal<Option<ConnectorSession>>,
    attempts: Signal<u64>,
    notice: Signal<Option<String>>,
) {
    next_attempt(attempts);
    // Cloned out of the signal: a borrow held across the await would panic when
    // a reconnect sets it.
    let Some(session) = connector.peek().clone() else {
        return;
    };
    // Now, not in the task: a reconnect has to see that this one is ending.
    session.request_close();
    spawn(async move {
        add_not_removed(notice, &session.close().await);
    });
}

/// End the connection that connect number `attempt` replaces, and wait for it:
/// nothing else can end it later, and both may use the same folder. Returns
/// false when the user has moved on meanwhile.
async fn replace_connection(
    connector: Signal<Option<ConnectorSession>>,
    attempts: Signal<u64>,
    attempt: u64,
    next_instance_id: &str,
    notice: Signal<Option<String>>,
) -> bool {
    let previous = connector.peek().clone();
    if let Some(previous) = previous {
        add_not_removed(notice, &previous.make_way_for(next_instance_id).await);
    }
    *attempts.peek() == attempt
}

/// Shared connector app component.
///
/// Call this from a thin platform-specific wrapper component, e.g.:
/// ```ignore
/// #[component]
/// fn DesktopApp() -> Element {
///     pentest_ui::connector_app(DESKTOP_CONFIG)
/// }
/// ```
pub fn connector_app(cfg: ConnectorAppConfig) -> Element {
    // ---- leftover captures ----
    // Before anything can connect or import. The lock in `running` keeps a
    // second copy of Pick from removing a capture this one is reading.
    let (_running, leftovers) = use_hook(|| {
        if !cfg.remove_leftover_captures {
            return (None, None);
        }
        let (running, not_removed) = pentest_core::capture_cleanup::start();
        let text = report_start(&running, &not_removed);
        (running.ok().map(Arc::new), text)
    });
    let not_removed_notice = use_signal(move || leftovers);

    // ---- sandbox availability ----
    // Whether a command-sandbox backend (bwrap/proot/docker/WSL) is usable on
    // this machine. Desktop supplies a blocking probe via the config hook; a
    // `None` hook (mobile/web) means "always available" (mobile has its proot
    // path). Read this signal to gate the Settings toggle, show a Windows
    // install banner, and pick the startup shell mode. Computed BEFORE the
    // settings default below so the default can honor it.
    let sandbox_available = use_signal(|| cfg.sandbox_available.map(|f| f()).unwrap_or(true));
    tracing::debug!("sandbox_available at startup: {}", sandbox_available());

    // ---- persisted settings ----
    let has_sandbox = sandbox_available();
    let mut settings = use_signal(move || {
        let mut s = load_settings();
        s.ensure_device_id();
        // Resolve the startup shell mode: first-run Proot bias for easy-mode-first
        // builds (saved), then Native when no sandbox backend exists so we never
        // try a sandbox that fails every command (macOS without Docker, Windows
        // without WSL). That fallback is for this session and is not saved.
        let effective = pentest_core::shell_mode::apply_startup_shell_mode(
            &mut s,
            cfg.default_proot,
            has_sandbox,
        );
        let _ = save_settings(&s);
        if let Some(set_sb) = cfg.set_sandbox {
            set_sb(effective == ShellMode::Proot);
        }
        s
    });
    let device_id = settings.peek().device_id.clone();

    // ---- Windows WSL install banner state ----
    // The banner surfaces only on Windows when no sandbox backend is available
    // and the user hasn't dismissed it. `installing`/`wsl_reboot_required`/
    // `wsl_install_error` are the controlled install state the banner renders;
    // the parent owns them (the banner is presentation-only). Guarded by
    // `cfg!(windows)` so it never shows off-Windows, where WSL is irrelevant.
    let wsl_installing = use_signal(|| false);
    let wsl_reboot_required = use_signal(|| false);
    let wsl_install_error = use_signal(|| None::<String>);
    let show_wsl_banner = cfg!(target_os = "windows")
        && !sandbox_available()
        && !settings.read().wsl_banner_dismissed;

    // Banner handlers, shared by the easy-mode and workspace render sites.
    // `run_wsl_install` (the platform hook) is blocking, so it runs on a blocking
    // thread; the result maps to the controlled install-state signals.
    let on_wsl_dismiss = move |_: ()| {
        let mut s = settings.write();
        s.wsl_banner_dismissed = true;
        let _ = save_settings(&s);
    };
    let on_wsl_how = move |_: ()| {
        let _ = pentest_core::matrix::open_url_in_browser(
            "https://learn.microsoft.com/windows/wsl/install",
        );
    };
    let on_wsl_install = move |_: ()| {
        let Some(run) = cfg.run_wsl_install else {
            return;
        };
        let mut wsl_installing = wsl_installing;
        let mut wsl_reboot_required = wsl_reboot_required;
        let mut wsl_install_error = wsl_install_error;
        wsl_installing.set(true);
        wsl_install_error.set(None);
        spawn(async move {
            // The hook shells out (elevation check, dism, wsl --update) and can
            // take many seconds; keep it off the UI thread.
            let status = tokio::task::spawn_blocking(run).await.unwrap_or_else(|e| {
                pentest_core::config::WslInstallStatus::Failed(format!(
                    "install task panicked: {e}"
                ))
            });
            match status {
                pentest_core::config::WslInstallStatus::RebootRequired => {
                    wsl_installing.set(false);
                    wsl_reboot_required.set(true);
                }
                pentest_core::config::WslInstallStatus::Completed => {
                    wsl_installing.set(false);
                }
                pentest_core::config::WslInstallStatus::ElevationLaunched => {
                    // The real install now runs in the elevated child process,
                    // which writes its outcome to a marker. Poll for it so the
                    // user gets reboot/failure feedback instead of a silent
                    // "installing…" that never resolves. Stay in the installing
                    // state while polling; time out generously (feature-enable +
                    // kernel update can take minutes) so we don't spin forever if
                    // the user dismissed the UAC prompt.
                    let Some(poll) = cfg.poll_wsl_install_result else {
                        wsl_installing.set(false);
                        return;
                    };
                    let mut wsl_installing = wsl_installing;
                    let mut wsl_reboot_required = wsl_reboot_required;
                    let mut wsl_install_error = wsl_install_error;
                    // ~5 min: 60 polls x 5s.
                    for _ in 0..60 {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        let result = tokio::task::spawn_blocking(poll).await.ok().flatten();
                        match result {
                            Some(pentest_core::config::WslInstallStatus::RebootRequired) => {
                                wsl_reboot_required.set(true);
                                break;
                            }
                            Some(pentest_core::config::WslInstallStatus::Failed(msg)) => {
                                wsl_install_error.set(Some(msg));
                                break;
                            }
                            Some(pentest_core::config::WslInstallStatus::Completed) => break,
                            // Still in flight, or a non-terminal status — keep polling.
                            _ => continue,
                        }
                    }
                    wsl_installing.set(false);
                }
                pentest_core::config::WslInstallStatus::Failed(msg) => {
                    wsl_installing.set(false);
                    wsl_install_error.set(Some(msg));
                }
            }
        });
    };

    // ---- easy mode resolution ----
    // The effective Easy Mode flag: persisted Settings choice > build-time
    // PICK_EASY_MODE env > per-app compile default. `resolved_easy` is the
    // startup value used for one-time setup (telemetry tag, PLG env seed,
    // auto-connect). `easy_mode` is a reactive signal the render branch reads and
    // the Settings toggle flips, so switching modes swaps the shell immediately.
    let resolved_easy =
        pentest_core::config::resolve_easy_mode(settings.peek().easy_mode, cfg.easy_mode);
    let mut easy_mode = use_signal(|| resolved_easy);

    // ---- telemetry (#278) ----
    // Initialize once for the app lifetime (the client guard is retained inside
    // the telemetry module). No-op when the user opted out or no DSN was baked in.
    use_hook(|| {
        let enabled = settings.peek().telemetry_enabled;
        pentest_core::telemetry::init(enabled, &device_id, resolved_easy);
    });

    // Easy-mode default PLG connection (#283): when there's no saved config,
    // easy mode seeds host/tenant from the PLG target baked in at BUILD time
    // (option_env! STRIKE48_HOST/STRIKE48_TENANT), falling back to the runtime
    // env on desktop/dev. Mobile apps have no runtime environment, so the host
    // MUST be baked in at build time — same mechanism as the Sentry DSN. Empty
    // token → the existing post-approval flow. If no build-time host is present
    // we fall through to Default (empty host) and the connect form still shows —
    // that form is the override/escape hatch. Nothing is hardcoded in the repo.
    let easy_mode_env_config = if resolved_easy {
        ConnectorConfig::from_baked_or_env().filter(|c| !c.host.is_empty())
    } else {
        None
    };

    let initial_config = settings
        .peek()
        .last_config
        .clone()
        .or_else(|| easy_mode_env_config.clone())
        .map(|mut c| {
            c.instance_id = device_id.clone();
            c
        })
        .unwrap_or_else(|| ConnectorConfig {
            instance_id: device_id.clone(),
            ..Default::default()
        });

    // ---- signals ----
    let mut status = use_signal(|| ConnectorStatus::Disconnected);
    let terminal_lines = use_ui_log_lines();
    let mut config = use_signal(move || initial_config.clone());
    let mut connecting_step: Signal<Option<ConnectingStep>> = use_signal(|| None);
    let mut active_page = use_signal(|| NavPage::Dashboard);
    let workspace_path: Signal<Option<String>> = use_signal(|| None);
    let capture_stage = use_signal(CaptureStage::default);
    let session_expired = use_signal(|| false);
    let add_files = use_callback(move |files| {
        let workspace = workspace_path.peek().clone();
        add_capture(capture_stage, files, status, session_expired, workspace)
    });
    let on_capture_files = cfg.capture_import.then_some(add_files);
    // Lines already there at mount (the restored previous session) are not unread.
    let mut last_seen_terminal_count = use_signal(|| terminal_lines.peek().len());
    // Error visible on the Connect screen. Connect-phase failures (validation,
    // registration, transport) populate this so the user can see *why* the
    // button "did nothing" instead of finding it logged into a terminal that
    // is only rendered after a successful connection.
    let mut connect_error: Signal<Option<String>> = use_signal(|| None);

    // Explicit easy-mode auth state machine (see auth_flow.rs). Provided as
    // context so EasyModeShell and ChatPanel can read it. `dispatch` (below) is
    // the ONLY writer.
    let flow = use_context_provider(|| Signal::new(AuthFlow::Restoring));

    // Every auth event goes through here. Plain Fn (no RefCell): signals are Copy
    // and use interior mutability.
    let dispatch = std::rc::Rc::new(move |ev| apply_auth_event(flow, session_expired, ev));

    // download state
    let mut download_progress: Signal<Option<f64>> =
        use_signal(crate::download_manager::get_download_progress);
    let mut blackarch_downloaded = use_signal(is_blackarch_ready);
    let mut setup_error: Signal<Option<String>> = use_signal(|| None);

    // Poll global progress + readiness — survives liveview reconnects.
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let global = crate::download_manager::get_download_progress();
            if global != *download_progress.read() {
                download_progress.set(global);
            }
            if global.is_none() && !*blackarch_downloaded.read() && is_blackarch_ready() {
                blackarch_downloaded.set(true);
            }
        }
    });

    // theme state from settings
    let mut theme = use_signal(move || settings.peek().theme);
    let mut border_radius = use_signal(move || settings.peek().border_radius);
    let mut density = use_signal(move || settings.peek().density);

    // chat state
    let mut chat_mailbox: Signal<Option<String>> = use_signal(|| None);
    let mut conversation_mailbox: Signal<Option<String>> = use_signal(|| None);
    let mut matrix_api_url = use_signal(|| {
        std::env::var("MATRIX_API_URL")
            .or_else(|_| std::env::var("MATRIX_URL"))
            .unwrap_or_default()
    });
    let mut matrix_auth_token =
        use_signal(|| std::env::var("MATRIX_AUTH_TOKEN").unwrap_or_default());

    // Restore a previously-persisted chat token (OS secure store) on startup so
    // relaunching the app doesn't force a fresh browser sign-in. The API URL the
    // token was minted for comes from settings (it isn't known from the live
    // signal yet at startup), so we seed BOTH the token and the API URL signal —
    // otherwise ChatPanel mounts with an empty URL and re-triggers browser auth.
    use_hook(|| {
        if matrix_auth_token.peek().is_empty() {
            if let Some((token, api_url)) = crate::session::restore_matrix_token() {
                tracing::info!("restored persisted chat token; skipping browser sign-in");
                matrix_auth_token.set(token);
                if matrix_api_url.peek().is_empty() {
                    matrix_api_url.set(api_url);
                }
            }
        }
    });

    // Extract candidate config picker (DRY for startup hook and launch effect).
    let pick_candidate = {
        let device_id = device_id.clone();
        let easy_env = easy_mode_env_config.clone();
        move || {
            settings.peek().last_config.clone().or_else(|| {
                easy_env.clone().map(|mut c| {
                    c.instance_id = device_id.clone();
                    c
                })
            })
        }
    };

    // Drive the AuthFlow machine's initial transition: the chat token alone
    // determines the startup route (connector creds are separate and do not
    // gate the easy-mode UI). One-shot.
    {
        let dispatch = std::rc::Rc::clone(&dispatch);
        use_hook(move || {
            let have_token = !matrix_auth_token.peek().is_empty();
            dispatch(AuthEvent::Restored { have_token });
        });
    }

    use_effect(move || {
        pentest_core::ui_log::emit(TerminalLine::info(format!(
            "Pentest Connector ({}) initialized.",
            cfg.platform_name
        )));
        for msg in cfg.extra_init_messages {
            pentest_core::ui_log::emit(TerminalLine::info(msg.to_string()));
        }
    });

    let connector: Signal<Option<ConnectorSession>> = use_signal(|| None);
    // Counts connects, disconnects and sign-outs, so a connect that had to wait
    // can tell that the user has moved on.
    let connect_attempt = use_signal(|| 0u64);

    // ---- connect handler ----
    let mut on_connect = move |(mut new_config, remember): (ConnectorConfig, bool)| {
        let device_id = settings.peek().device_id.clone();

        // Clear any stale connect-phase error before retrying.
        connect_error.set(None);

        match ConnectorConfig::normalize_host(&new_config.host) {
            Ok(normalized) => new_config.host = normalized.value,
            Err(e) => {
                // Surface to the form banner (visible) AND log to terminal
                // (debuggable on Dashboard once connected).
                pentest_core::ui_log::emit(TerminalLine::error(e.clone()));
                connect_error.set(Some(e));
                return;
            }
        }

        // Scope the connector identity per env so each Strike48 host gets its own
        // credential + approval. A single global device_id reuses one credential
        // for every env, so a token minted for env A is rejected by env B.
        new_config.instance_id =
            ConnectorConfig::env_scoped_instance_id(&device_id, &new_config.host);

        // Studio addresses App-behavior connectors by tenant UUID, so when
        // the operator typed the slug we need to substitute the canonical
        // UUID before registering. Two sources, tried in order:
        //
        // 1. A UUID env var (`MATRIX_TENANT_ID`, `STRIKE48_TENANT`, or
        //    `TENANT_ID` — whichever carries a UUID). This is the common
        //    case: the operator sets `STRIKE48_TENANT=slug` and pins the
        //    UUID as `MATRIX_TENANT_ID`, then still types the slug in the
        //    form out of habit.
        // 2. The SDK's post-OTT credentials file at
        //    `~/.strike48/credentials/<connector>_<instance>.json`, which
        //    carries the canonical `tenant_id` the server minted.
        //
        // StrikeHub's launcher does the equivalent server-side via
        // `fetch_tenant_id` (`strikehub/crates/sh-core/src/auth.rs`). See
        // pick#223.
        if !ConnectorConfig::is_uuid_like(&new_config.tenant_id) {
            if let Some(env_uuid) = ConnectorConfig::tenant_uuid_from_env() {
                pentest_core::ui_log::emit(TerminalLine::info(format!(
                    "Promoting tenant UUID {} from env (form value: {})",
                    env_uuid, new_config.tenant_id,
                )));
                new_config.tenant_id = env_uuid;
            }
        }
        // The saved-credentials file is type-scoped ({CONNECTOR_TYPE}_{instance_id}),
        // NOT persona-scoped (#386).
        if let Some(canonical) =
            ConnectorConfig::read_credentials_tenant_id(&new_config.instance_id)
        {
            if canonical != new_config.tenant_id {
                pentest_core::ui_log::emit(TerminalLine::info(format!(
                    "Using tenant UUID {} from saved credentials (form value: {})",
                    canonical, new_config.tenant_id,
                )));
                new_config.tenant_id = canonical;
            }
        }
        // Attach the (pseudonymous) PLG tenant to telemetry now that we know it.
        pentest_core::telemetry::set_plg_identity(&new_config.tenant_id);

        config.set(new_config.clone());
        status.set(ConnectorStatus::Connecting);
        connecting_step.set(Some(ConnectingStep::Connecting));
        pentest_core::ui_log::emit(TerminalLine::info(format!(
            "Connecting to {}...",
            new_config.host
        )));

        // Update the authoritative in-memory `settings` signal (not a detached
        // peek().clone() copy). Other handlers persist by cloning this signal; if
        // `last_config`/`auto_connect` only lived on disk, the next signal-based
        // save_settings would clobber them back and a fresh user's saved endpoint
        // would be wiped. See pick#223, pick#374 and the same pattern in
        // `on_easy_mode_change`.
        if remember {
            let mut s = settings.write();
            s.last_config = Some(new_config.clone());
            s.auto_connect = true;
            let _ = save_settings(&s);
        }

        let mut connector = connector;
        let mut status = status;
        let connecting_step = connecting_step;
        let mut workspace_path = workspace_path;
        // Read the live mode so a runtime toggle is honored on the next connect.
        let easy_mode = easy_mode();

        // Clone identity fields before we consume `new_config` in the
        // spawned connector task — we still need them for the first-run
        // OTT self-heal poll below.
        let instance_id_for_poll = new_config.instance_id.clone();
        let initial_tenant_for_poll = new_config.tenant_id.clone();

        let attempt = next_attempt(connect_attempt);

        spawn(async move {
            let current = replace_connection(
                connector,
                connect_attempt,
                attempt,
                &new_config.instance_id,
                not_removed_notice,
            );
            if !current.await {
                return;
            }

            let tools = (cfg.create_tools)();
            let lv_connector = LiveViewConnector::new(new_config, tools);

            // Extract workspace path
            let ws_path = lv_connector
                .workspace_path()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();

            tracing::debug!("workspace path: {:?}", ws_path);
            pentest_core::ui_log::emit(TerminalLine::info(format!(
                "Workspace: {}",
                if ws_path.is_empty() {
                    "(none)"
                } else {
                    &ws_path
                }
            )));

            // From here on a disconnect ends this connection, even while the
            // server below is still starting.
            let event_rx = lv_connector.event_rx();
            let session = ConnectorSession::new(lv_connector);
            connector.set(Some(session.clone()));

            if !ws_path.is_empty() {
                workspace_path.set(Some(ws_path.clone()));

                #[cfg(feature = "shell-ws")]
                if cfg.start_liveview_server {
                    tracing::debug!("starting liveview server");
                    // A failure is already on the Logs page: start_liveview_server
                    // writes it there.
                    let _ = session
                        .start_liveview_server(crate::shell_ws::shell_routes(cfg.shell_route_mode))
                        .await;
                }
            }

            // First-run OTT self-heal: the SDK writes the canonical tenant
            // UUID to disk once OTT approval completes, but Pick's config
            // still carries whatever the operator typed. Poll for a bounded
            // window so that (a) the current session picks up the UUID for
            // any subsequent connect and (b) settings persist the UUID for
            // the next launch, keeping the slug detour to at most one
            // reconnect. See pick#223.
            {
                let instance_id = instance_id_for_poll;
                let initial_tenant = initial_tenant_for_poll;
                spawn(async move {
                    for _ in 0..60 {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        let Some(canonical) =
                            ConnectorConfig::read_credentials_tenant_id(&instance_id)
                        else {
                            continue;
                        };
                        if canonical == initial_tenant {
                            return;
                        }
                        // Read through and write back to the authoritative
                        // `settings` signal (not a detached peek().clone() copy)
                        // so the persisted tenant UUID survives later
                        // signal-based saves. See pick#223, pick#374.
                        if settings.peek().last_config.is_none() {
                            return;
                        }
                        {
                            let mut s = settings.write();
                            // Re-check under the guard: last_config may have been
                            // replaced or cleared between the peek above and now,
                            // or its tenant may already match (peek-then-write
                            // window). Only stamp when it still differs.
                            match s.last_config.as_mut() {
                                Some(c) if c.tenant_id != canonical => {
                                    c.tenant_id = canonical.clone();
                                }
                                _ => return,
                            }
                            let _ = save_settings(&s);
                        }
                        pentest_core::ui_log::emit(TerminalLine::info(format!(
                            "Saved canonical tenant UUID {} for next launch.",
                            canonical
                        )));
                        return;
                    }
                });
            }

            // Spawn event handler
            spawn(run_event_loop(
                event_rx,
                EventLoopSignals {
                    status,
                    connecting_step,
                    config,
                    settings,
                    matrix_api_url,
                    matrix_auth_token,
                },
                session.stop_flag(),
            ));

            // Run connector (blocking)
            if let Err(e) = session.run().await {
                // The user has already left or replaced this connection.
                if session.is_stopped() {
                    return;
                }
                let display = format!("Connection error: {}", e);
                pentest_core::ui_log::emit(TerminalLine::error(display.clone()));
                if easy_mode {
                    // A staged OTT is single-use; a failed registration
                    // consumed or invalidated it, so drop it (a retry
                    // re-mints a fresh one).
                    pentest_core::matrix::clear_staged_ott();
                    std::env::remove_var("STRIKE48_REGISTRATION_TOKEN_FILE");
                    status.set(ConnectorStatus::Disconnected);
                } else {
                    // Standard shell: surface to the Connect-screen banner.
                    // status flips to Error which routes there; without this
                    // the error would be silent (terminal isn't rendered).
                    connect_error.set(Some(display));
                    status.set(ConnectorStatus::Error(e));
                }
            }
        });
    };

    // PLG easy-mode OAuth-first connect: obtain the user JWT, exchange it for a
    // tenant-scoped OTT, stage the OTT for the SDK, then connect. On any failure
    // stop — never fall back to a tokenless connect.
    let plg_sign_in_and_connect = {
        let mut on_connect_clone = on_connect;
        let dispatch = dispatch.clone();
        move |base_config: ConnectorConfig| {
            let mut connecting_step = connecting_step;
            let mut status = status;
            let mut config = config;
            let mut matrix_auth_token = matrix_auth_token;
            let mut matrix_api_url = matrix_api_url;
            let dispatch = dispatch.clone();
            spawn(async move {
                tracing::info!("[CONNECT] plg_sign_in_and_connect spawn entered");
                status.set(ConnectorStatus::Connecting);
                connecting_step.set(Some(ConnectingStep::SigningIn));

                // Drop any process-cached browser token so this sign-in always
                // performs a FRESH login. Otherwise `fetch_matrix_token_browser`
                // returns a stale cached token whose server-side session may be
                // gone (backend: "Auth.verify_token: session not found" ->
                // "Not authenticated"), and retry can never recover because it
                // keeps re-serving the dead token.
                pentest_core::matrix::clear_browser_token_cache();

                // Derive the HTTPS API URL from the connector host using the
                // same logic as the chat_api_url derivation below (connector_app.rs
                // ~801-826). `matrix::normalize_url` is pub(crate) and not
                // reachable from this crate, so use the shared helper added in
                // Step 1b instead.
                let api_url = derive_api_url(&base_config.host, base_config.use_tls);
                tracing::info!("[CONNECT] derived api_url={api_url:?} host={:?} calling fetch_matrix_token_browser", base_config.host);

                let jwt = match pentest_core::matrix::fetch_matrix_token_browser(&api_url).await {
                    Ok(t) => t,
                    Err(e) => {
                        pentest_core::ui_log::emit(TerminalLine::error(format!(
                            "Sign-in failed: {e}"
                        )));
                        status.set(ConnectorStatus::Disconnected);
                        connecting_step.set(None);
                        dispatch(AuthEvent::TokenFailed(e.to_string()));
                        return;
                    }
                };

                // The browser-OAuth JWT is a session-backed Studio token — the
                // credential GraphQL requires. Feed it to the chat path NOW
                // (mirrors the MatrixTokenObtained event) so the chat panel uses
                // this fresh token instead of a stale one restored from the secure
                // store at startup, which would fail with "session not found" /
                // "Not authenticated". The connector JWT that the connect flow
                // emits later via CredentialsUpdated is gRPC-only and deliberately
                // does not touch the chat token. Persisting here also means a
                // relaunch restores THIS working token.
                matrix_api_url.set(api_url.clone());
                matrix_auth_token.set(jwt.clone());
                crate::session::set_auth_token(&jwt);
                // Write matrix_api_url into the authoritative in-memory `settings`
                // signal (not just a detached load_settings copy). Other handlers
                // persist by cloning this signal; if the URL only lived on disk,
                // the next signal-based save_settings would clobber it back to
                // empty and relaunch would force a fresh sign-in. See the same
                // pattern in `on_easy_mode_change`.
                {
                    let mut s = settings.write();
                    s.matrix_api_url = api_url.clone();
                    let _ = save_settings(&s);
                }
                crate::session::persist_matrix_token(&jwt);
                dispatch(AuthEvent::TokenObtained);

                // Exchange the JWT for a tenant-scoped OTT, stage it, and point
                // the SDK at it (STRIKE48_REGISTRATION_TOKEN_FILE) via the shared
                // orchestration so the Dioxus app and crux FFI register the same
                // way.
                let ott =
                    match pentest_core::connector_registration::prepare_connector_registration(
                        &api_url,
                        &jwt,
                        // The OTT is bound to the SDK connector type server-side; mint it
                        // with the same type the later register-with-ott redeems (#386).
                        pentest_core::config::CONNECTOR_TYPE,
                    )
                    .await
                    {
                        Ok(o) => o,
                        Err(e) => {
                            pentest_core::ui_log::emit(TerminalLine::error(format!(
                                "Pre-approval failed: {e}"
                            )));
                            // Setting status to Disconnected while the flow is in
                            // Registering is bridged to AuthEvent::TokenFailed by the
                            // status->flow effect, so easy mode leaves the
                            // "Signing in…" screen instead of stranding on it.
                            status.set(ConnectorStatus::Disconnected);
                            connecting_step.set(None);
                            return;
                        }
                    };

                // Adopt the authoritative tenant so the connector registers under
                // the personal tenant.
                let mut c = base_config;
                c.tenant_id = ott.tenant_id.clone();
                config.set(c.clone());

                pentest_core::ui_log::emit(TerminalLine::info(
                    "Signed in. Registering connector for your workspace...",
                ));
                connecting_step.set(Some(ConnectingStep::Connecting));
                on_connect_clone((c, true));
            });
        }
    };

    // Launch side effects on AuthFlow entry.
    {
        let plg_sign_in_and_connect = plg_sign_in_and_connect.clone();
        let mut launched_signin = use_signal(|| false);
        let mut launched_connect = use_signal(|| false);
        let pick_candidate = pick_candidate.clone();
        use_effect(move || {
            match flow() {
                AuthFlow::SigningIn => {
                    if !*launched_signin.peek() {
                        launched_signin.set(true);
                        launched_connect.set(false);
                        if let Some(c) = pick_candidate() {
                            plg_sign_in_and_connect(c);
                        }
                    }
                }
                AuthFlow::Registering(_) => {
                    // Silent auto-connect path (creds present at startup): connect
                    // without a browser sign-in. Only when we did NOT just sign in.
                    if !*launched_connect.peek() && !*launched_signin.peek() {
                        launched_connect.set(true);
                        if let Some(c) = pick_candidate() {
                            let remember = settings.peek().last_config.is_some();
                            on_connect((c, remember));
                        }
                    }
                }
                _ => {
                    launched_signin.set(false);
                    launched_connect.set(false);
                }
            }
        });
    }

    // Bridge the connector event loop's status/step signals into AuthFlow events.
    {
        let mut last_status = use_signal(|| None::<ConnectorStatus>);
        let dispatch = dispatch.clone();
        use_effect(move || {
            let s = status.read().clone();
            if last_status.peek().as_ref() != Some(&s) {
                last_status.set(Some(s.clone()));
                match s {
                    ConnectorStatus::Registered => dispatch(AuthEvent::ConnectorRegistered),
                    ConnectorStatus::Connecting | ConnectorStatus::Reconnecting => {
                        if let Some(step) = *connecting_step.peek() {
                            dispatch(AuthEvent::ConnectorStep(step));
                        }
                    }
                    // A connect/registration failure sets status to Disconnected
                    // (easy mode) or Error (expert). Easy mode routes purely on
                    // flow(), so if we're mid-connect the flow is stuck in
                    // Registering; bridge the failure to a flow event so the shell
                    // leaves the "Connecting…"/"Signing in…" screen instead of
                    // stranding on it (Cancel-only). Only fire while Registering so
                    // an idle Disconnected at startup doesn't churn the flow.
                    ConnectorStatus::Disconnected | ConnectorStatus::Error(_)
                        if matches!(*flow.peek(), AuthFlow::Registering(_)) =>
                    {
                        dispatch(AuthEvent::TokenFailed(
                            "Connection failed. Please sign in again.".to_string(),
                        ));
                    }
                    _ => {}
                }
            }
        });
    }

    {
        let mut last_step = use_signal(|| None::<ConnectingStep>);
        let dispatch = dispatch.clone();
        use_effect(move || {
            let step = *connecting_step.read();
            if *last_step.peek() != step {
                last_step.set(step);
                if let Some(step) = step {
                    if matches!(*flow.peek(), AuthFlow::Registering(_)) {
                        dispatch(AuthEvent::ConnectorStep(step));
                    }
                }
            }
        });
    }

    // ---- disconnect handler ----
    let on_disconnect = {
        let dispatch = dispatch.clone();
        move |_: ()| {
            let mut s = load_settings();
            s.auto_connect = false;
            let _ = save_settings(&s);

            let connector = connector;
            let mut status = status;
            let mut connecting_step = connecting_step;
            let dispatch = dispatch.clone();

            // Update the UI state SYNCHRONOUSLY, before the async connector
            // shutdown — same pattern as the logout handler. Cancel during
            // SigningIn/Registering must feel instant, and the connection can
            // take seconds to end. Dispatch first, then tear the connector down
            // in the background.
            status.set(ConnectorStatus::Disconnected);
            connecting_step.set(None);
            pentest_core::ui_log::emit(TerminalLine::info("Disconnected"));
            dispatch(AuthEvent::Disconnected);

            end_connection(connector, connect_attempt, not_removed_notice);
        }
    };

    // ---- logout handler (easy mode) ----
    // Full sign-out: drop the chat session token (secure store + process cache),
    // delete the SDK connector credentials so the next launch does a fresh OTT
    // registration, shut the connector down, and route back to the sign-in
    // overlay. Distinct from `on_disconnect`, which only stops the connector but
    // keeps credentials for a silent reconnect.
    let on_logout = {
        let device_id = device_id.clone();
        let dispatch = dispatch.clone();
        move |_: ()| {
            let cfg_now = config.peek().clone();
            let scoped_instance_id = pentest_core::config::ConnectorConfig::env_scoped_instance_id(
                &device_id,
                &cfg_now.host,
            );
            pentest_core::config::ConnectorConfig::clear_credentials(&scoped_instance_id);
            crate::session::clear_matrix_token();
            crate::session::set_auth_token("");
            pentest_core::matrix::clear_browser_token_cache();
            pentest_core::matrix::clear_staged_ott();

            // Stop auto-connect so we land on sign-in, not a silent reconnect.
            let mut s = load_settings();
            s.auto_connect = false;
            let _ = save_settings(&s);

            let connector = connector;
            let mut status = status;
            let mut matrix_auth_token = matrix_auth_token;
            let mut connecting_step = connecting_step;
            let dispatch = dispatch.clone();
            // Update the UI state SYNCHRONOUSLY, before the async connector
            // shutdown: the connection can take seconds to end, and until the
            // token clear + LoggedOut dispatch ran the shell would stay
            // "logged in" and logout would appear to do nothing.
            // The token was already cleared from the session store synchronously
            // above; mirror that into the UI signals + flow here, then shut the
            // connector down in the background.
            matrix_auth_token.set(String::new());
            connecting_step.set(None);
            status.set(ConnectorStatus::Disconnected);
            dispatch(AuthEvent::LoggedOut);
            end_connection(connector, connect_attempt, not_removed_notice);
        }
    };

    // ---- setup handler ----
    // ---- easy-mode toggle (Settings) ----
    // Persist the explicit choice and flip the reactive signal so the shell
    // swaps (easy <-> expert) immediately, no relaunch. Reachable from both the
    // Easy Mode drawer's Settings and the expert SettingsPage so it's never a
    // one-way trap.
    let on_easy_mode_change = move |on: bool| {
        // Update the in-memory `settings` signal, NOT just a fresh load_settings().
        // Other handlers (connect-with-remember, shell mode, telemetry) persist by
        // cloning this signal; if we only wrote a detached copy to disk, the next
        // signal-based save_settings would clobber easy_mode back to None. Writing
        // the signal keeps it authoritative so the choice survives.
        {
            let mut s = settings.write();
            s.easy_mode = Some(on);
            let _ = save_settings(&s);
        }
        easy_mode.set(on);
    };

    let on_start_download = move |_: ()| {
        let mut download_progress = download_progress;

        setup_error.set(None);
        pentest_core::ui_log::emit(TerminalLine::info("Setting up BlackArch environment..."));

        // Set immediately so UI shows progress bar without waiting for poll.
        crate::download_manager::set_global_progress(Some(-1.0));
        download_progress.set(Some(-1.0));

        spawn(async move {
            #[cfg(all(
                feature = "shell-ws",
                not(any(target_os = "android", target_os = "ios"))
            ))]
            {
                let result = match pentest_platform::desktop::sandbox::get_sandbox_manager().await {
                    Ok(manager) => manager.ensure_ready().await.map_err(|e| format!("{}", e)),
                    Err(e) => Err(format!("{}", e)),
                };
                crate::download_manager::set_global_progress(None);
                download_progress.set(None);
                match result {
                    Ok(()) => {
                        blackarch_downloaded.set(true);
                        pentest_core::ui_log::emit(TerminalLine::success(
                            "BlackArch environment ready.".to_string(),
                        ));
                    }
                    Err(e) => {
                        setup_error.set(Some(e.clone()));
                        pentest_core::ui_log::emit(TerminalLine::error(format!(
                            "Setup failed: {}",
                            e
                        )));
                    }
                }
            }
        });
    };

    // ---- derived state ----
    let current_status = status.read().clone();
    let step = *connecting_step.read();
    let page = *active_page.read();
    let screen = compute_screen(&current_status, &step, &page);

    // Compute unread badge: terminal lines added while not on the Logs page
    let total_lines = terminal_lines.read().len();
    let unread = if page == NavPage::Logs {
        last_seen_terminal_count.set(total_lines);
        0
    } else {
        total_lines.saturating_sub(*last_seen_terminal_count.read())
    };

    let blackarch_ready = *blackarch_downloaded.read();

    // ---- optional inline CSS (mobile only) ----
    // Reactive CSS generation - regenerates when theme signals change
    let css_block = if cfg.inject_css {
        let theme_val = *theme.read();
        let radius_val = *border_radius.read();
        let density_val = *density.read();

        let css = crate::theme::generate_theme_css(theme_val, radius_val, density_val);
        let mcss = mobile_css();
        let ucss = utils_css();
        let tcss = crate::view_transitions::theme_transitions_css();
        let toast_css = crate::components::toast_css();
        let matrix_css = crate::components::matrix_rain_css();
        rsx! {
            // Static first-paint fade — its own node so re-injecting the
            // theme CSS below never re-triggers the animation.
            style { {crate::view_transitions::first_paint_fade_css()} }
            style { {css} }
            style { {mcss} }
            style { {ucss} }
            style { {tcss} }
            style { {toast_css} }
            style { {matrix_css} }
        }
    } else {
        rsx! {}
    };

    let is_sage = matches!(*theme.read(), Theme::Sage | Theme::SageLight);
    let root_class = if is_sage {
        format!("{} sage", cfg.container_class)
    } else {
        cfg.container_class.to_string()
    };
    let platform_name = cfg.platform_name;

    rsx! {
        {css_block}

        div { class: "{root_class}",
            NotRemovedNotice { message: not_removed_notice }
            if cfg.capture_import {
                CaptureDialog {
                    stage: capture_stage,
                    status,
                    session_expired,
                    open_chat: move |_| active_page.set(NavPage::Chat),
                }
            }
            if easy_mode() {
                {
                    let host = config.read().host.clone();
                    let chat_api_url = {
                        let sig = matrix_api_url.read().clone();
                        if !sig.is_empty() {
                            sig
                        } else if !host.is_empty() {
                            derive_api_url(&host, config.read().use_tls)
                        } else {
                            String::new()
                        }
                    };
                    match flow() {
                        AuthFlow::SigningIn => rsx! {
                            ConnectingScreen {
                                step: ConnectingStep::SigningIn,
                                host: host.clone(),
                                on_cancel: move |_| on_disconnect(()),
                            }
                        },
                        AuthFlow::Registering(step) => rsx! {
                            ConnectingScreen {
                                step,
                                host: host.clone(),
                                on_cancel: move |_| on_disconnect(()),
                            }
                        },
                        _ => {
                            let d1 = dispatch.clone();
                            let d2 = dispatch.clone();
                            rsx! {
                                EasyModeShell {
                                    api_url: chat_api_url,
                                    auth_token: matrix_auth_token.read().clone(),
                                    tenant_id: config.read().tenant_id.clone(),
                                    chat_mailbox,
                                    conversation_mailbox,
                                    on_logout: on_logout,
                                    on_easy_mode_change: on_easy_mode_change,
                                    // Persist through the authoritative settings
                                    // signal (same handler shape as the expert
                                    // toggle below) so the opt-out survives the
                                    // next signal-based save (#373).
                                    on_telemetry_change: move |v: bool| {
                                        let mut s = settings.write();
                                        s.telemetry_enabled = v;
                                        if let Err(e) = save_settings(&s) {
                                            // Silent persistence failure on a
                                            // privacy toggle is an audit gap
                                            // (pick#458 review V8).
                                            tracing::warn!(
                                                "[ConnectorApp] failed to persist telemetry opt-out: {}",
                                                e
                                            );
                                        }
                                        // Apply immediately: off disables the
                                        // Sentry client (no events/sessions),
                                        // on re-inits. No relaunch needed.
                                        pentest_core::telemetry::set_enabled(v);
                                    },
                                    on_sign_in: move |_| d1(AuthEvent::SignInRequested),
                                    on_chat_event: move |ev| d2(ev),
                                    current_host: config.read().host.clone(),
                                    on_endpoint_save: move |raw: String| {
                                        // Normalize the typed URL the same way the
                                        // expert connect form does. On failure, log
                                        // and keep the old endpoint (the modal already
                                        // validated, so this should not fire).
                                        let normalized = match ConnectorConfig::normalize_host(&raw) {
                                            Ok(n) => n.value,
                                            Err(e) => {
                                                tracing::warn!("change-server: rejected URL {raw:?}: {e}");
                                                return;
                                            }
                                        };
                                        // Derive the chat API URL from the new host.
                                        let api = pentest_core::connector_registration::derive_api_url(
                                            &normalized,
                                            config.peek().use_tls,
                                        );
                                        // Update in-memory config + chat URL signals.
                                        {
                                            let mut c = config.write();
                                            c.host = normalized.clone();
                                        }
                                        matrix_api_url.set(api.clone());
                                        // Persist so the new endpoint survives restart
                                        // (last_config wins over the baked default at
                                        // startup — see connector_app.rs:455).
                                        {
                                            let mut s = settings.write();
                                            s.last_config = Some(config.peek().clone());
                                            s.matrix_api_url = api;
                                            let _ = save_settings(&s);
                                        }
                                        // Kick off a fresh sign-in against the new
                                        // server. Without this the endpoint updates
                                        // silently but the flow stays parked on the
                                        // "Couldn't connect" screen (Failed/AwaitingGesture)
                                        // — the user changed the server and nothing
                                        // happened. SignInRequested advances Failed{reauth}
                                        // / AwaitingGesture / Disconnected -> SigningIn,
                                        // which drives the connect effect.
                                        tracing::info!(
                                            "change-server: reconnecting to {}",
                                            config.peek().host
                                        );
                                        dispatch(AuthEvent::SignInRequested);
                                    },
                                    sandbox_available: sandbox_available(),
                                    shell_mode: pentest_core::shell_mode::effective_shell_mode(settings.read().shell_mode),
                                    on_shell_mode_change: move |mode: ShellMode| {
                                        if mode == ShellMode::Proot && !sandbox_available() {
                                            return;
                                        }
                                        let mut s = settings.write();
                                        pentest_core::shell_mode::choose_shell_mode(&mut s, mode);
                                        let _ = save_settings(&s);
                                        if let Some(set_sb) = cfg.set_sandbox {
                                            set_sb(mode == ShellMode::Proot);
                                        }
                                    },
                                    banner: if show_wsl_banner {
                                        Some(rsx! {
                                            WslInstallBanner {
                                                installing: wsl_installing(),
                                                reboot_required: wsl_reboot_required(),
                                                error: wsl_install_error(),
                                                on_dismiss: on_wsl_dismiss,
                                                on_install: on_wsl_install,
                                                on_how: on_wsl_how,
                                            }
                                        })
                                    } else {
                                        None
                                    },
                                }
                            }
                        },
                    }
                }
            } else if matches!(flow(), AuthFlow::Failed { reauth: true, .. }) {
                // Chat session token died (ChatAuthDead -> Failed{reauth}). The
                // gRPC connector may still be "Registered", so the workspace would
                // otherwise sit there throwing "Not authenticated" with no way
                // back. Surface a re-sign-in prompt (mirrors easy mode's overlay);
                // tapping it dispatches SignInRequested, which the general
                // SigningIn launch effect turns into a fresh browser sign-in.
                {
                    let d_reauth = dispatch.clone();
                    rsx! {
                        div { class: "connect-screen",
                            span {
                                class: "header-logo mb-8",
                                dangerous_inner_html: STRIKE48_SIDEBAR_LOGO_SVG,
                            }
                            h1 { class: "mb-4", "Session expired" }
                            span { class: "connect-subtitle",
                                "Your Strike48 session expired. Sign in again to continue."
                            }
                            button {
                                r#type: "button",
                                class: "success",
                                onclick: move |_| d_reauth(AuthEvent::SignInRequested),
                                "Sign in"
                            }
                        }
                    }
                }
            } else {
                match screen {
                    AppScreen::Connect => rsx! {
                    div { class: "connect-screen",
                        span {
                            class: "header-logo mb-8",
                            dangerous_inner_html: STRIKE48_SIDEBAR_LOGO_SVG,
                        }
                        h1 { class: "mb-4", "Pentest" }
                        span {
                            class: "connect-subtitle",
                            "{platform_name}"
                        }
                        ConfigForm {
                            config: config.read().clone(),
                            on_connect: on_connect,
                            is_connecting: false,
                            remember: settings.read().auto_connect,
                            external_error: connect_error.read().clone(),
                        }
                    }
                },

                AppScreen::Connecting(step) => {
                    let host = config.read().host.clone();
                    rsx! {
                        ConnectingScreen {
                            step: step,
                            host: host,
                            on_cancel: move |_| {
                                on_disconnect(());
                            },
                        }
                    }
                },

                AppScreen::Connected(page) => {
                    let host = config.read().host.clone();
                    let shell_mode_str = match pentest_core::shell_mode::effective_shell_mode(settings.read().shell_mode) {
                        ShellMode::Native => "native".to_string(),
                        ShellMode::Proot => "proot".to_string(),
                    };

                    // Derive chat API URL: prefer the signal (set by
                    // CredentialsUpdated), fall back to config host so the
                    // ChatPanel has a URL immediately after connection — even
                    // before the auth token arrives.
                    let chat_api_url = {
                        let sig = matrix_api_url.read().clone();
                        if !sig.is_empty() {
                            sig
                        } else if !host.is_empty() {
                            derive_api_url(&host, config.read().use_tls)
                        } else {
                            String::new()
                        }
                    };

                    {
                        let page_subtitle = match page {
                            NavPage::Dashboard => Some(host.clone()),
                            NavPage::Tools => Some("12 connector tools available".to_string()),
                            _ => None,
                        };
                        let page_actions = if page == NavPage::Dashboard {
                            Some(rsx! {
                                button {
                                    class: "desktop-header-btn",
                                    title: "Chat",
                                    onclick: move |_| {
                                        active_page.set(NavPage::Chat);
                                    },
                                    MessageCircle { size: 20 }
                                }
                            })
                        } else {
                            None
                        };
                        rsx! {
                            AppLayout {
                                active_page: page,
                                page_subtitle,
                                page_actions,
                                on_navigate: move |p: NavPage| {
                                    if p == NavPage::Logs {
                                        last_seen_terminal_count.set(terminal_lines.peek().len());
                                    }
                                    active_page.set(p);
                                },
                                connected: true,
                                unread_logs: unread,
                                host: host.clone(),
                                api_url: chat_api_url.clone(),
                                auth_token: matrix_auth_token.read().clone(),
                                on_open_conversation: move |conv_id: String| {
                                    conversation_mailbox.set(Some(conv_id));
                                    active_page.set(NavPage::Chat);
                                },

                                // Page content — routed by ConnectorPages
                                ConnectorPages {
                                    active_page: page,
                                    host: host,
                                    terminal_lines,
                                    workspace_path,
                                    shell_mode: shell_mode_str,
                                    blackarch_downloaded: blackarch_ready,
                                    download_progress: *download_progress.read(),
                                    setup_error: setup_error.read().clone(),
                                    on_open_chat: move |msg: String| {
                                        if !msg.is_empty() {
                                            chat_mailbox.set(Some(msg));
                                        }
                                        active_page.set(NavPage::Chat);
                                    },
                                    on_open_shell: move |_| {
                                        active_page.set(NavPage::Shell);
                                    },
                                    telemetry_enabled: settings.read().telemetry_enabled,
                                    on_telemetry_change: move |v: bool| {
                                        let mut s = settings.write();
                                        s.telemetry_enabled = v;
                                        if let Err(e) = save_settings(&s) {
                                            // Silent persistence failure on a
                                            // privacy toggle is an audit gap
                                            // (pick#458 review V8).
                                            tracing::warn!(
                                                "[ConnectorApp] failed to persist telemetry opt-out: {}",
                                                e
                                            );
                                        }
                                        // Apply immediately: off disables the
                                        // Sentry client (no events/sessions),
                                        // on re-inits. No relaunch needed.
                                        pentest_core::telemetry::set_enabled(v);
                                    },
                                    easy_mode_on: easy_mode(),
                                    on_easy_mode_change: on_easy_mode_change,
                                    on_disconnect: move |_| on_disconnect(()),
                                    on_start_download: on_start_download,
                                    settings_shell_mode: pentest_core::shell_mode::effective_shell_mode(settings.read().shell_mode),
                                    sandbox_available: sandbox_available(),
                                    on_chat_event: {
                                        let d = dispatch.clone();
                                        move |ev| d(ev)
                                    },
                                    on_shell_mode_change: move |mode: ShellMode| {
                                        // Defense in depth: ignore a switch to Proot when no
                                        // sandbox backend is available on this machine. The
                                        // Settings toggle already disables it, but a stale or
                                        // programmatic request must not enable sandboxing.
                                        if mode == ShellMode::Proot && !sandbox_available() {
                                            tracing::warn!(
                                                "Ignoring switch to Proot: no sandbox backend available"
                                            );
                                            return;
                                        }
                                        let mut s = settings.write();
                                        pentest_core::shell_mode::choose_shell_mode(&mut s, mode);
                                        let _ = save_settings(&s);
                                        if let Some(set_sb) = cfg.set_sandbox {
                                            set_sb(mode == ShellMode::Proot);
                                        }
                                    },
                                    wifi_adapter: settings.read().wifi_adapter.clone(),
                                    on_wifi_adapter_change: move |adapter: Option<String>| {
                                        let mut s = settings.write();
                                        s.wifi_adapter = adapter;
                                        let _ = save_settings(&s);
                                    },
                                    theme: *theme.read(),
                                    on_theme_change: move |t: Theme| {
                                        let mut s = settings.write();
                                        s.theme = t;
                                        let _ = save_settings(&s);
                                        theme.set(t);
                                    },
                                    border_radius: *border_radius.read(),
                                    on_border_radius_change: move |r: BorderRadius| {
                                        let mut s = settings.write();
                                        s.border_radius = r;
                                        let _ = save_settings(&s);
                                        border_radius.set(r);
                                    },
                                    density: *density.read(),
                                    on_density_change: move |d: Density| {
                                        let mut s = settings.write();
                                        s.density = d;
                                        let _ = save_settings(&s);
                                        density.set(d);
                                    },
                                    api_url: chat_api_url,
                                    auth_token: matrix_auth_token.read().clone(),
                                    tenant_id: config.read().tenant_id.clone(),
                                    chat_mailbox,
                                    conversation_mailbox,
                                    on_capture_files,
                                    capture_stage: Some(capture_stage),
                                }
                            }
                        }
                    }
                },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConnectorEvent;

    /// What a disconnect and a late event did.
    #[component]
    fn DisconnectHarness(instance_id: String) -> Element {
        let status = use_signal(|| ConnectorStatus::Connecting);
        let connecting_step = use_signal(|| None);
        let config = use_signal(ConnectorConfig::default);
        let settings = use_signal(pentest_core::config::AppSettings::default);
        let matrix_api_url = use_signal(String::new);
        let matrix_auth_token = use_signal(String::new);
        let connector = use_signal(|| None);
        let attempts = use_signal(|| 0);
        let notice = use_signal(|| None);
        let mut done = use_signal(|| false);
        use_hook(|| {
            let mut connector = connector;
            let config_now = ConnectorConfig {
                instance_id: instance_id.clone(),
                ..ConnectorConfig::default()
            };
            let lv_connector =
                LiveViewConnector::new(config_now, pentest_core::tools::ToolRegistry::new());
            let workspace = lv_connector.workspace_path().unwrap().clone();
            let events = lv_connector.event_tx.clone();
            let event_rx = lv_connector.event_rx();
            let session = ConnectorSession::new(lv_connector);
            connector.set(Some(session.clone()));
            let signals = EventLoopSignals {
                status,
                connecting_step,
                config,
                settings,
                matrix_api_url,
                matrix_auth_token,
            };
            spawn(async move {
                let registered = ConnectorEvent::StatusChanged(ConnectorStatus::Registered);
                let late = ConnectorEvent::StatusChanged(ConnectorStatus::Disconnected);
                assert!(events.send(registered).is_ok());
                let event_loop = run_event_loop(event_rx, signals, session.stop_flag());
                let user = async {
                    while *status.peek() != ConnectorStatus::Registered {
                        tokio::task::yield_now().await;
                    }
                    end_connection(connector, attempts, notice);
                    assert!(session.is_stopped(), "a reconnect must see it at once");
                    assert!(events.send(late).is_ok());
                };
                tokio::join!(event_loop, user);
                while workspace.exists() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                done.set(true);
            });
        });
        rsx! { "done={done} status={status:?} attempts={attempts} notice={notice:?}" }
    }

    #[tokio::test]
    async fn a_disconnect_removes_the_workspace_and_silences_the_connection() {
        let _env = crate::liveview_connector::env_lock().await;
        let instance_id = format!("disconnect-test-{}", uuid::Uuid::new_v4());
        let workspace = pentest_core::workspace::workspace_root().join(&instance_id);
        let props = DisconnectHarnessProps { instance_id };
        let mut dom = VirtualDom::new_with_props(DisconnectHarness, props);
        dom.rebuild_in_place();
        assert!(workspace.exists());

        let settled = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while !dioxus_ssr::render(&dom).starts_with("done=true") {
                dom.wait_for_work().await;
                dom.render_immediate_to_vec();
            }
        });
        settled.await.expect("the disconnect must finish");

        assert_eq!(
            dioxus_ssr::render(&dom),
            "done=true status=Registered attempts=1 notice=None"
        );
        assert!(!workspace.exists());
    }

    #[tokio::test]
    async fn a_new_connection_ends_the_one_it_replaces_first() {
        let _env = crate::liveview_connector::env_lock().await;
        let id = format!("reconnect-test-{}", uuid::Uuid::new_v4());
        let config = ConnectorConfig {
            instance_id: id.clone(),
            ..ConnectorConfig::default()
        };
        let lv_connector = LiveViewConnector::new(config, pentest_core::tools::ToolRegistry::new());
        let workspace = lv_connector.workspace_path().unwrap().clone();
        let session = ConnectorSession::new(lv_connector);
        let dom = VirtualDom::new(|| rsx! {});
        let (connector, mut attempts, notice) = dom.in_scope(ScopeId::ROOT, || {
            let connector = Signal::new(Some(session.clone()));
            (connector, Signal::new(1), Signal::new(None))
        });
        let short = std::time::Duration::from_millis(100);
        let long = std::time::Duration::from_secs(10);

        // Signed in again without a disconnect: the live connection ends.
        let run = session.hold_like_a_run(short * 3).await;
        let replaced = replace_connection(connector, attempts, 1, &id, notice);
        tokio::pin!(replaced);
        assert!(tokio::time::timeout(short, &mut replaced).await.is_err());
        assert_eq!(tokio::time::timeout(long, replaced).await, Ok(true));
        assert!(run.is_finished());
        assert!(workspace.exists());

        // A disconnect in between: the folder goes, and so does the attempt.
        attempts.set(2);
        session.request_close();
        let replaced = replace_connection(connector, attempts, 1, &id, notice);
        assert_eq!(tokio::time::timeout(long, replaced).await, Ok(false));
        assert!(!workspace.exists());
        drop(dom);
    }

    #[component]
    fn AuthHarness(start: AuthFlow, events: Vec<AuthEvent>) -> Element {
        let flow = use_signal(|| start.clone());
        let session_expired = use_signal(|| false);
        use_hook(|| {
            for event in events.clone() {
                apply_auth_event(flow, session_expired, event);
            }
        });
        rsx! { "{flow:?} expired={session_expired}" }
    }

    fn after(start: AuthFlow, events: &[AuthEvent]) -> String {
        let events = events.to_vec();
        let mut dom = VirtualDom::new_with_props(AuthHarness, AuthHarnessProps { start, events });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    // After a manual connect the flow stays where it was, so it cannot tell.
    #[test]
    fn an_expired_sign_in_is_noticed_when_the_flow_ignores_it() {
        for start in [AuthFlow::AwaitingGesture, AuthFlow::Disconnected] {
            let expired = after(start.clone(), &[AuthEvent::ChatAuthDead]);
            assert_eq!(expired, format!("{start:?} expired=true"));
            let again = after(start, &[AuthEvent::ChatAuthDead, AuthEvent::ChatReady]);
            assert!(again.contains("expired=false"), "{again}");
        }
    }

    #[test]
    fn the_flow_still_follows_every_event() {
        let flow = after(
            AuthFlow::Connected { chat_ready: true },
            &[AuthEvent::ChatAuthDead, AuthEvent::SignInRequested],
        );
        assert_eq!(flow, "SigningIn expired=true");
    }
}
