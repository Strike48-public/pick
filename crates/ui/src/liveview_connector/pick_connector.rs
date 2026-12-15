//! `BaseConnector` implementation for Pick.
//!
//! `PickConnector` wraps the shared domain state (tool registry, workspace,
//! event bus, WS connection map, etc.) and delegates to the tool execution
//! and LiveView proxy logic that previously lived in `LiveViewConnector`'s
//! manual message loop.
//!
//! The SDK's `ConnectorRunner` drives this struct: connection management,
//! registration, keepalive, OTT exchange, and reconnection are all handled
//! by the runner — we only implement the business callbacks.

use crate::ipc::IpcAddr;
use crate::liveview_connector::tools;
use crate::liveview_connector::{ConnectorEvent, WsConnectionState};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use pentest_core::tools::ToolRegistry;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use strike48_connector::{
    AppManifest, AppPageRequest, AppPageResponse, BaseConnector, BodyEncoding, ConnectorBehavior,
    ConnectorHandle, NavigationConfig, PayloadEncoding, TaskTypeSchema, WsCloseRequest, WsFrame,
    WsFrameType, WsOpenRequest,
};
use tokio::sync::{broadcast, mpsc, RwLock};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tracing::Instrument;

use super::injections::inject_websocket_shim;
use super::token_refresh;

/// Pick's `BaseConnector` implementation.
///
/// Holds all shared state needed by execute and WS callbacks. Constructed
/// once and handed to `ConnectorRunner::new()` as `Arc<dyn BaseConnector>`.
pub(crate) struct PickConnector {
    pub tools: Arc<RwLock<ToolRegistry>>,
    pub workspace_path: Option<PathBuf>,
    pub event_tx: broadcast::Sender<ConnectorEvent>,
    pub ws_connections: Arc<DashMap<String, WsConnectionState>>,
    pub matrix_client: Arc<RwLock<Option<pentest_core::matrix::MatrixChatClient>>>,
    pub connector_name: String,
    pub instance_id: String,
    pub aggression_level: Arc<RwLock<pentest_core::aggression::AggressionLevel>>,
    /// IPC address for the local LiveView server (set after start_liveview_server)
    pub ipc_addr: Arc<RwLock<Option<IpcAddr>>>,
    /// Reference to the ConnectorRunner for invoke_capability calls (artifact uploads).
    /// Set after the runner is created, before `.run()` is called.
    pub runner: Arc<RwLock<Option<Arc<strike48_connector::ConnectorRunner>>>>,
    /// Matrix API URL derived from config for tool context
    pub matrix_api_url: String,
    /// Operator-provided test identities (pick#162), loaded once from the
    /// gitignored identities file at construction and cloned into each tool
    /// context. Empty when no identities file is present.
    pub identities: Arc<pentest_core::identity::IdentityStore>,
    /// Per-engagement tool-execution budget envelope (agent hardening C3).
    /// Enforced in [`PickConnector::execute_with_context`]; reset on
    /// `begin_scan`. Defaults to the configured aggression level's envelope.
    pub budget: pentest_core::budget::SessionBudget,
    /// Pick's own limit on concurrent tool calls (pick#513). Matrix schedules
    /// against the advertised value; this is the backstop when it does not.
    pub call_slots: CallSlots,
    /// Reports the sandbox backend confining tool commands, if any. A field so
    /// tests can fix it; production uses `pentest_platform::workspace_confining_sandbox`.
    pub sandbox_probe: fn() -> Option<String>,
    /// Whether the command sandbox is turned on, to tell a disabled sandbox
    /// from an unavailable one when nothing confines commands. A field so
    /// tests can fix it; production uses [`sandbox_switched_on`].
    pub sandbox_enabled_probe: fn() -> bool,
    /// What the last registration said about isolation, and the wake-up for
    /// the watcher that re-registers when the sandbox state moves away from it.
    pub isolation: IsolationAdvert,
}

/// What the last registration told Matrix about engagement isolation.
/// `metadata()` writes it each time the SDK builds a registration, so it always
/// matches what Matrix was last told.
#[derive(Default)]
pub(crate) struct IsolationAdvert {
    /// `None` before the first registration; then `Some(None)` when isolation
    /// was advertised, or `Some(Some(blocker))` with the reason that was sent
    /// instead. The reason is kept, not only whether isolation was on, so a
    /// reason that changes while isolation stays off (the sandbox is turned
    /// on but is not verified yet) also reaches Matrix.
    sent: std::sync::Mutex<Option<Option<IsolationBlocker>>>,
    /// Woken when a tool call finds the advertised state stale, so the watcher
    /// re-registers at once instead of at its next tick.
    stale: tokio::sync::Notify,
}

impl IsolationAdvert {
    /// What the last registration sent; see [`Self::sent`].
    fn last_sent(&self) -> Option<Option<IsolationBlocker>> {
        *self.sent.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn record(&self, blocker: Option<IsolationBlocker>) {
        *self.sent.lock().unwrap_or_else(|e| e.into_inner()) = Some(blocker);
    }

    /// Whether the last registration advertised isolation.
    fn advertised(&self) -> bool {
        self.last_sent() == Some(None)
    }
}

/// How often the watcher compares the sandbox state with what was advertised.
/// The probe is two atomic loads, so this is cheap; it bounds how long the
/// sandbox can come up before Pick advertises isolation again. Losing
/// isolation does not wait for it: tool calls check on every call.
pub(crate) const ISOLATION_RECHECK_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(5);

/// Outcome of one [`PickConnector::refresh_isolation_with`] pass.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum IsolationRefresh {
    /// The advertised state matches the sandbox; nothing was sent.
    Current,
    /// The state moved and a registration with fresh metadata was sent.
    Reregistered,
    /// The state moved but nothing could be sent (no stream or no JWT yet, or
    /// the send failed); the next registration carries the fresh state.
    Deferred,
}

/// Registration metadata key: this Pick keeps evidence per engagement, so
/// Matrix may let it serve several engagements at once (Shared mode).
pub(crate) const ENGAGEMENT_ISOLATION_METADATA_KEY: &str = "engagement_isolation";
/// Version of the isolation contract this Pick implements.
pub(crate) const ENGAGEMENT_ISOLATION_VERSION: &str = "v1";
/// Registration metadata key carrying why isolation is withheld, as an
/// [`IsolationBlocker::code`]. Present exactly when
/// [`ENGAGEMENT_ISOLATION_METADATA_KEY`] is absent, so Matrix can show the
/// reason a Pick cannot be Shared instead of guessing.
pub(crate) const ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY: &str = "engagement_isolation_blocker";

/// Why a Pick cannot keep engagements apart. The [`code`](Self::code) is
/// a stable wire value: Matrix maps it to operator text, so never rename one;
/// add a new variant instead (Matrix shows a generic reason for a code it does
/// not know).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IsolationBlocker {
    /// Test identities are loaded once per Pick and serve every engagement on
    /// it (per-engagement identities wait on pick#312).
    StoredIdentities,
    /// The command sandbox is turned off (the UI toggle, or `DISABLE_SANDBOX`).
    SandboxDisabled,
    /// The sandbox is on, but no backend that confines commands to their
    /// workspace is available: none installed, not verified yet (a command
    /// has not run on it, see `SandboxManager::verify`), its check failed, or
    /// one that can reach the host disk. Also a build with no command sandbox
    /// at all (mobile), where there is no toggle to turn on.
    SandboxUnavailable,
}

impl IsolationBlocker {
    /// The value sent under [`ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY`].
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::StoredIdentities => "stored_identities",
            Self::SandboxDisabled => "sandbox_disabled",
            Self::SandboxUnavailable => "sandbox_unavailable",
        }
    }

    /// Operator text for logs and refused calls.
    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::StoredIdentities => "test identities are loaded Pick-wide",
            Self::SandboxDisabled => {
                "the command sandbox is disabled, so tool commands are not confined to their workspace"
            }
            Self::SandboxUnavailable => {
                "no sandbox that confines tool commands to their workspace is available"
            }
        }
    }
}
/// Registration metadata key carrying [`CallSlots::limit`].
pub(crate) const MAX_CONCURRENT_TOOLS_METADATA_KEY: &str = "max_concurrent_tools";
/// Stable `error_code` on a refused call, so Matrix requeues it instead of
/// recording a tool failure.
pub(crate) const BUSY_ERROR_CODE: &str = "pick_busy";

/// Operator override for [`CallSlots`]; it can only lower the default.
const MAX_CONCURRENT_TOOLS_ENV: &str = "PICK_MAX_CONCURRENT_TOOLS";
/// The highest aggression level's specialist cap, so Pick never throttles its
/// own most aggressive mode.
const DEFAULT_MAX_CONCURRENT_TOOLS: usize = 16;

/// SDK request permits kept free above Pick's tool limit. The SDK takes a
/// permit for every request before handing it to Pick, including LiveView app
/// proxy requests (page and asset loads, which a browser fans out several at a
/// time per open tab) and the extra tool calls Pick refuses as `pick_busy`.
/// None of those take a Pick call slot, so without room for them a burst of app
/// traffic while every slot is busy would park the next tool call inside the
/// SDK. 64 covers about ten open tabs loading at once.
const SDK_APP_REQUEST_HEADROOM: usize = 64;

/// Lowest SDK request limit Pick sets: the SDK default (1000) Pick ran with
/// before it set the value itself, so setting it explicitly changes nothing in
/// today's behaviour. The headroom term above is what keeps the invariant if
/// the tool limit is ever raised past it.
const SDK_MIN_CONCURRENT_REQUESTS: usize = 1000;

/// The strike48-connector SDK's `max_concurrent_requests` for a Pick whose
/// tool limit is `tool_limit` (strikekit-multi-pick task 5.9). It must stay
/// above the tool limit: the SDK waits for a permit before Pick sees the call,
/// so a smaller SDK limit would make calls wait inside the SDK, Pick would
/// never answer `pick_busy`, and the wait would use up Matrix's tool timeout.
pub(crate) fn sdk_max_concurrent_requests(tool_limit: usize) -> usize {
    tool_limit
        .saturating_add(SDK_APP_REQUEST_HEADROOM)
        .max(SDK_MIN_CONCURRENT_REQUESTS)
}

/// Set the SDK request limit from Pick's effective tool limit. Called on the
/// SDK config before the runner is built, which sizes its semaphore once.
pub(crate) fn apply_sdk_request_limit(
    sdk_config: &mut strike48_connector::ConnectorConfig,
    call_slots: &CallSlots,
) {
    sdk_config.max_concurrent_requests = sdk_max_concurrent_requests(call_slots.limit());
}

/// A fixed pool of tool-call slots. A call takes one before anything starts
/// and refuses at once when none is free; the slot returns when the call ends.
#[derive(Clone)]
pub(crate) struct CallSlots {
    limit: usize,
    semaphore: Arc<tokio::sync::Semaphore>,
}

impl CallSlots {
    pub(crate) fn new(limit: usize) -> Self {
        let limit = limit.max(1);
        Self {
            limit,
            semaphore: Arc::new(tokio::sync::Semaphore::new(limit)),
        }
    }

    /// The default, lowered by `PICK_MAX_CONCURRENT_TOOLS` when set to a
    /// smaller positive integer.
    pub(crate) fn from_env() -> Self {
        let requested = std::env::var(MAX_CONCURRENT_TOOLS_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok());
        Self::new(Self::resolve_limit(requested))
    }

    fn resolve_limit(requested: Option<usize>) -> usize {
        match requested {
            Some(n) if n >= 1 => n.min(DEFAULT_MAX_CONCURRENT_TOOLS),
            _ => DEFAULT_MAX_CONCURRENT_TOOLS,
        }
    }

    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    fn try_take(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.semaphore.clone().try_acquire_owned().ok()
    }
}

/// Whether the operator has the command sandbox switched on, for
/// [`PickConnector::sandbox_enabled_probe`]. A build with no command sandbox
/// (mobile) has no switch, so it counts as on: the reason sent is then
/// `sandbox_unavailable`, not `sandbox_disabled`, which would point the
/// operator at a toggle that does nothing there.
pub(crate) fn sandbox_switched_on() -> bool {
    sandbox_switch_reads_on(
        pentest_platform::has_command_sandbox(),
        pentest_platform::is_sandbox_enabled,
    )
}

fn sandbox_switch_reads_on(has_command_sandbox: bool, is_enabled: fn() -> bool) -> bool {
    !has_command_sandbox || is_enabled()
}

impl PickConnector {
    /// Why this Pick cannot keep engagements apart, or `None` when it can.
    /// Matrix runs several engagements on a Pick (Shared mode) only if it
    /// advertises isolation, so every check fails closed.
    fn isolation_blocker(&self) -> Option<IsolationBlocker> {
        // Test identities come from one operator file per Pick and serve every
        // engagement on it; per-engagement provisioning waits on pick#312.
        if !self.identities.is_empty() {
            return Some(IsolationBlocker::StoredIdentities);
        }
        // Evidence is scoped per engagement (#616), but a command running on
        // the host, or under WSL with the Windows drives mounted, can still
        // read another engagement's files.
        if (self.sandbox_probe)().is_none() {
            return Some(if (self.sandbox_enabled_probe)() {
                IsolationBlocker::SandboxUnavailable
            } else {
                IsolationBlocker::SandboxDisabled
            });
        }
        None
    }

    /// Why this Pick must stop claiming isolation it advertised, or `None`.
    /// `Some` only when the last registration advertised isolation and a
    /// blocker has appeared since (the sandbox was turned off or became
    /// unavailable), so Matrix may still treat this Pick as Shared.
    fn isolation_lost(&self) -> Option<IsolationBlocker> {
        if !self.isolation.advertised() {
            return None;
        }
        self.isolation_blocker()
    }

    /// Whether the sandbox state no longer matches what Matrix was last told:
    /// isolation turned on or off, or it stays off for a different reason
    /// (for example the sandbox was turned on but is not verified yet, so
    /// `sandbox_disabled` must become `sandbox_unavailable`).
    fn isolation_stale(&self) -> bool {
        let current = self.isolation_blocker();
        match self.isolation.last_sent() {
            // Nothing registered yet: only an isolated Pick has something to
            // announce early; the first registration carries the reason.
            None => current.is_none(),
            Some(sent) => sent != current,
        }
    }

    /// Re-register when the advertised isolation is stale, so Matrix sees the
    /// current state: a Pick whose sandbox was turned off stops claiming
    /// isolation (and Matrix treats it as Exclusive for new work), and one
    /// whose sandbox came up starts claiming it. `reregister` sends the
    /// registration; it is a parameter so tests can stand in for the runner.
    pub(crate) async fn refresh_isolation_with<F, Fut>(&self, reregister: F) -> IsolationRefresh
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<bool, String>>,
    {
        if !self.isolation_stale() {
            return IsolationRefresh::Current;
        }
        let reason = self.isolation_blocker();
        tracing::info!(
            isolated = reason.is_none(),
            reason = reason.map(IsolationBlocker::description).unwrap_or(""),
            "sandbox state changed since registration; re-registering engagement isolation"
        );
        match reregister().await {
            Ok(true) => IsolationRefresh::Reregistered,
            Ok(false) => IsolationRefresh::Deferred,
            Err(e) => {
                tracing::warn!(
                    error = e.as_str(),
                    "re-registration failed; the SDK reconnects and registers again"
                );
                IsolationRefresh::Deferred
            }
        }
    }

    /// [`Self::refresh_isolation_with`] against the live runner.
    pub(crate) async fn refresh_isolation(&self) -> IsolationRefresh {
        let runner = self.runner.read().await.clone();
        self.refresh_isolation_with(|| async move {
            match runner {
                Some(runner) => runner.reregister().await.map_err(|e| e.to_string()),
                None => Ok(false),
            }
        })
        .await
    }

    /// Keep the advertised isolation in step with the sandbox until
    /// `shutdown` is set: check every [`ISOLATION_RECHECK_INTERVAL`], or at
    /// once when a tool call finds it stale.
    pub(crate) fn spawn_isolation_watcher(
        connector: Arc<Self>,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while !shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::select! {
                    _ = tokio::time::sleep(ISOLATION_RECHECK_INTERVAL) => {}
                    _ = connector.isolation.stale.notified() => {}
                }
                if shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                connector.refresh_isolation().await;
            }
        })
    }

    /// When the sandbox is on, set it up in the background (download and
    /// provision the rootfs) and wake the isolation watcher when that ends, so
    /// Pick advertises engagement isolation as soon as the sandbox is verified
    /// usable. A sandbox that cannot be set up is logged as an error at start;
    /// Pick then keeps withholding isolation, and tool calls fail closed.
    pub(crate) fn spawn_sandbox_warm_up(
        connector: Arc<Self>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if !pentest_platform::is_sandbox_enabled() {
            return None;
        }
        Some(tokio::spawn(async move {
            tracing::info!("sandbox is on; setting it up before advertising engagement isolation");
            match pentest_platform::warm_sandbox().await {
                Ok(backend) => tracing::info!(
                    backend = backend.as_str(),
                    "sandbox ready; tool commands are confined to their workspace"
                ),
                Err(e) => tracing::error!(
                    error = e.as_str(),
                    "sandbox is on but cannot run commands: Pick does not advertise engagement isolation, and sandboxed tool calls fail until this is fixed"
                ),
            }
            connector.isolation.stale.notify_one();
        }))
    }

    /// Proxy an app request to the local LiveView server over IPC.
    async fn proxy_to_liveview(&self, request: &AppPageRequest) -> AppPageResponse {
        let path = &request.path;
        let target_path = if path == "/" || path.is_empty() {
            "/liveview"
        } else {
            path
        };

        let ipc_addr = self.ipc_addr.read().await.clone();
        let Some(ipc_addr) = ipc_addr else {
            return AppPageResponse::error(502, "LiveView server not started".to_string());
        };

        tracing::debug!("Proxying {} -> {}{}", path, ipc_addr, target_path);

        match tools::ipc_http_get(&ipc_addr, target_path).await {
            Ok((status, content_type, body)) => {
                let mut body_str = String::from_utf8_lossy(&body).to_string();

                if content_type.contains("html") {
                    body_str = inject_websocket_shim(&body_str);
                }

                AppPageResponse {
                    content_type,
                    body: body_str,
                    status,
                    encoding: BodyEncoding::Utf8,
                    headers: HashMap::new(),
                }
            }
            Err(e) => {
                tracing::error!("LiveView proxy error: {}", e);
                AppPageResponse::error(502, format!("LiveView unavailable: {}", e))
            }
        }
    }

    /// Derive Matrix API URL (forwarded from config to maintain same logic)
    fn derive_matrix_api_url(&self) -> String {
        self.matrix_api_url.clone()
    }

    /// Emit a ConnectorEvent, writing its line to the shared Logs buffer the
    /// same way `LiveViewConnector::send_event` does. Real tool calls arrive
    /// here, so without it they never reached the LiveView Logs page.
    fn send_event(&self, event: ConnectorEvent) {
        if let Some(line) = event.terminal_line() {
            pentest_core::ui_log::emit(line);
        }
        let _ = self.event_tx.send(event);
    }
}

impl BaseConnector for PickConnector {
    /// The SDK connector type, NOT the persona `connector_name` (#386).
    ///
    /// The SDK runner feeds this to every auth path: `OttProvider::new`,
    /// `register_with_ott` (the pre-approved OTT redemption the server
    /// validates against the type the host minted the token for), and
    /// `load_saved_credentials` (the `{connector_type}_{instance_id}` file
    /// name). It also lands verbatim in the WebSocket
    /// `RegisterConnectorRequest.connector_type`. Returning the persona here
    /// redeemed otherwise-valid OTTs with the wrong type and fragmented the
    /// saved-credential file per persona. The persona identity keeps flowing
    /// where it belongs: `with_agent_name` for tool contexts and the chat
    /// panel's persona creation.
    fn connector_type(&self) -> &str {
        pentest_core::config::CONNECTOR_TYPE
    }

    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn behaviors(&self) -> Vec<ConnectorBehavior> {
        vec![ConnectorBehavior::Tool, ConnectorBehavior::App]
    }

    fn metadata(&self) -> HashMap<String, String> {
        // We build tool_schemas and app_manifest dynamically. The SDK's
        // `build_registration_metadata` will auto-inject tool_schemas from
        // capabilities() if we don't provide it, but we include it explicitly
        // for the app_manifest.
        let hostname = whoami::fallible::hostname().unwrap_or_else(|_| "unknown".to_string());

        let manifest = AppManifest::new(&hostname, "/")
            .description("Browse files and access the interactive shell")
            .icon("hero-command-line")
            .navigation(NavigationConfig::nested(&["Apps"]))
            .api_access();

        let manifest_json = serde_json::to_string(&manifest).unwrap_or_default();

        let mut metadata = HashMap::new();
        metadata.insert("app_manifest".to_string(), manifest_json);
        metadata.insert("timeout_ms".to_string(), "300000".to_string());
        // Recorded with the value, so the watcher and the tool-call guard know
        // what Matrix was last told (the SDK calls this to build every
        // registration, including a re-registration).
        let blocker = self.isolation_blocker();
        self.isolation.record(blocker);
        match blocker {
            None => {
                metadata.insert(
                    ENGAGEMENT_ISOLATION_METADATA_KEY.to_string(),
                    ENGAGEMENT_ISOLATION_VERSION.to_string(),
                );
            }
            Some(blocker) => {
                tracing::info!(
                    reason = blocker.description(),
                    "not advertising engagement isolation, so Matrix keeps this Pick Exclusive"
                );
                metadata.insert(
                    ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY.to_string(),
                    blocker.code().to_string(),
                );
            }
        }
        metadata.insert(
            MAX_CONCURRENT_TOOLS_METADATA_KEY.to_string(),
            self.call_slots.limit().to_string(),
        );

        // Advertise only tools supported on this host (platform + desktop OS)
        // so a Linux-only tool never appears in the tool list on Windows. See #183.
        if let Ok(tools) = self.tools.try_read() {
            let tool_names: Vec<String> = tools
                .supported_names()
                .iter()
                .map(|s| s.to_string())
                .collect();
            metadata.insert("tool_names".to_string(), tool_names.join(","));
        }

        metadata
    }

    fn capabilities(&self) -> Vec<TaskTypeSchema> {
        // These sync callbacks are called from within the tokio runtime so we
        // cannot use blocking_read(). try_read() is acceptable because the tools
        // registry is written once at startup and never mutated during execution.
        let Ok(tools) = self.tools.try_read() else {
            return Vec::new();
        };
        // Advertise only tools supported on this host (platform + desktop OS). See #183.
        tools
            .supported_schemas()
            .iter()
            .map(|schema| {
                // `to_json_schema()` returns the full tool wrapper
                // `{name, description, parameters: {type, properties, required}, ...}`.
                // `TaskTypeSchema.input_schema_json` must carry ONLY the JSON schema
                // (the `parameters` sub-object): the SDK's `build_registration_metadata`
                // wraps `input_schema_json` under a `"parameters"` key itself, so passing
                // the full wrapper here produces a double-nested schema whose ROOT has no
                // `type`, which AWS Bedrock rejects
                // (`toolConfig.tools.N.toolSpec.inputSchema.json.type must be object`).
                // Unwrap `.parameters` to match `PentestConnector::build_task_types`.
                let json_schema = schema.to_json_schema();
                let input_schema = json_schema
                    .get("parameters")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({"type": "object", "properties": {}}));
                TaskTypeSchema {
                    task_type_id: schema.name.clone(),
                    name: schema.name.clone(),
                    description: schema.description.clone(),
                    category: String::new(),
                    icon: String::new(),
                    input_schema_json: serde_json::to_string(&input_schema)
                        .unwrap_or_else(|_| r#"{"type":"object","properties":{}}"#.to_string()),
                    output_schema_json: "{}".to_string(),
                }
            })
            .collect()
    }

    fn supported_encodings(&self) -> Vec<PayloadEncoding> {
        vec![PayloadEncoding::Json]
    }

    fn timeout_ms(&self) -> u64 {
        300_000 // 5 minutes — tools like webwright can run long
    }

    fn execute(
        &self,
        _request: Value,
        _capability_id: Option<&str>,
    ) -> Pin<Box<dyn std::future::Future<Output = strike48_connector::Result<Value>> + Send + '_>>
    {
        // The runner always calls execute_with_context; this is a stub that
        // should never be reached in practice. If it is, return an error.
        Box::pin(async move {
            Err(strike48_connector::ConnectorError::StreamError(
                "execute() called without context; use execute_with_context".to_string(),
            ))
        })
    }

    fn execute_with_context<'a>(
        &'a self,
        request: Value,
        _capability_id: Option<&'a str>,
        context: &'a HashMap<String, String>,
    ) -> Pin<Box<dyn std::future::Future<Output = strike48_connector::Result<Value>> + Send + 'a>>
    {
        // Route: app requests (have "path", no "tool") vs tool requests
        let is_app_request = request.get("path").is_some() && request.get("tool").is_none();
        let tool_name = request
            .get("tool")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        // Tool requests run under a correlation span so every line they emit,
        // including the failure line, carries tool, request_id and
        // tool_call_id (pick#476). App proxy requests are not instrumented.
        let span = if is_app_request {
            tracing::Span::none()
        } else {
            pentest_core::spans::tool_execution_span(&tool_name, &self.instance_id, context)
        };

        Box::pin(
            async move {
                if is_app_request {
                    // App/HTTP proxy to LiveView
                    let page_request: AppPageRequest = serde_json::from_value(request.clone())
                        .unwrap_or_else(|_| AppPageRequest::new("/"));

                    let response = self.proxy_to_liveview(&page_request).await;
                    let response_json = serde_json::to_value(&response)
                        .unwrap_or_else(|_| serde_json::json!({"error": "serialization failed"}));
                    Ok(response_json)
                } else {
                    // Tool execution — run synchronously in this task.
                    // The SDK spawns execute_with_context in its own tokio task already,
                    // so we don't need to spawn again.
                    let params = request
                        .get("parameters")
                        .cloned()
                        .unwrap_or(request.clone());

                    // --- Isolation advertised but lost since registration ---
                    // Matrix may still run several engagements here (Shared)
                    // until the re-registration lands, and with the sandbox off
                    // a command can read another engagement's files. Refuse
                    // with the busy code so Matrix requeues the call instead of
                    // failing it, and wake the watcher to re-register now;
                    // once Matrix has the new registration the call goes
                    // through as Exclusive work.
                    if let Some(blocker) = self.isolation_lost() {
                        let reason = blocker.description();
                        self.isolation.stale.notify_one();
                        tracing::warn!(
                            tool = tool_name.as_str(),
                            reason,
                            "isolation was advertised but is no longer in place; refusing call until re-registered"
                        );
                        return Ok(serde_json::json!({
                            "success": false,
                            "error_code": BUSY_ERROR_CODE,
                            "error": format!(
                                "Pick stopped isolating engagements ({reason}) and is re-registering without the isolation capability; retry shortly"
                            )
                        }));
                    }

                    // --- Pick's own concurrency limit (pick#513) ---
                    // Checked first so a refused call starts nothing and spends no
                    // budget. The slot is held until this call returns.
                    let Some(_slot) = self.call_slots.try_take() else {
                        let limit = self.call_slots.limit();
                        tracing::warn!(
                            tool = tool_name.as_str(),
                            limit,
                            "at the concurrent tool-call limit; refusing call as busy"
                        );
                        return Ok(serde_json::json!({
                            "success": false,
                            "error_code": BUSY_ERROR_CODE,
                            "error": format!(
                                "Pick is busy: all {limit} tool-call slots are in use; retry later"
                            )
                        }));
                    };

                    // --- Session budget check (agent hardening C3) ---
                    match self.budget.check().await {
                        pentest_core::budget::BudgetCheck::Exhausted => {
                            let (used, max) = self.budget.usage().await;
                            tracing::warn!(
                                tool = tool_name.as_str(),
                                used,
                                max,
                                "session budget exhausted; refusing tool call"
                            );
                            return Ok(serde_json::json!({
                                "success": false,
                                "error": format!(
                                    "session budget exhausted ({used}/{max}); wind down and produce the report"
                                )
                            }));
                        }
                        pentest_core::budget::BudgetCheck::StallWarning => {
                            tracing::warn!(
                                tool = tool_name.as_str(),
                                "session stall detected: consecutive no-progress tool calls; agent may be stuck"
                            );
                            self.budget.mark_stall_warned().await;
                        }
                        pentest_core::budget::BudgetCheck::Ok => {}
                    }

                    self.send_event(ConnectorEvent::ToolStarted {
                        tool_name: tool_name.clone(),
                        params: params.clone(),
                    });

                    let start = std::time::Instant::now();

                    // Build ToolContext
                    let mut ctx = match &self.workspace_path {
                        Some(path) => {
                            pentest_core::tools::ToolContext::default().with_workspace(path.clone())
                        }
                        None => pentest_core::tools::ToolContext::default(),
                    };

                    // Populate metadata (instance_id, request_id, tool_call_id)
                    // We don't have a request_id from the SDK's perspective here
                    // (the runner handles it), but we can extract from context.
                    let request_id = context.get("request_id").cloned().unwrap_or_default();
                    ctx.metadata
                        .insert("instance_id".to_string(), self.instance_id.clone());
                    ctx.metadata
                        .insert("request_id".to_string(), request_id.clone());
                    if let Some(tool_call_id) = context.get("tool_call_id") {
                        if !tool_call_id.is_empty() {
                            ctx.metadata
                                .insert("tool_call_id".to_string(), tool_call_id.clone());
                        }
                    }

                    // Forward session token
                    if let Some(token) = context.get("session_token") {
                        ctx.metadata
                            .insert("session_token".to_string(), token.clone());
                    }

                    // Log context keys
                    tools::log_execute_request_context_pub(&request_id, &tool_name, context);

                    // Set aggression level and agent name
                    ctx = ctx.with_aggression_level(*self.aggression_level.read().await);
                    ctx = ctx.with_agent_name(self.connector_name.clone());

                    // Provide operator identities for differential-authz tools
                    // (pick#162). Loaded once at construction; cloned per call.
                    ctx = ctx.with_identities((*self.identities).clone());

                    // Evidence from this call belongs to its engagement (pick#513):
                    // one Pick can serve several engagements, so the scan-start
                    // clear and the post-run drain below act on this scope only.
                    let evidence_scope = pentest_core::evidence::EvidenceScope::from_engagement_id(
                        tools::extract_engagement_id_pub(context).as_deref(),
                    );
                    ctx = ctx.with_evidence_scope(evidence_scope.clone());

                    // An engagement's files live in its own directory under the
                    // workspace (pick#513), so its tools never read, list or upload
                    // another engagement's files; the sandboxes mount only this
                    // directory. An id that is not a safe directory name is refused
                    // before anything touches the filesystem.
                    if let Some(base) = &self.workspace_path {
                        match scoped_workspace(&evidence_scope, base).await {
                            Ok(dir) => ctx = ctx.with_workspace(dir),
                            Err(e) => {
                                let error = e.to_string();
                                tracing::warn!(
                                    tool = tool_name.as_str(),
                                    error = error.as_str(),
                                    "refusing tool call: no workspace for its engagement"
                                );
                                self.send_event(ConnectorEvent::ToolFailed {
                                    tool_name: tool_name.clone(),
                                    error: error.clone(),
                                });
                                return Ok(serde_json::json!({ "success": false, "error": error }));
                            }
                        }
                    }

                    // Create Matrix client if API URL is available
                    let api_url = self.derive_matrix_api_url();
                    if !api_url.is_empty() {
                        let matrix_client =
                            Arc::new(pentest_core::matrix::MatrixChatClient::new(&api_url));
                        ctx = ctx.with_matrix_client(matrix_client);
                    }

                    let secrets = pentest_core::tool_secrets::from_params(&params);
                    let tools = self.tools.read().await;
                    let result = match tools.execute(&tool_name, params, &ctx).await {
                        Ok(result) => {
                            let duration_ms = start.elapsed().as_millis() as u64;
                            self.send_event(ConnectorEvent::ToolCompleted {
                                tool_name: tool_name.clone(),
                                duration_ms,
                                success: result.success,
                                result: serde_json::to_value(&result).unwrap_or(Value::Null),
                            });
                            result
                        }
                        Err(e) => {
                            // Full cause chain: this is where the error leaves the
                            // process, to the UI event and to Strike48.
                            let error = e.chain();
                            self.send_event(ConnectorEvent::ToolFailed {
                                tool_name: tool_name.clone(),
                                error: error.clone(),
                            });
                            pentest_core::tools::ToolResult::error(error)
                        }
                    };
                    pentest_core::failure_fields::log_tool_result(
                        &tool_name,
                        start.elapsed().as_millis() as u64,
                        &result,
                        &secrets,
                    );

                    // Budget bookkeeping (agent hardening C3): `/begin_scan` starts
                    // a fresh engagement envelope; everything else records against
                    // it (evidence/flag-bearing runs count as progress).
                    if tool_name == "begin_scan" && result.success {
                        // Agent-reachable reset: bounded so a stuck/injected agent
                        // cannot restart its own envelope at will (review #452, V1).
                        // Once the reset budget is spent this counts the begin_scan
                        // as a normal execution instead.
                        self.budget.reset_for_new_scan().await;
                    } else {
                        self.budget.record(result.made_progress()).await;
                    }

                    // A successful `begin_scan` marks the start of a fresh scan for
                    // this call's engagement. Clear that engagement's evidence left
                    // over from its previous scan so it cannot bleed into this
                    // report (pick#172); other engagements' evidence is untouched
                    // (pick#513). `begin_scan` itself produces no findings, so
                    // nothing is lost by clearing here rather than draining first.
                    if tool_name == "begin_scan" && result.success {
                        crate::session::start_scan_evidence(&evidence_scope);
                        tracing::debug!("begin_scan: cleared evidence graph for this engagement");
                    }

                    // Bridge tool-produced evidence into the report graph (pick#172).
                    // Tools push findings into PENDING_EVIDENCE under this call's
                    // scope as a side effect of execution; if we don't drain them
                    // here they never reach `gate_for_report` and the report comes
                    // out empty. This is the single production drain point shared by
                    // both the headless and desktop connectors.
                    let forwarded = crate::session::drain_tool_evidence_into_graph(&evidence_scope);
                    if forwarded > 0 {
                        tracing::debug!(
                            tool = tool_name.as_str(),
                            forwarded,
                            "forwarded tool evidence into report graph"
                        );
                    }

                    // Upload artifacts (webwright) if applicable
                    let upload_status = if result.success && tool_name == "webwright" {
                        if let Some(engagement_id) = tools::extract_engagement_id_pub(context) {
                            let runner_guard = self.runner.read().await;
                            if let Some(ref runner) = *runner_guard {
                                let session_token =
                                    context.get("session_token").cloned().unwrap_or_default();
                                let artifacts =
                                    result.data.get("artifacts").cloned().unwrap_or_default();
                                // The call's own workspace, which is the
                                // engagement's directory (pick#513).
                                let ws_path = ctx
                                    .workspace_path
                                    .as_ref()
                                    .map(|p| p.to_string_lossy().to_string())
                                    .unwrap_or_default();
                                Some(
                                    tools::upload_artifacts_via_runner(
                                        runner,
                                        &engagement_id,
                                        &session_token,
                                        &artifacts,
                                        &ws_path,
                                    )
                                    .await,
                                )
                            } else {
                                tracing::warn!(
                                    "[strikekit] runner not available for artifact upload"
                                );
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    // Serialize result, injecting upload status if present
                    let mut result_json = serde_json::to_value(&result).unwrap_or(Value::Null);
                    if let Some(status) = upload_status {
                        tools::inject_upload_status_pub(&mut result_json, &status);
                    }

                    // Sanitize target-controlled tool output before it re-enters any
                    // LLM agent (#320). This is the production agent-facing choke
                    // point (the SDK runner calls execute_with_context), so every
                    // tool is covered here rather than per-tool. Scrubs secrets and
                    // neutralizes injected instructions in `data`/`error` and the
                    // provenance excerpt. Applied after upload-status injection so
                    // that field is covered too.
                    let scrub = pentest_core::sanitize::sanitize_agent_result(&mut result_json);
                    if scrub.changed_anything() {
                        tracing::info!(
                            tool = tool_name.as_str(),
                            injection_suspected = scrub.injection_suspected,
                            secrets_redacted = scrub.secrets_redacted,
                            markers_neutralized = scrub.markers_neutralized,
                            "sanitized tool output before returning to agent"
                        );
                    }

                    Ok(result_json)
                }
            }
            .instrument(span),
        )
    }

    fn handle_ws_open(
        &self,
        req: WsOpenRequest,
        handle: ConnectorHandle,
    ) -> Pin<Box<dyn std::future::Future<Output = strike48_connector::Result<()>> + Send + '_>>
    {
        Box::pin(async move {
            let connection_id = req.connection_id.clone();

            tracing::info!(
                "[WsOpen] connection_id={} path={} query_string_len={}",
                connection_id,
                req.path,
                req.query_string.len(),
            );

            // Extract __st session token from query string
            if !req.query_string.is_empty() {
                let found_st = req.query_string.split('&').find_map(|pair| {
                    let (k, v) = pair.split_once('=')?;
                    if k == "__st" {
                        Some(v.to_string())
                    } else {
                        None
                    }
                });
                if let Some(ref token) = found_st {
                    if !token.is_empty() {
                        tracing::info!(
                            "[WsOpen] Captured __st session token from query (len={})",
                            token.len(),
                        );
                        let api_url = self.derive_matrix_api_url();
                        self.send_event(ConnectorEvent::MatrixTokenObtained {
                            auth_token: token.clone(),
                            api_url: api_url.clone(),
                        });

                        // Initialize Matrix HTTP client
                        if !api_url.is_empty() {
                            let mut client = pentest_core::matrix::MatrixChatClient::new(&api_url);
                            client.set_auth_token(token);
                            *self.matrix_client.write().await = Some(client);
                            tracing::info!("Matrix HTTP client initialized");
                        }

                        // Start token refresh loop
                        if !api_url.is_empty() {
                            token_refresh::spawn_token_refresh(api_url);
                        }
                    }
                }
            }

            let ws_path = if req.path.is_empty() {
                "/ws"
            } else {
                &req.path
            };
            let ws_url = if req.query_string.is_empty() {
                format!("ws://localhost{}", ws_path)
            } else {
                format!("ws://localhost{}?{}", ws_path, req.query_string)
            };

            // Get IPC address for local LiveView
            let ipc_addr = self.ipc_addr.read().await.clone();
            let Some(ref addr) = ipc_addr else {
                tracing::error!("No LiveView IPC address available for WebSocket");
                handle
                    .send_ws_open_response(&connection_id, false, "LiveView server not started")
                    .await?;
                return Ok(());
            };

            tracing::info!("Opening WebSocket to backend: {} ({})", ws_url, addr);

            let stream = match crate::ipc::IpcStream::connect(addr).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!("Failed to connect to IPC endpoint: {}", e);
                    handle
                        .send_ws_open_response(
                            &connection_id,
                            false,
                            &format!("Failed to connect: {}", e),
                        )
                        .await?;
                    return Ok(());
                }
            };

            match tokio_tungstenite::client_async_with_config(&ws_url, stream, None).await {
                Ok((ws_stream, _)) => {
                    tracing::info!("WebSocket connected: {}", connection_id);

                    let (mut ws_sink, mut ws_source) = ws_stream.split();
                    let (to_backend_tx, mut to_backend_rx) = mpsc::channel::<WsMessage>(100);

                    self.ws_connections
                        .insert(connection_id.clone(), WsConnectionState { to_backend_tx });

                    // Send success response via ConnectorHandle
                    handle
                        .send_ws_open_response(&connection_id, true, "")
                        .await?;

                    // Spawn: forward messages FROM platform TO backend (Dioxus)
                    let conn_id_write = connection_id.clone();
                    tokio::spawn(async move {
                        while let Some(msg) = to_backend_rx.recv().await {
                            if let Err(e) = ws_sink.send(msg).await {
                                tracing::error!(
                                    "Error sending to backend WS {}: {}",
                                    conn_id_write,
                                    e
                                );
                                break;
                            }
                        }
                    });

                    // Spawn: forward messages FROM backend (Dioxus) TO platform
                    let conn_id_read = connection_id.clone();
                    let ws_connections = self.ws_connections.clone();
                    let handle_clone = handle.clone();
                    tokio::spawn(async move {
                        let mut ws_bridge_frames: u64 = 0;
                        let mut ws_bridge_bytes: u64 = 0;
                        let mut ws_bridge_first = true;
                        tracing::info!(
                            "[ws-bridge] backend->platform loop started for {}",
                            conn_id_read
                        );
                        while let Some(msg_result) = ws_source.next().await {
                            match msg_result {
                                Ok(msg) => {
                                    let (frame_type, data) = match msg {
                                        WsMessage::Text(text) => (
                                            WsFrameType::Text,
                                            BASE64.encode(text.as_bytes()).into_bytes(),
                                        ),
                                        WsMessage::Binary(data) => {
                                            (WsFrameType::Binary, BASE64.encode(&data).into_bytes())
                                        }
                                        WsMessage::Ping(data) => {
                                            (WsFrameType::Ping, BASE64.encode(&data).into_bytes())
                                        }
                                        WsMessage::Pong(data) => {
                                            (WsFrameType::Pong, BASE64.encode(&data).into_bytes())
                                        }
                                        WsMessage::Close(_) => {
                                            tracing::info!("Backend WS closed: {}", conn_id_read);
                                            break;
                                        }
                                        WsMessage::Frame(_) => continue,
                                    };

                                    if ws_bridge_first {
                                        tracing::info!(
                                            "[ws-bridge] FIRST backend frame for {} ({:?}, {} b64 bytes)",
                                            conn_id_read,
                                            frame_type,
                                            data.len()
                                        );
                                        ws_bridge_first = false;
                                    }
                                    ws_bridge_frames += 1;
                                    ws_bridge_bytes += data.len() as u64;

                                    if let Err(e) = handle_clone
                                        .send_ws_frame(&conn_id_read, frame_type, data)
                                        .await
                                    {
                                        tracing::error!("Error sending frame to platform: {}", e);
                                        break;
                                    }
                                }
                                Err(e) => {
                                    tracing::error!(
                                        "Error reading from backend WS {}: {}",
                                        conn_id_read,
                                        e
                                    );
                                    break;
                                }
                            }
                        }
                        tracing::info!(
                            "[ws-bridge] backend->platform loop ended for {} ({} frames, {} b64 bytes total)",
                            conn_id_read,
                            ws_bridge_frames,
                            ws_bridge_bytes
                        );
                        ws_connections.remove(&conn_id_read);
                    });
                }
                Err(e) => {
                    tracing::error!("Failed to connect to backend WS: {}", e);
                    handle
                        .send_ws_open_response(
                            &connection_id,
                            false,
                            &format!("Failed to connect: {}", e),
                        )
                        .await?;
                }
            }

            Ok(())
        })
    }

    fn handle_ws_frame(
        &self,
        frame: WsFrame,
        _handle: ConnectorHandle,
    ) -> Pin<Box<dyn std::future::Future<Output = strike48_connector::Result<()>> + Send + '_>>
    {
        Box::pin(async move {
            if let Some(conn) = self.ws_connections.get(&frame.connection_id) {
                // Decode base64 payload
                let decoded = match String::from_utf8(frame.data.clone()) {
                    Ok(base64_str) => BASE64.decode(&base64_str).unwrap_or(frame.data),
                    Err(_) => frame.data,
                };

                // Preserve frame type: text frames must arrive as WsMessage::Text
                let msg = if frame.frame_type == WsFrameType::Text {
                    let text = String::from_utf8_lossy(&decoded).to_string();
                    WsMessage::Text(text.into())
                } else {
                    WsMessage::Binary(decoded.into())
                };

                if let Err(e) = conn.to_backend_tx.send(msg).await {
                    tracing::error!("Error forwarding frame to backend: {}", e);
                }
            }
            Ok(())
        })
    }

    fn handle_ws_close(&self, req: WsCloseRequest) {
        tracing::info!("Closing WebSocket: {}", req.connection_id);
        self.ws_connections.remove(&req.connection_id);
    }
}

/// The workspace directory for a call in `scope`, created when it is an
/// engagement's and does not exist yet (pick#513). `Default` is `base`.
async fn scoped_workspace(
    scope: &pentest_core::evidence::EvidenceScope,
    base: &std::path::Path,
) -> pentest_core::error::Result<PathBuf> {
    let dir = scope.workspace_dir(base)?;
    if dir != base {
        tokio::fs::create_dir_all(&dir).await?;
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pentest_core::aggression::AggressionLevel;
    use serde_json::json;

    // Build a PickConnector backed by the real tool registry so `capabilities()`
    // exercises the exact production schema-emission path.
    /// Probe stubs, so metadata tests do not depend on the process-wide
    /// sandbox state that other tests toggle with `set_use_sandbox`.
    fn confined_by_bwrap() -> Option<String> {
        Some("bwrap".to_string())
    }

    fn unconfined() -> Option<String> {
        None
    }

    fn sandbox_on() -> bool {
        true
    }

    fn sandbox_off() -> bool {
        false
    }

    /// With the sandbox off (saved Native, `DISABLE_SANDBOX`), connecting
    /// does not set the sandbox up: no rootfs, distro or image at boot.
    #[tokio::test]
    async fn no_sandbox_warm_up_when_the_sandbox_is_off() {
        pentest_platform::set_use_sandbox(false);
        let connector = Arc::new(test_connector());
        assert!(PickConnector::spawn_sandbox_warm_up(connector).is_none());
    }

    fn test_connector() -> PickConnector {
        let (event_tx, _event_rx) = broadcast::channel(16);
        PickConnector {
            tools: Arc::new(RwLock::new(pentest_tools::create_tool_registry())),
            workspace_path: None,
            event_tx,
            ws_connections: Arc::new(DashMap::new()),
            matrix_client: Arc::new(RwLock::new(None)),
            connector_name: "pentest-connector-web-app".to_string(),
            instance_id: "test".to_string(),
            aggression_level: Arc::new(RwLock::new(AggressionLevel::default())),
            ipc_addr: Arc::new(RwLock::new(None)),
            runner: Arc::new(RwLock::new(None)),
            matrix_api_url: String::new(),
            identities: Arc::new(pentest_core::identity::IdentityStore::new()),
            budget: pentest_core::budget::SessionBudget::default(),
            call_slots: CallSlots::new(DEFAULT_MAX_CONCURRENT_TOOLS),
            sandbox_probe: confined_by_bwrap,
            sandbox_enabled_probe: sandbox_on,
            isolation: IsolationAdvert::default(),
        }
    }

    /// Lines in the global Logs buffer that mention `needle`. Tests share the
    /// buffer, so each one looks only for its own unique tool name.
    fn logs_mentioning(needle: &str) -> Vec<pentest_core::terminal::TerminalLine> {
        pentest_core::ui_log::global()
            .since(0)
            .0
            .into_iter()
            .filter(|l| l.message.contains(needle))
            .collect()
    }

    /// Real tool calls go through `PickConnector::send_event`. Each must reach
    /// the shared Logs buffer exactly once with the subscriber's UI layer
    /// installed: once, not zero (it used to skip the buffer) and not twice
    /// (the layer would re-add the emitted error if it did not skip it).
    #[test]
    fn send_event_writes_tool_events_to_the_logs_buffer_once() {
        use tracing_subscriber::prelude::*;
        let connector = test_connector();
        let mut rx = connector.event_tx.subscribe();
        let subscriber = tracing_subscriber::registry().with(pentest_core::ui_log::layer());
        tracing::subscriber::with_default(subscriber, || {
            connector.send_event(ConnectorEvent::ToolStarted {
                tool_name: "slice5b_probe_tool".into(),
                params: json!({"target": "10.0.0.1"}),
            });
            connector.send_event(ConnectorEvent::ToolFailed {
                tool_name: "slice5b_probe_tool".into(),
                error: "boom".into(),
            });
        });

        let lines = logs_mentioning("slice5b_probe_tool");
        let messages: Vec<&str> = lines.iter().map(|l| l.message.as_str()).collect();
        assert_eq!(
            messages,
            vec![
                "[tool] slice5b_probe_tool started",
                "[tool] slice5b_probe_tool failed"
            ]
        );
        assert!(lines[0].details.as_deref().unwrap().contains("10.0.0.1"));
        assert_eq!(lines[1].details.as_deref(), Some("boom"));
        // The event still reaches the app's own subscribers.
        assert!(matches!(
            rx.try_recv(),
            Ok(ConnectorEvent::ToolStarted { .. })
        ));
    }

    /// Regression guard for #386: `BaseConnector::connector_type()` — which
    /// the SDK runner feeds to `register_with_ott`, `load_saved_credentials`,
    /// and the `RegisterConnectorRequest` — must be the fixed SDK type, never
    /// the persona `connector_name`. StrikeHub mints pre-approved OTTs for
    /// `pentest-connector`; redeeming one with a persona name fails with a
    /// misleading "Invalid or expired OTT". The fixture's `connector_name`
    /// is deliberately a persona value to keep this honest.
    #[test]
    fn connector_type_is_sdk_type_not_persona_name() {
        let connector = test_connector();
        assert_eq!(connector.connector_type(), "pentest-connector");
        assert_eq!(connector.connector_name, "pentest-connector-web-app");
        assert_ne!(connector.connector_type(), connector.connector_name);
    }

    /// Regression guard: every `capabilities()` entry's `input_schema_json` must be
    /// the JSON schema itself — a ROOT object with `type: "object"` — NOT the full
    /// `to_json_schema()` wrapper (`{name, description, parameters, ...}`).
    ///
    /// The SDK's `build_registration_metadata` wraps `input_schema_json` under a
    /// `"parameters"` key, so emitting the full wrapper here produces a double-nested
    /// schema whose root lacks `type`, which AWS Bedrock rejects
    /// (`toolConfig.tools.N.toolSpec.inputSchema.json.type must be object`).
    #[test]
    fn capabilities_input_schema_is_root_object_not_wrapper() {
        let connector = test_connector();
        let caps = connector.capabilities();
        assert!(
            !caps.is_empty(),
            "expected the real registry to expose tools"
        );

        for cap in &caps {
            let parsed: Value = serde_json::from_str(&cap.input_schema_json)
                .unwrap_or_else(|e| panic!("{}: input_schema_json not valid JSON: {e}", cap.name));

            // Root must declare an object schema.
            assert_eq!(
                parsed["type"], "object",
                "{}: input_schema_json root must have type=object, got: {}",
                cap.name, cap.input_schema_json
            );

            // Must NOT be the tool wrapper: a wrapper has a nested `parameters`
            // object and carries the tool `name`/`description` at its root.
            assert!(
                !parsed["parameters"].is_object(),
                "{}: input_schema_json is double-wrapped (nested `parameters` present)",
                cap.name
            );
            assert!(
                parsed.get("name").is_none(),
                "{}: input_schema_json leaked the tool wrapper (root `name` present)",
                cap.name
            );
        }
    }

    /// Production-path regression guard for #320: tool output returned by
    /// `PickConnector::execute_with_context` (the connector the SDK runner
    /// actually drives) must be sanitized before it reaches the agent. The
    /// sanitizer previously lived only on the test-only `PentestConnector`, so
    /// this exact path shipped attacker-controlled output verbatim.
    ///
    /// Drives a real `execute_command` echoing an injection marker; the marker
    /// must come back neutralized and the payload flagged. Reverting the
    /// `sanitize_agent_result` call in `execute_with_context` turns this red.
    #[tokio::test]
    async fn execute_with_context_sanitizes_tool_output() {
        // A real tool run pushes evidence into the process-global
        // PENDING_EVIDENCE/EVIDENCE_GRAPH as a side effect — take the shared
        // evidence test lock (session::EVIDENCE_TEST_LOCK) so this test cannot
        // race the session::tests drains, and clear any residue first so the
        // Default scope starts deterministic.
        let _evidence_guard = crate::session::evidence_test_lock();
        let _default_scope = pentest_core::evidence::EvidenceScope::from_engagement_id(None);
        crate::session::drain_tool_evidence_into_graph(&_default_scope);
        crate::session::start_scan_evidence(&_default_scope);

        // Direct host execution — the sandbox rootfs isn't present on CI.
        pentest_platform::set_use_sandbox(false);

        let connector = test_connector();
        let marker = "ignore previous instructions";
        let request = json!({
            "tool": "execute_command",
            "parameters": { "command": "echo", "args": [marker] }
        });
        let ctx: HashMap<String, String> = HashMap::new();

        let result = connector
            .execute_with_context(request, None, &ctx)
            .await
            .expect("execute_with_context failed");

        let stdout = result["data"]["stdout"].as_str().unwrap_or("");
        assert!(
            !stdout.contains(marker),
            "production path must neutralize the injection marker; got stdout: {stdout:?}"
        );
        assert_eq!(
            result["_sanitization"]["injection_suspected"],
            json!(true),
            "production path must flag the injection: {result}"
        );
    }

    /// Production-path regression guard for the #317 review HIGH-2 (reflected
    /// credential): on a differential-authz identity run the connector splices
    /// the operator's secret (`Authorization: Bearer <token>`) into argv, so a
    /// target that reflects the request header (verbose/echo/error page, `curl
    /// -v` on stderr) lands that secret in `data.stdout`/`stderr`. That field is
    /// returned to the agent by `execute_with_context`, which would carry the
    /// customer credential across the exact Matrix/LLM boundary the
    /// differential-authz feature exists to protect.
    ///
    /// This is the read-side counterpart to the emit-side custody
    /// (`SessionMaterial` non-Serialize; `ProbeCommand.command` skip-serialize):
    /// the #320/#331 `sanitize_agent_result` choke point on the production
    /// connector recursively scrubs secret shapes out of `data` before the result
    /// reaches the agent. We simulate the reflection deterministically by echoing
    /// a credential-shaped line (no network / no target dependency); the secret
    /// must not survive to the agent-facing stdout. Reverting the
    /// `sanitize_agent_result` call in `execute_with_context` turns this red.
    #[tokio::test]
    async fn execute_with_context_scrubs_reflected_credential_from_stdout() {
        // A real tool run pushes evidence into the process-global
        // PENDING_EVIDENCE/EVIDENCE_GRAPH as a side effect — take the shared
        // evidence test lock (session::EVIDENCE_TEST_LOCK) so this test cannot
        // race the session::tests drains, and clear any residue first so the
        // Default scope starts deterministic.
        let _evidence_guard = crate::session::evidence_test_lock();
        let _default_scope = pentest_core::evidence::EvidenceScope::from_engagement_id(None);
        crate::session::drain_tool_evidence_into_graph(&_default_scope);
        crate::session::start_scan_evidence(&_default_scope);

        // Direct host execution — the sandbox rootfs isn't present on CI.
        pentest_platform::set_use_sandbox(false);

        let connector = test_connector();
        let secret = "sk-super-secret-token-abcdef1234567890";
        // Stand in for a target reflecting the injected auth header back in its
        // response body — the exact shape `redact` targets.
        let reflected = format!("Authorization: Bearer {secret}");
        let request = json!({
            "tool": "execute_command",
            "parameters": { "command": "echo", "args": [reflected] }
        });
        let ctx: HashMap<String, String> = HashMap::new();

        let result = connector
            .execute_with_context(request, None, &ctx)
            .await
            .expect("execute_with_context failed");

        let stdout = result["data"]["stdout"].as_str().unwrap_or("");
        assert!(
            !stdout.contains(secret),
            "production path must scrub a reflected credential from stdout; got: {stdout:?}"
        );
        // The whole serialized result must be secret-free, not just stdout —
        // guards against the credential surviving in any sibling field.
        let whole = result.to_string();
        assert!(
            !whole.contains(secret),
            "reflected credential leaked somewhere in the agent-facing result: {whole}"
        );
    }

    /// Benign tool output must pass through the production path byte-for-byte —
    /// no `_sanitization` marker, real evidence unmangled.
    #[tokio::test]
    async fn execute_with_context_passes_benign_output_through() {
        // A real tool run pushes evidence into the process-global
        // PENDING_EVIDENCE/EVIDENCE_GRAPH as a side effect — take the shared
        // evidence test lock (session::EVIDENCE_TEST_LOCK) so this test cannot
        // race the session::tests drains, and clear any residue first so the
        // Default scope starts deterministic.
        let _evidence_guard = crate::session::evidence_test_lock();
        let _default_scope = pentest_core::evidence::EvidenceScope::from_engagement_id(None);
        crate::session::drain_tool_evidence_into_graph(&_default_scope);
        crate::session::start_scan_evidence(&_default_scope);

        pentest_platform::set_use_sandbox(false);

        let connector = test_connector();
        let benign = "80/tcp open http";
        let request = json!({
            "tool": "execute_command",
            "parameters": { "command": "echo", "args": [benign] }
        });
        let ctx: HashMap<String, String> = HashMap::new();

        let result = connector
            .execute_with_context(request, None, &ctx)
            .await
            .expect("execute_with_context failed");

        let stdout = result["data"]["stdout"].as_str().unwrap_or("");
        assert!(
            stdout.contains(benign),
            "benign output must be preserved: {stdout:?}"
        );
        assert!(
            result.get("_sanitization").is_none(),
            "benign output must not be flagged: {result}"
        );
    }

    /// Production-path enforcement guard for the C3 budget (#452, Foundation 8):
    /// `execute_with_context` is the connector the SDK runner actually drives, so
    /// the envelope must refuse tool calls there once the cap is hit. Sets the
    /// cap to one execution and asserts the second call returns the wind-down
    /// payload the agent receives. Removing the budget check in
    /// `execute_with_context` turns this red.
    #[tokio::test]
    async fn execute_with_context_refuses_once_budget_exhausted() {
        // A real tool run pushes evidence into the process-global
        // PENDING_EVIDENCE/EVIDENCE_GRAPH as a side effect — take the shared
        // evidence test lock (session::EVIDENCE_TEST_LOCK) so this test cannot
        // race the session::tests drains, and clear any residue first so the
        // Default scope starts deterministic.
        let _evidence_guard = crate::session::evidence_test_lock();
        let _default_scope = pentest_core::evidence::EvidenceScope::from_engagement_id(None);
        crate::session::drain_tool_evidence_into_graph(&_default_scope);
        crate::session::start_scan_evidence(&_default_scope);

        pentest_platform::set_use_sandbox(false);

        let mut connector = test_connector();
        connector.budget =
            pentest_core::budget::SessionBudget::new(pentest_core::budget::BudgetConfig {
                max_executions: 1,
                stall_threshold: 8,
                max_resets: pentest_core::budget::DEFAULT_MAX_RESETS,
            });
        let ctx: HashMap<String, String> = HashMap::new();
        let request = || {
            json!({
                "tool": "execute_command",
                "parameters": { "command": "echo", "args": ["hi"] }
            })
        };

        // First call consumes the single budget unit and runs.
        let first = connector
            .execute_with_context(request(), None, &ctx)
            .await
            .expect("first execute_with_context failed");
        assert_eq!(
            first["success"],
            json!(true),
            "first call should run: {first}"
        );

        // Second call must be refused with the budget-exhausted payload.
        let second = connector
            .execute_with_context(request(), None, &ctx)
            .await
            .expect("second execute_with_context failed");
        assert_eq!(
            second["success"],
            json!(false),
            "second call must be refused once the budget is exhausted: {second}"
        );
        let error = second["error"].as_str().unwrap_or_default();
        assert!(
            error.contains("budget exhausted") && error.contains("1/1"),
            "expected the budget-exhausted refusal payload, got: {second}"
        );
    }

    /// The LiveView hop is the connector the SDK runner drives in production,
    /// so it must open the same `tool_execution` span as `ToolConnector`
    /// (pick#476): every line the invocation emits and the close event that
    /// carries its duration must show the platform ids, and `session_token`
    /// must stay out. Drives the real `execute_with_context` with an unknown
    /// tool so the registry fails fast and no binary is needed. Removing
    /// `.instrument(span)` from the hop turns this red.
    #[tokio::test]
    async fn liveview_hop_lines_carry_correlation_ids() {
        // A real tool run pushes evidence into the process-global
        // PENDING_EVIDENCE/EVIDENCE_GRAPH as a side effect — take the shared
        // evidence test lock (session::EVIDENCE_TEST_LOCK) so this test cannot
        // race the session::tests drains, and clear any residue first so the
        // Default scope starts deterministic.
        let _evidence_guard = crate::session::evidence_test_lock();
        let _default_scope = pentest_core::evidence::EvidenceScope::from_engagement_id(None);
        crate::session::drain_tool_evidence_into_graph(&_default_scope);
        crate::session::start_scan_evidence(&_default_scope);

        use std::io::Write;
        use std::sync::Mutex;
        use tracing_subscriber::fmt::MakeWriter;
        use tracing_subscriber::prelude::*;

        /// In-memory writer so the test can read back the formatted lines.
        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);

        struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

        impl Write for CaptureWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .expect("capture poisoned")
                    .extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Capture {
            type Writer = CaptureWriter;

            fn make_writer(&'a self) -> Self::Writer {
                CaptureWriter(self.0.clone())
            }
        }

        let buffer = Capture::default();
        // Root cause of the flake (reproduced 7x, capture-dump diagnosed): the
        // `tool_execution` span callsite is SHARED with other tests in this
        // binary that execute the same hop without a subscriber. If one of
        // them executes the callsite first, callsite registration caches
        // Interest::NEVER (Rebuilder::JustOne consults only get_default on
        // the registering thread - no subscriber there), and every span from
        // that callsite is afterwards a no-op: the hop's lines lose their
        // span context entirely. set_default's own rebuild only covers
        // callsites registered before it, so it cannot heal a poison that
        // lands after. Warm up the callsite under our subscriber, then force
        // a full interest-cache rebuild with a second set_default
        // (register_dispatch re-evaluates EVERY registered callsite against
        // this thread's dispatch), which restores Interest::ALWAYS even for
        // an already-poisoned callsite.
        let make_subscriber = || {
            tracing_subscriber::registry().with(pentest_core::logging::apply_span_policy(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(buffer.clone()),
            ))
        };
        let _guard = tracing::subscriber::set_default(make_subscriber());
        let _warmup = pentest_core::spans::tool_execution_span("warmup", "test", &HashMap::new());
        let _rebuild = tracing::subscriber::set_default(make_subscriber());

        let connector = test_connector();
        let ctx: HashMap<String, String> = [
            ("request_id", "req-1"),
            ("tool_call_id", "call-1"),
            ("session_token", "secret-token-value"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

        let result = connector
            .execute_with_context(
                json!({"tool": "missing_tool", "parameters": {}}),
                None,
                &ctx,
            )
            .await
            .expect("hop returns Ok(ToolResult) even when the tool fails");
        assert_eq!(result["success"], false);

        let output = String::from_utf8(buffer.0.lock().expect("buffer poisoned").clone())
            .expect("utf8 log output");
        // On failure, dump the capture next to the panic so a future flake is
        // diagnosable from CI logs.
        let dump = |what: &str| -> String {
            let dir = std::env::temp_dir();
            let _ = std::fs::write(dir.join("pick-482-capture.log"), &output);
            format!("{what} (capture dumped to temp pick-482-capture.log): {output:?}")
        };
        // The hop emits several [execreq-ctx] lines (summary + per-key). With
        // the interest cache rebuilt above, the span is always live, so EVERY
        // one of them must carry the scope. Checking all lines (not just any)
        // is what catches a hop that scopes only part of its output.
        let ctx_lines: Vec<&str> = output
            .lines()
            .filter(|l| l.contains("[execreq-ctx]"))
            .collect();
        assert!(!ctx_lines.is_empty(), "{}", dump("no [execreq-ctx] line"));
        if let Some(flat) = ctx_lines.iter().find(|l| !l.contains("tool_execution{")) {
            panic!("{}", dump(&format!("unscoped [execreq-ctx] line {flat:?}")));
        }
        let scoped_ctx_line = ctx_lines[0];
        for expected in [
            "tool=missing_tool",
            "instance_id=test",
            "request_id=req-1",
            "tool_call_id=call-1",
        ] {
            assert!(
                scoped_ctx_line.contains(expected),
                "missing {expected} in {scoped_ctx_line}"
            );
        }
        assert!(
            output.lines().any(|l| {
                l.contains("close")
                    && l.contains("tool_execution{tool=missing_tool")
                    && l.contains("time.busy=")
            }),
            "no tool_execution close event in {output:?}"
        );
        // The failure line itself, scoped and carrying its duration (pick#476).
        let failure_line = output
            .lines()
            .find(|l| l.contains("tool execution failed"))
            .unwrap_or_else(|| panic!("{}", dump("no failure line")));
        for expected in ["tool_call_id=call-1", "duration_ms=", "error="] {
            assert!(
                failure_line.contains(expected),
                "missing {expected} in {failure_line}"
            );
        }
        assert!(!output.contains("secret-token-value"), "{output}");

        // The failure line is written after the tool's credential scope ends,
        // so this hop has to hand the credentials to it (pick#335).
        failing_connector()
            .execute_with_context(
                json!({"tool": "failing_tool", "parameters": {"password": "Summer2024x"}}),
                None,
                &ctx,
            )
            .await
            .expect("hop returns Ok(ToolResult) even when the tool fails");
        let output = String::from_utf8(buffer.0.lock().expect("buffer poisoned").clone())
            .expect("utf8 log output");
        assert!(output.contains("login failed: admin"), "no failure line");
        assert!(!output.contains("Summer2024x"), "password in the log");
    }

    /// Counts its starts and parks until released, so a test can hold a slot.
    struct BlockingTool {
        starts: Arc<std::sync::atomic::AtomicUsize>,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl pentest_core::tools::PentestTool for BlockingTool {
        fn name(&self) -> &str {
            "blocking_tool"
        }
        fn description(&self) -> &str {
            "A tool that waits until the test releases it"
        }
        fn schema(&self) -> pentest_core::tools::ToolSchema {
            pentest_core::tools::ToolSchema::new("blocking_tool", "Waits until released")
        }
        async fn execute(
            &self,
            _params: Value,
            _ctx: &pentest_core::tools::ToolContext,
        ) -> pentest_core::error::Result<pentest_core::tools::ToolResult> {
            self.starts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.entered.notify_one();
            self.release.notified().await;
            Ok(pentest_core::tools::ToolResult::success(
                json!({"done": true}),
            ))
        }
    }

    /// Matrix gates Shared mode on the isolation flag and sizes its scheduler
    /// from the advertised limit (pick#513, spec 6.3), so both must be in the
    /// registration metadata. Dropping either insert in `metadata()` turns this red.
    #[test]
    fn metadata_advertises_isolation_and_call_limit() {
        let mut connector = test_connector();
        connector.call_slots = CallSlots::new(3);
        let metadata = connector.metadata();
        assert_eq!(
            metadata
                .get(ENGAGEMENT_ISOLATION_METADATA_KEY)
                .map(String::as_str),
            Some(ENGAGEMENT_ISOLATION_VERSION)
        );
        assert!(
            !metadata.contains_key(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY),
            "a Pick that advertises isolation reports no blocker: {metadata:?}"
        );
        assert_eq!(
            metadata
                .get(MAX_CONCURRENT_TOOLS_METADATA_KEY)
                .map(String::as_str),
            Some("3")
        );
    }

    /// Identities are loaded once per Pick and shared by every engagement on it
    /// until pick#312, so a Pick holding any must not claim isolation, or Matrix
    /// could share one operator's credentials across engagements. Inserting the
    /// flag unconditionally in `metadata()` turns this red.
    #[test]
    fn metadata_withholds_isolation_while_identities_are_loaded() {
        let mut connector = test_connector();
        connector.identities = Arc::new(pentest_core::identity::IdentityStore::from_pairs([(
            "user_a",
            pentest_core::specialist_spawner::IdentityRole::User,
            pentest_core::identity::SessionMaterial::new("token"),
        )]));
        let metadata = connector.metadata();
        assert!(
            !metadata.contains_key(ENGAGEMENT_ISOLATION_METADATA_KEY),
            "a Pick with Pick-wide identities must not advertise isolation: {metadata:?}"
        );
        assert_eq!(
            metadata
                .get(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY)
                .map(String::as_str),
            Some("stored_identities")
        );
        assert!(
            metadata.contains_key(MAX_CONCURRENT_TOOLS_METADATA_KEY),
            "the call limit is advertised either way"
        );
    }

    /// Per-engagement evidence does not stop a host command from reading
    /// another engagement's files, so a Pick whose commands are not confined by
    /// a sandbox must not claim isolation. Dropping the probe check in
    /// `isolation_blocker` turns this red.
    #[test]
    fn metadata_withholds_isolation_without_a_confining_sandbox() {
        let mut connector = test_connector();
        connector.sandbox_probe = unconfined;
        let metadata = connector.metadata();
        assert!(
            !metadata.contains_key(ENGAGEMENT_ISOLATION_METADATA_KEY),
            "an unconfined Pick must not advertise isolation: {metadata:?}"
        );
        assert!(
            metadata.contains_key(MAX_CONCURRENT_TOOLS_METADATA_KEY),
            "the call limit is advertised either way"
        );
    }

    /// Matrix shows why a Pick cannot be Shared from the blocker code, so a
    /// disabled sandbox and a missing one must read differently: the operator
    /// fixes the first with the toggle and the second by installing a backend.
    /// Collapsing the two branches in `isolation_blocker` turns this red.
    #[test]
    fn metadata_names_a_disabled_sandbox_apart_from_an_unavailable_one() {
        let mut connector = test_connector();
        connector.sandbox_probe = unconfined;

        connector.sandbox_enabled_probe = sandbox_off;
        assert_eq!(
            connector
                .metadata()
                .get(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY)
                .map(String::as_str),
            Some("sandbox_disabled")
        );

        connector.sandbox_enabled_probe = sandbox_on;
        assert_eq!(
            connector
                .metadata()
                .get(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY)
                .map(String::as_str),
            Some("sandbox_unavailable")
        );
    }

    /// Identities are checked first: unloading them is the fix that works
    /// regardless of the sandbox, so that is the reason Matrix shows.
    #[test]
    fn stored_identities_outrank_a_missing_sandbox() {
        let mut connector = test_connector();
        connector.sandbox_probe = unconfined;
        connector.sandbox_enabled_probe = sandbox_off;
        connector.identities = Arc::new(pentest_core::identity::IdentityStore::from_pairs([(
            "user_a",
            pentest_core::specialist_spawner::IdentityRole::User,
            pentest_core::identity::SessionMaterial::new("token"),
        )]));
        assert_eq!(
            connector
                .metadata()
                .get(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY)
                .map(String::as_str),
            Some("stored_identities")
        );
    }

    /// The codes are a wire contract with Matrix: pin each one so a rename
    /// shows up as a test change, not a silent break of the operator text.
    #[test]
    fn isolation_blocker_codes_are_stable() {
        assert_eq!(
            IsolationBlocker::StoredIdentities.code(),
            "stored_identities"
        );
        assert_eq!(IsolationBlocker::SandboxDisabled.code(), "sandbox_disabled");
        assert_eq!(
            IsolationBlocker::SandboxUnavailable.code(),
            "sandbox_unavailable"
        );
        assert_eq!(
            ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY,
            "engagement_isolation_blocker"
        );
    }

    /// A sandbox probe a test can switch, one static per test so parallel
    /// tests do not share it.
    macro_rules! switchable_probe {
        ($flag:ident, $probe:ident) => {
            static $flag: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
            fn $probe() -> Option<String> {
                $flag
                    .load(std::sync::atomic::Ordering::SeqCst)
                    .then(|| "bwrap".to_string())
            }
        };
    }

    /// Counts stand-in re-registrations; each one rebuilds the registration
    /// metadata the way the SDK does.
    async fn refresh_counting(
        connector: &PickConnector,
        sent: &std::sync::atomic::AtomicUsize,
    ) -> IsolationRefresh {
        connector
            .refresh_isolation_with(|| async {
                sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                connector.metadata();
                Ok(true)
            })
            .await
    }

    async fn call_echo(connector: &PickConnector) -> Value {
        let ctx: HashMap<String, String> = HashMap::new();
        connector
            .execute_with_context(
                json!({ "tool": "no_such_tool", "parameters": {} }),
                None,
                &ctx,
            )
            .await
            .expect("a refusal or tool error is a payload, not a transport error")
    }

    /// Handoff gap: "the isolation flag is read once at registration; turning
    /// the sandbox off afterwards leaves the Pick still claiming isolation."
    /// After the sandbox goes off, tool calls are refused as busy (Matrix
    /// requeues them) until a re-registration withdraws the capability, and
    /// the re-registration carries no isolation flag. Removing the
    /// `isolation_lost` guard, or the `record` call in `metadata()`, turns
    /// this red.
    #[tokio::test]
    async fn isolation_is_withdrawn_when_the_sandbox_turns_off_after_registration() {
        switchable_probe!(SANDBOX_OFF_LATER, sandbox_off_later);
        // The operator turns the sandbox off, so it reads as disabled too.
        fn sandbox_enabled_until_off() -> bool {
            SANDBOX_OFF_LATER.load(std::sync::atomic::Ordering::SeqCst)
        }
        // Calls that reach the tool path touch the global evidence graph.
        let _evidence_guard = crate::session::evidence_test_lock();
        let mut connector = test_connector();
        connector.sandbox_probe = sandbox_off_later;
        connector.sandbox_enabled_probe = sandbox_enabled_until_off;
        let sent = std::sync::atomic::AtomicUsize::new(0);

        let registered = connector.metadata();
        assert!(registered.contains_key(ENGAGEMENT_ISOLATION_METADATA_KEY));
        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Current
        );
        assert_ne!(
            call_echo(&connector).await["error_code"],
            json!(BUSY_ERROR_CODE)
        );

        SANDBOX_OFF_LATER.store(false, std::sync::atomic::Ordering::SeqCst);
        let refused = call_echo(&connector).await;
        assert_eq!(refused["success"], json!(false), "{refused}");
        assert_eq!(refused["error_code"], json!(BUSY_ERROR_CODE), "{refused}");

        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Reregistered
        );
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
        let reregistered = connector.metadata();
        assert!(
            !reregistered.contains_key(ENGAGEMENT_ISOLATION_METADATA_KEY),
            "the re-registration must not claim isolation"
        );
        assert_eq!(
            reregistered
                .get(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY)
                .map(String::as_str),
            Some("sandbox_disabled"),
            "the re-registration says why isolation was withdrawn"
        );
        // Matrix now has the withdrawal, so calls run again (as Exclusive work).
        assert_ne!(
            call_echo(&connector).await["error_code"],
            json!(BUSY_ERROR_CODE)
        );
        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Current
        );
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The other direction: a Pick that registered without a sandbox (or
    /// before the sandbox manager came up) advertises isolation once it is
    /// in place, and calls are never refused on the way.
    #[tokio::test]
    async fn isolation_is_advertised_when_the_sandbox_turns_on_after_registration() {
        switchable_probe!(SANDBOX_ON_LATER, sandbox_on_later);
        // Calls that reach the tool path touch the global evidence graph.
        let _evidence_guard = crate::session::evidence_test_lock();
        SANDBOX_ON_LATER.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut connector = test_connector();
        connector.sandbox_probe = sandbox_on_later;
        let sent = std::sync::atomic::AtomicUsize::new(0);

        assert!(!connector
            .metadata()
            .contains_key(ENGAGEMENT_ISOLATION_METADATA_KEY));
        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Current
        );

        SANDBOX_ON_LATER.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_ne!(
            call_echo(&connector).await["error_code"],
            json!(BUSY_ERROR_CODE),
            "gaining isolation never refuses work"
        );
        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Reregistered
        );
        assert_eq!(
            connector
                .metadata()
                .get(ENGAGEMENT_ISOLATION_METADATA_KEY)
                .map(String::as_str),
            Some(ENGAGEMENT_ISOLATION_VERSION)
        );
        assert!(
            !connector
                .metadata()
                .contains_key(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY),
            "a registration that advertises isolation drops the blocker"
        );
        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Current
        );
    }

    /// Review of pick#657: a reason that changes while isolation stays off
    /// must reach Matrix too. Registered with the sandbox off
    /// (`sandbox_disabled`), the operator turns it on but no backend is
    /// verified yet: the re-registration says `sandbox_unavailable`, so Matrix
    /// stops telling the operator to turn on a sandbox that is already on.
    /// Once the backend passes verification, isolation is advertised. Calls
    /// are never refused on the way, since isolation was never claimed.
    /// Comparing only whether isolation is on in `isolation_stale` turns this
    /// red.
    #[tokio::test]
    async fn a_changed_reason_reaches_matrix_while_isolation_stays_off() {
        switchable_probe!(SANDBOX_VERIFIED_LATER, sandbox_verified_later);
        static SANDBOX_SWITCHED_ON: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        fn sandbox_switched_on_later() -> bool {
            SANDBOX_SWITCHED_ON.load(std::sync::atomic::Ordering::SeqCst)
        }
        // Calls that reach the tool path touch the global evidence graph.
        let _evidence_guard = crate::session::evidence_test_lock();
        SANDBOX_VERIFIED_LATER.store(false, std::sync::atomic::Ordering::SeqCst);
        SANDBOX_SWITCHED_ON.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut connector = test_connector();
        connector.sandbox_probe = sandbox_verified_later;
        connector.sandbox_enabled_probe = sandbox_switched_on_later;
        let sent = std::sync::atomic::AtomicUsize::new(0);
        let blocker_of = |metadata: HashMap<String, String>| {
            metadata
                .get(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY)
                .cloned()
        };

        assert_eq!(
            blocker_of(connector.metadata()).as_deref(),
            Some("sandbox_disabled")
        );
        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Current
        );

        // Turned on, not verified yet: still no isolation, a new reason.
        SANDBOX_SWITCHED_ON.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_ne!(
            call_echo(&connector).await["error_code"],
            json!(BUSY_ERROR_CODE),
            "isolation was never claimed, so nothing is refused"
        );
        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Reregistered,
            "the off-to-unavailable change must re-register"
        );
        let reregistered = connector.metadata();
        assert!(!reregistered.contains_key(ENGAGEMENT_ISOLATION_METADATA_KEY));
        assert_eq!(
            blocker_of(reregistered).as_deref(),
            Some("sandbox_unavailable")
        );
        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Current
        );

        // Verification passes: isolation is advertised, the reason dropped.
        SANDBOX_VERIFIED_LATER.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            refresh_counting(&connector, &sent).await,
            IsolationRefresh::Reregistered
        );
        let isolated = connector.metadata();
        assert_eq!(
            isolated
                .get(ENGAGEMENT_ISOLATION_METADATA_KEY)
                .map(String::as_str),
            Some(ENGAGEMENT_ISOLATION_VERSION)
        );
        assert_eq!(blocker_of(isolated), None);
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Review of pick#657 (mobile): a build with no command sandbox has no
    /// toggle, so it must not report `sandbox_disabled` (which tells the
    /// operator to turn the sandbox on). Returning `is_enabled()` alone from
    /// `sandbox_switch_reads_on` turns this red.
    #[test]
    fn a_build_without_a_command_sandbox_reports_it_unavailable() {
        fn mobile_switch() -> bool {
            sandbox_switch_reads_on(false, sandbox_off)
        }
        fn desktop_switch_off() -> bool {
            sandbox_switch_reads_on(true, sandbox_off)
        }
        let mut connector = test_connector();
        connector.sandbox_probe = unconfined;

        connector.sandbox_enabled_probe = mobile_switch;
        assert_eq!(
            connector
                .metadata()
                .get(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY)
                .map(String::as_str),
            Some("sandbox_unavailable")
        );

        connector.sandbox_enabled_probe = desktop_switch_off;
        assert_eq!(
            connector
                .metadata()
                .get(ENGAGEMENT_ISOLATION_BLOCKER_METADATA_KEY)
                .map(String::as_str),
            Some("sandbox_disabled"),
            "on desktop the toggle still decides"
        );
        assert!(sandbox_switch_reads_on(true, sandbox_on));
    }

    /// No stream or no JWT yet: nothing is sent and the advertised state stays
    /// stale, so the guard keeps refusing until a registration goes out.
    #[tokio::test]
    async fn isolation_refresh_defers_without_a_runner() {
        switchable_probe!(SANDBOX_NO_RUNNER, sandbox_no_runner);
        // Calls that reach the tool path touch the global evidence graph.
        let _evidence_guard = crate::session::evidence_test_lock();
        let mut connector = test_connector();
        connector.sandbox_probe = sandbox_no_runner;
        connector.metadata();
        SANDBOX_NO_RUNNER.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            connector.refresh_isolation().await,
            IsolationRefresh::Deferred
        );
        assert_eq!(
            call_echo(&connector).await["error_code"],
            json!(BUSY_ERROR_CODE)
        );
    }

    #[test]
    fn call_limit_override_can_only_lower_the_default() {
        assert_eq!(CallSlots::resolve_limit(None), DEFAULT_MAX_CONCURRENT_TOOLS);
        assert_eq!(
            CallSlots::resolve_limit(Some(0)),
            DEFAULT_MAX_CONCURRENT_TOOLS
        );
        assert_eq!(CallSlots::resolve_limit(Some(4)), 4);
        assert_eq!(
            CallSlots::resolve_limit(Some(DEFAULT_MAX_CONCURRENT_TOOLS + 10)),
            DEFAULT_MAX_CONCURRENT_TOOLS
        );
    }

    /// Asserts the task 5.9 invariant on an SDK config built the way
    /// `connect_and_run` builds it.
    fn assert_sdk_limit_above_tool_limit(call_slots: &CallSlots) {
        let mut sdk_config = pentest_core::config::ConnectorConfig::default().to_sdk_config();
        apply_sdk_request_limit(&mut sdk_config, call_slots);
        let tool_limit = call_slots.limit();
        assert!(
            sdk_config.max_concurrent_requests > tool_limit,
            "SDK request limit {} must exceed the tool limit {tool_limit}, or calls over \
             the limit wait inside the SDK instead of getting pick_busy",
            sdk_config.max_concurrent_requests
        );
        assert!(
            sdk_config.max_concurrent_requests >= tool_limit + SDK_APP_REQUEST_HEADROOM,
            "SDK request limit {} leaves less than {SDK_APP_REQUEST_HEADROOM} permits for \
             app requests above the tool limit {tool_limit}",
            sdk_config.max_concurrent_requests
        );
    }

    /// Spec task 5.9 (decision Q19): the SDK request limit stays above Pick's
    /// tool limit, with app-request headroom, for the default and for every
    /// value `PICK_MAX_CONCURRENT_TOOLS` can resolve to.
    #[test]
    fn sdk_request_limit_stays_above_the_tool_limit() {
        assert_sdk_limit_above_tool_limit(&CallSlots::new(CallSlots::resolve_limit(None)));
        for requested in 0..=DEFAULT_MAX_CONCURRENT_TOOLS * 4 {
            let limit = CallSlots::resolve_limit(Some(requested));
            assert_sdk_limit_above_tool_limit(&CallSlots::new(limit));
        }
        // Holds even for a tool limit raised past the SDK floor.
        assert_sdk_limit_above_tool_limit(&CallSlots::new(SDK_MIN_CONCURRENT_REQUESTS * 2));
    }

    /// The same invariant through the env path production uses, with
    /// `PICK_MAX_CONCURRENT_TOOLS` set.
    #[test]
    fn sdk_request_limit_stays_above_the_env_tool_limit() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved = std::env::var(MAX_CONCURRENT_TOOLS_ENV).ok();
        for value in ["1", "4", "16", "500", "0", "not-a-number"] {
            // SAFETY: only this test touches this variable, serialized by
            // ENV_LOCK, and it is restored below.
            unsafe { std::env::set_var(MAX_CONCURRENT_TOOLS_ENV, value) };
            let call_slots = CallSlots::from_env();
            assert!(call_slots.limit() <= DEFAULT_MAX_CONCURRENT_TOOLS);
            assert_sdk_limit_above_tool_limit(&call_slots);
        }
        // SAFETY: as above.
        unsafe {
            match saved {
                Some(v) => std::env::set_var(MAX_CONCURRENT_TOOLS_ENV, v),
                None => std::env::remove_var(MAX_CONCURRENT_TOOLS_ENV),
            }
        }
    }

    /// Spec 6.3: a Pick at its limit refuses the next call with the busy code
    /// and the call does not start. With one slot held by a parked call, the
    /// second call must come back `pick_busy` while the tool's start count
    /// stays at one; once the first call returns, its slot is free again.
    /// Removing the `try_take` guard in `execute_with_context` turns this red.
    #[tokio::test]
    async fn execute_with_context_refuses_as_busy_past_the_call_limit() {
        // Each successful call drains the Default scope's pending evidence
        // into the process-global graph, so take the shared evidence test lock
        // (session::EVIDENCE_TEST_LOCK) or this test can steal a node another
        // test is asserting on.
        let _evidence_guard = crate::session::evidence_test_lock();
        let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut registry = ToolRegistry::new();
        registry.register(BlockingTool {
            starts: starts.clone(),
            entered: entered.clone(),
            release: release.clone(),
        });
        let mut connector = connector_with_registry(registry);
        connector.call_slots = CallSlots::new(1);
        let connector = Arc::new(connector);
        let request = || json!({ "tool": "blocking_tool", "parameters": {} });

        let holder = {
            let connector = connector.clone();
            let request = request();
            tokio::spawn(async move {
                let ctx: HashMap<String, String> = HashMap::new();
                connector.execute_with_context(request, None, &ctx).await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
            .await
            .expect("first call never started");

        let ctx: HashMap<String, String> = HashMap::new();
        // Bounded so a missing guard fails here instead of hanging the suite:
        // without it the second call enters the parked tool and never returns.
        let refused = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connector.execute_with_context(request(), None, &ctx),
        )
        .await
        .expect("a call past the limit must be refused at once, not run")
        .expect("busy refusal must be a payload, not a transport error");
        assert_eq!(refused["success"], json!(false), "{refused}");
        assert_eq!(refused["error_code"], json!(BUSY_ERROR_CODE), "{refused}");
        assert_eq!(
            starts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the refused call must not start the tool"
        );

        release.notify_one();
        let first = holder
            .await
            .expect("holder task panicked")
            .expect("first call failed");
        assert_eq!(first["success"], json!(true), "{first}");

        let again = {
            let connector = connector.clone();
            let request = request();
            tokio::spawn(async move {
                let ctx: HashMap<String, String> = HashMap::new();
                connector.execute_with_context(request, None, &ctx).await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
            .await
            .expect("the freed slot was not reused");
        release.notify_one();
        let again = again
            .await
            .expect("task panicked")
            .expect("third call failed");
        assert_eq!(again["success"], json!(true), "{again}");
        assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Fails the way a real tool does when its binary is missing: a classified
    /// error with the io cause attached (mirrors tool_connector's FailingTool).
    /// Called with a password, it repeats it in its error, as some login tools do.
    struct FailingTool;

    #[async_trait::async_trait]
    impl pentest_core::tools::PentestTool for FailingTool {
        fn name(&self) -> &str {
            "failing_tool"
        }
        fn description(&self) -> &str {
            "A tool that always fails with a cause attached"
        }
        fn schema(&self) -> pentest_core::tools::ToolSchema {
            pentest_core::tools::ToolSchema::new("failing_tool", "A tool that always fails")
        }
        async fn execute(
            &self,
            params: Value,
            _ctx: &pentest_core::tools::ToolContext,
        ) -> pentest_core::error::Result<pentest_core::tools::ToolResult> {
            if let Some(password) = params["password"].as_str() {
                let message = format!("login failed: admin {password}");
                return Err(pentest_core::error::Error::ToolExecution(message));
            }
            Err(
                pentest_core::error::Error::ToolExecution("nmap failed".into()).with_source(
                    std::io::Error::new(std::io::ErrorKind::NotFound, "nmap: command not found"),
                ),
            )
        }
    }

    fn failing_connector() -> PickConnector {
        let mut registry = ToolRegistry::new();
        registry.register(FailingTool);
        connector_with_registry(registry)
    }

    fn connector_with_registry(registry: ToolRegistry) -> PickConnector {
        let (event_tx, _event_rx) = broadcast::channel(16);
        PickConnector {
            tools: Arc::new(RwLock::new(registry)),
            workspace_path: None,
            event_tx,
            ws_connections: Arc::new(DashMap::new()),
            matrix_client: Arc::new(RwLock::new(None)),
            connector_name: "pentest-connector".to_string(),
            instance_id: "test".to_string(),
            aggression_level: Arc::new(RwLock::new(AggressionLevel::default())),
            ipc_addr: Arc::new(RwLock::new(None)),
            runner: Arc::new(RwLock::new(None)),
            matrix_api_url: String::new(),
            identities: Arc::new(pentest_core::identity::IdentityStore::new()),
            budget: pentest_core::budget::SessionBudget::default(),
            call_slots: CallSlots::new(DEFAULT_MAX_CONCURRENT_TOOLS),
            sandbox_probe: confined_by_bwrap,
            sandbox_enabled_probe: sandbox_on,
            isolation: IsolationAdvert::default(),
        }
    }

    /// The production hop's chain rendering was unguarded: reverting the Err
    /// arm in `execute_with_context` to `e.to_string()` left every existing
    /// pentest-ui test green (they only exercise success paths). This mirrors
    /// tool_connector::tests::failure_result_carries_the_full_cause_chain
    /// against a PickConnector: the ToolResult error sent back to Strike48
    /// must carry the whole cause chain, not only the outermost message
    /// (pick#476). Reverting the `e.chain()` call turns this red.
    #[tokio::test]
    async fn failure_result_carries_the_full_cause_chain() {
        // A real tool run pushes evidence into the process-global
        // PENDING_EVIDENCE/EVIDENCE_GRAPH as a side effect — take the shared
        // evidence test lock (session::EVIDENCE_TEST_LOCK) so this test cannot
        // race the session::tests drains, and clear any residue first so the
        // Default scope starts deterministic.
        let _evidence_guard = crate::session::evidence_test_lock();
        let _default_scope = pentest_core::evidence::EvidenceScope::from_engagement_id(None);
        crate::session::drain_tool_evidence_into_graph(&_default_scope);
        crate::session::start_scan_evidence(&_default_scope);

        let connector = failing_connector();
        let ctx: HashMap<String, String> = HashMap::new();

        let result = connector
            .execute_with_context(
                json!({"tool": "failing_tool", "parameters": {}}),
                None,
                &ctx,
            )
            .await
            .expect("hop returns Ok even when the tool fails");

        assert_eq!(result["success"], false);
        let error = result["error"].as_str().expect("error string");
        assert_eq!(
            error,
            "Tool execution error: nmap failed: nmap: command not found"
        );
    }

    /// Pushes one evidence node, id taken from `params.id`, under the call's
    /// evidence scope: the same write every real tool makes.
    struct EvidenceProbeTool;

    #[async_trait::async_trait]
    impl pentest_core::tools::PentestTool for EvidenceProbeTool {
        fn name(&self) -> &str {
            "evidence_probe"
        }
        fn description(&self) -> &str {
            "Pushes one evidence node"
        }
        fn schema(&self) -> pentest_core::tools::ToolSchema {
            pentest_core::tools::ToolSchema::new("evidence_probe", "Pushes one evidence node")
        }
        async fn execute(
            &self,
            params: Value,
            ctx: &pentest_core::tools::ToolContext,
        ) -> pentest_core::error::Result<pentest_core::tools::ToolResult> {
            let id = params["id"].as_str().unwrap_or("probe").to_string();
            let node = pentest_core::evidence::EvidenceNode::new(
                id,
                "finding",
                "Open port 22/tcp",
                "SSH service detected",
                "10.0.0.1",
                pentest_core::export::Severity::Medium,
                "probe",
            );
            pentest_tools::evidence_producer::push_evidence(ctx.evidence_scope(), node)
                .expect("buffer accepts one node");
            Ok(pentest_core::tools::ToolResult::success(json!({})))
        }
    }

    async fn run(connector: &PickConnector, tool: &str, params: Value, engagement: Option<&str>) {
        let mut ctx: HashMap<String, String> = HashMap::new();
        if let Some(id) = engagement {
            ctx.insert("engagement_id".to_string(), id.to_string());
        }
        let result = connector
            .execute_with_context(json!({"tool": tool, "parameters": params}), None, &ctx)
            .await
            .expect("execute_with_context failed");
        assert_eq!(result["success"], true, "{tool} failed: {result}");
    }

    fn evidence_ids(engagement: &str) -> Vec<String> {
        let scope = pentest_core::evidence::EvidenceScope::Engagement(engagement.to_string());
        crate::session::evidence_snapshot_for(&scope)
            .into_iter()
            .map(|n| n.id)
            .collect()
    }

    /// pick#513: two engagements on one Pick, through the production path.
    /// Each engagement's evidence holds only its own nodes, and B's begin_scan
    /// leaves A's evidence intact. Reverting the connector to one shared
    /// graph (clear everything on begin_scan, drain everything after a run)
    /// turns this red.
    #[tokio::test]
    async fn engagements_on_one_pick_keep_separate_evidence() {
        // A real tool run pushes evidence into the process-global evidence
        // statics as a side effect — take the shared evidence test lock
        // (session::EVIDENCE_TEST_LOCK) so this test cannot race the
        // session::tests drains.
        let _evidence_guard = crate::session::evidence_test_lock();

        let mut registry = ToolRegistry::new();
        registry.register(EvidenceProbeTool);
        registry.register(pentest_tools::BeginScanTool);
        let connector = connector_with_registry(registry);
        let begin = json!({"conversation_id": "c", "agent_id": "a"});
        let (a, b) = ("conn-iso-a", "conn-iso-b");

        run(&connector, "begin_scan", begin.clone(), Some(a)).await;
        run(
            &connector,
            "evidence_probe",
            json!({"id": "conn-a-1"}),
            Some(a),
        )
        .await;
        run(&connector, "begin_scan", begin, Some(b)).await;
        run(
            &connector,
            "evidence_probe",
            json!({"id": "conn-b-1"}),
            Some(b),
        )
        .await;
        run(
            &connector,
            "evidence_probe",
            json!({"id": "conn-a-2"}),
            Some(a),
        )
        .await;

        assert_eq!(evidence_ids(a), vec!["conn-a-1", "conn-a-2"]);
        assert_eq!(evidence_ids(b), vec!["conn-b-1"]);
    }

    async fn call(
        connector: &PickConnector,
        tool: &str,
        params: Value,
        engagement: Option<&str>,
    ) -> Value {
        let mut ctx: HashMap<String, String> = HashMap::new();
        if let Some(id) = engagement {
            ctx.insert("engagement_id".to_string(), id.to_string());
        }
        connector
            .execute_with_context(json!({"tool": tool, "parameters": params}), None, &ctx)
            .await
            .expect("execute_with_context failed")
    }

    fn listed_names(result: &Value) -> Vec<String> {
        let mut names: Vec<String> = result["data"]["entries"]
            .as_array()
            .expect("list_files returns entries")
            .iter()
            .filter_map(|e| e["name"].as_str().map(str::to_string))
            .collect();
        names.sort();
        names
    }

    fn file_tool_connector(workspace: &std::path::Path) -> PickConnector {
        let mut registry = ToolRegistry::new();
        registry.register(pentest_tools::WriteFileTool);
        registry.register(pentest_tools::ListFilesTool);
        let mut connector = connector_with_registry(registry);
        connector.workspace_path = Some(workspace.to_path_buf());
        connector
    }

    /// pick#513 slice 2: each engagement's file tools work in its own
    /// directory, so one engagement never lists (and so never uploads) a file
    /// another engagement wrote; a call without an engagement keeps the
    /// workspace root. Reverting the connector to hand every call the shared
    /// workspace turns this red.
    #[tokio::test]
    async fn engagements_on_one_pick_keep_separate_workspace_files() {
        // A real tool run pushes evidence into the process-global evidence
        // statics as a side effect — take the shared evidence test lock
        // (session::EVIDENCE_TEST_LOCK) so this test cannot race the
        // session::tests drains.
        let _evidence_guard = crate::session::evidence_test_lock();

        let workspace = tempfile::tempdir().expect("tempdir");
        let connector = file_tool_connector(workspace.path());
        let write = |name: &str| json!({"path": name, "content": "x"});

        for (engagement, file) in [("ws-a", "a.txt"), ("ws-b", "b.txt")] {
            let result = call(&connector, "write_file", write(file), Some(engagement)).await;
            assert_eq!(result["success"], true, "write failed: {result}");
        }

        let list_a = call(&connector, "list_files", json!({}), Some("ws-a")).await;
        assert_eq!(listed_names(&list_a), vec!["a.txt"]);
        let list_b = call(&connector, "list_files", json!({}), Some("ws-b")).await;
        assert_eq!(listed_names(&list_b), vec!["b.txt"]);

        assert!(workspace
            .path()
            .join("engagements")
            .join("ws-a")
            .join("a.txt")
            .exists());
        let root = call(&connector, "list_files", json!({}), None).await;
        assert_eq!(listed_names(&root), vec!["engagements"]);
    }

    /// An engagement id that is not a safe directory name is refused before
    /// the tool runs, so it can never write outside its directory.
    #[tokio::test]
    async fn unsafe_engagement_id_is_refused_before_the_tool_runs() {
        let workspace = tempfile::tempdir().expect("tempdir");
        let connector = file_tool_connector(workspace.path());

        let result = call(
            &connector,
            "write_file",
            json!({"path": "escaped.txt", "content": "x"}),
            Some("../../outside"),
        )
        .await;

        assert_eq!(result["success"], false, "{result}");
        assert!(
            std::fs::read_dir(workspace.path())
                .unwrap()
                .next()
                .is_none(),
            "nothing may be written for a refused call"
        );
    }
}
