//! Tool-only `BaseConnector` implementation.
//!
//! [`ToolConnector`] declares `behaviors() = [Tool]` and nothing else: it
//! registers the device's tool set (nmap, etc.) with Strike48 and executes
//! those tools when the agent invokes them. It is the UI-independent sibling of
//! the shipping Dioxus `PickConnector` (crates/ui) — that one adds the `App`
//! (LiveView) behavior, which pulls in Dioxus, an IPC server, and a WebSocket
//! proxy. Here we keep ONLY the Tool path so the crux mobile shells (which do
//! not embed a Dioxus frontend) can still register a connector and give the
//! agent real tools to run.
//!
//! The SDK's `ConnectorRunner` drives this struct: connection, registration,
//! keepalive, OTT exchange, and reconnection are all handled by the runner — we
//! only implement the business callbacks (`capabilities`, `metadata`,
//! `execute_with_context`).

use crate::tools::{ToolContext, ToolRegistry};
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use strike48_connector::{
    BaseConnector, ConnectorBehavior, ConnectorError, PayloadEncoding, Result as SdkResult,
    TaskTypeSchema,
};
use tokio::sync::RwLock;
use tracing::Instrument;

/// Tool timeout advertised to the platform and used by the runner. Matches the
/// shipping `PickConnector` — some tools (e.g. long scans) run for minutes.
const TOOL_TIMEOUT_MS: u64 = 300_000;

/// A Tool-only `BaseConnector`.
///
/// Holds just the state the tool path needs: the registry, the connector
/// identity used for registration and agent tagging, an optional workspace
/// path, and the Matrix API URL used to build a per-execution chat client.
/// There is deliberately NO WebSocket connection map, IPC address, event
/// broadcast, or app manifest — those are App-behavior concerns.
pub struct ToolConnector {
    tools: Arc<RwLock<ToolRegistry>>,
    connector_name: String,
    instance_id: String,
    workspace_path: Option<PathBuf>,
    matrix_api_url: String,
}

impl ToolConnector {
    /// Construct a Tool-only connector.
    pub fn new(
        tools: Arc<RwLock<ToolRegistry>>,
        connector_name: impl Into<String>,
        instance_id: impl Into<String>,
        workspace_path: Option<PathBuf>,
        matrix_api_url: impl Into<String>,
    ) -> Self {
        Self {
            tools,
            connector_name: connector_name.into(),
            instance_id: instance_id.into(),
            workspace_path,
            matrix_api_url: matrix_api_url.into(),
        }
    }
}

impl BaseConnector for ToolConnector {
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
    /// where it belongs: `with_agent_name` for tool contexts and logs.
    fn connector_type(&self) -> &str {
        crate::config::CONNECTOR_TYPE
    }

    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn behaviors(&self) -> Vec<ConnectorBehavior> {
        // Tool-only: no App/LiveView behavior. This is the whole point of this
        // connector — it registers device tools without a Dioxus frontend.
        vec![ConnectorBehavior::Tool]
    }

    fn metadata(&self) -> HashMap<String, String> {
        // No app_manifest here (that is an App-behavior concern). We advertise
        // the supported tool names and the timeout so the platform sees a
        // consistent picture of what this connector can run.
        let mut metadata = HashMap::new();
        metadata.insert("timeout_ms".to_string(), TOOL_TIMEOUT_MS.to_string());

        // Advertise only tools supported on this host (platform + desktop OS)
        // so a Linux-only tool never appears in the tool list on another OS.
        // See #183. try_read() is used because this sync callback runs inside
        // the tokio runtime; the registry is written once at startup and never
        // mutated during execution.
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
                // Unwrap `.parameters` to match `PickConnector::capabilities`.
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
        TOOL_TIMEOUT_MS
    }

    fn execute(
        &self,
        _request: Value,
        _capability_id: Option<&str>,
    ) -> Pin<Box<dyn std::future::Future<Output = SdkResult<Value>> + Send + '_>> {
        // The runner always calls execute_with_context; this is a stub that
        // should never be reached in practice. If it is, return an error.
        Box::pin(async move {
            Err(ConnectorError::StreamError(
                "execute() called without context; use execute_with_context".to_string(),
            ))
        })
    }

    fn execute_with_context<'a>(
        &'a self,
        request: Value,
        _capability_id: Option<&'a str>,
        context: &'a HashMap<String, String>,
    ) -> Pin<Box<dyn std::future::Future<Output = SdkResult<Value>> + Send + 'a>> {
        // Tool-only connector: every request is a tool invocation. The SDK
        // spawns execute_with_context in its own tokio task already, so we
        // run synchronously here.
        let tool_name = request
            .get("tool")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        // Open the correlation span outside the future so every line the
        // invocation emits, including the failure line, carries tool,
        // request_id and tool_call_id (pick#476).
        let span = crate::spans::tool_execution_span(&tool_name, &self.instance_id, context);
        Box::pin(
            async move {
                let params = request
                    .get("parameters")
                    .cloned()
                    .unwrap_or_else(|| request.clone());

                tracing::info!(tool = tool_name.as_str(), "tool execution started");

                let start = std::time::Instant::now();

                // Build ToolContext, attaching the workspace when configured.
                let mut ctx = match &self.workspace_path {
                    Some(path) => ToolContext::default().with_workspace(path.clone()),
                    None => ToolContext::default(),
                };

                // Populate metadata (instance_id, request_id, tool_call_id) from the
                // caller-supplied context so tools that correlate live state can find
                // their task.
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

                // Forward the platform session token so tools that call back into
                // Strike48 (StrikeKit uploads, document_write, etc.) can authenticate.
                if let Some(token) = context.get("session_token") {
                    ctx.metadata
                        .insert("session_token".to_string(), token.clone());
                }

                // Tag the executing agent for provenance/logging.
                ctx = ctx.with_agent_name(self.connector_name.clone());

                // Build a Matrix client when we know the API URL so tools that create
                // documents/evidence can reach the platform.
                if !self.matrix_api_url.is_empty() {
                    let matrix_client =
                        Arc::new(crate::matrix::MatrixChatClient::new(&self.matrix_api_url));
                    ctx = ctx.with_matrix_client(matrix_client);
                }

                let secrets = crate::tool_secrets::from_params(&params);
                let tools = self.tools.read().await;
                let result = match tools.execute(&tool_name, params, &ctx).await {
                    Ok(result) => result,
                    // Render the full cause chain here: the failure line and
                    // this result are where the error leaves the process.
                    Err(e) => crate::tools::ToolResult::error(e.chain()),
                };
                let duration_ms = start.elapsed().as_millis() as u64;
                crate::failure_fields::log_tool_result(&tool_name, duration_ms, &result, &secrets);

                let result_json = serde_json::to_value(&result).unwrap_or(Value::Null);
                Ok(result_json)
            }
            .instrument(span),
        )
    }
}

/// Build the SDK config and run the Tool-only connector to completion.
///
/// This is the entrypoint the crux FFI spawns on its tokio runtime. It blocks
/// (awaits) for the connector's lifetime: the `ConnectorRunner` manages
/// connection, registration, keepalive, OTT exchange, and reconnection, so this
/// future only resolves on a clean shutdown or a non-recoverable error. Errors
/// are mapped to `String` for the FFI caller's logging.
pub async fn run_tool_connector(
    config: crate::config::ConnectorConfig,
    tools: Arc<RwLock<ToolRegistry>>,
) -> Result<(), String> {
    use strike48_connector::ConnectorRunner;

    let sdk_config = config.to_sdk_config();

    // Derive the Matrix API URL for tool context. The connector host and the
    // Matrix API host can differ; the config host is the best default we have
    // here, and MATRIX_API_URL / MATRIX_URL env vars still override inside the
    // tools that need it.
    let matrix_api_url = config.host.clone();

    let connector = Arc::new(ToolConnector::new(
        tools,
        config.connector_name.clone(),
        config.instance_id.clone(),
        None,
        matrix_api_url,
    ));

    tracing::info!(
        connector = config.connector_name.as_str(),
        instance_id = config.instance_id.as_str(),
        host = config.host.as_str(),
        "starting tool-only connector"
    );

    let runner = ConnectorRunner::new(sdk_config, connector);
    runner.run().await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Result as ToolFnResult;
    use crate::tools::{PentestTool, ToolResult, ToolSchema};
    use async_trait::async_trait;

    // A minimal tool so `capabilities()`/`metadata()` exercise a non-empty
    // registry. We build the registry directly here (rather than pulling
    // `pentest_tools::create_tool_registry`) because the core->tools->core
    // dev-dependency cycle would otherwise produce two `pentest_core` builds
    // whose `ToolRegistry` types don't unify.
    struct StubTool;

    #[async_trait]
    impl PentestTool for StubTool {
        fn name(&self) -> &str {
            "stub_tool"
        }
        fn description(&self) -> &str {
            "A stub tool for tests"
        }
        fn schema(&self) -> ToolSchema {
            ToolSchema::new("stub_tool", "A stub tool for tests")
        }
        async fn execute(&self, _params: Value, _ctx: &ToolContext) -> ToolFnResult<ToolResult> {
            Ok(ToolResult::success(serde_json::json!({})))
        }
    }

    /// Fails the way a real tool does when its binary is missing: a classified
    /// error with the io cause attached, so the boundary test can check the
    /// cause reaches the result sent back to Strike48.
    struct FailingTool;

    #[async_trait]
    impl PentestTool for FailingTool {
        fn name(&self) -> &str {
            "failing_tool"
        }
        fn description(&self) -> &str {
            "A tool that always fails with a cause attached"
        }
        fn schema(&self) -> ToolSchema {
            ToolSchema::new("failing_tool", "A tool that always fails")
        }
        async fn execute(&self, _params: Value, _ctx: &ToolContext) -> ToolFnResult<ToolResult> {
            Err(
                crate::error::Error::ToolExecution("nmap failed".into()).with_source(
                    std::io::Error::new(std::io::ErrorKind::NotFound, "nmap: command not found"),
                ),
            )
        }
    }

    /// Fails as a probe the way `execute_command` does: the process ran, so
    /// the tool returns `Ok`, but it exited nonzero with the cause on stderr.
    /// Called with a password, it repeats it there, as some login tools do.
    struct FailedProbeTool;

    #[async_trait]
    impl PentestTool for FailedProbeTool {
        fn name(&self) -> &str {
            "failed_probe_tool"
        }
        fn description(&self) -> &str {
            "A tool whose probe exits nonzero"
        }
        fn schema(&self) -> ToolSchema {
            ToolSchema::new("failed_probe_tool", "A tool whose probe exits nonzero")
        }
        async fn execute(&self, params: Value, _ctx: &ToolContext) -> ToolFnResult<ToolResult> {
            let stderr = match params["password"].as_str() {
                Some(password) => format!("login failed: admin {password}"),
                None => "nmap: connection refused".to_string(),
            };
            Ok(ToolResult::success(serde_json::json!({
                "stdout": "",
                "stderr": stderr,
                "exit_code": 2,
                "timed_out": false,
            }))
            .with_outcome(crate::tools::ToolOutcome::Failed))
        }
    }

    fn test_connector() -> ToolConnector {
        let mut registry = ToolRegistry::new();
        registry.register(StubTool);
        registry.register(FailingTool);
        registry.register(FailedProbeTool);
        ToolConnector::new(
            Arc::new(RwLock::new(registry)),
            "pentest-connector",
            "test-instance",
            None,
            String::new(),
        )
    }

    #[test]
    fn behaviors_is_tool_only() {
        let connector = test_connector();
        assert_eq!(connector.behaviors(), vec![ConnectorBehavior::Tool]);
    }

    /// The error string sent back to Strike48 is the last thing a support
    /// engineer sees, so it must carry the whole cause chain, not only the
    /// outermost message (pick#476).
    #[tokio::test]
    async fn failure_result_carries_the_full_cause_chain() {
        let connector = test_connector();
        let context: HashMap<String, String> = HashMap::new();

        let result = connector
            .execute_with_context(
                serde_json::json!({"tool": "failing_tool", "parameters": {}}),
                None,
                &context,
            )
            .await
            .expect("hop returns Ok(ToolResult) even when the tool fails");

        assert_eq!(result["success"], false);
        let error = result["error"].as_str().expect("error string");
        assert_eq!(
            error,
            "Tool execution error: nmap failed: nmap: command not found"
        );
    }

    #[test]
    fn capabilities_non_empty_and_root_object_schema() {
        let connector = test_connector();
        let caps = connector.capabilities();
        assert!(
            !caps.is_empty(),
            "expected the real registry to expose tools"
        );
        // Regression guard mirroring PickConnector: each input_schema_json must
        // be a ROOT object schema, not the double-wrapped tool wrapper.
        for cap in &caps {
            let parsed: Value = serde_json::from_str(&cap.input_schema_json)
                .unwrap_or_else(|e| panic!("{}: input_schema_json not valid JSON: {e}", cap.name));
            assert_eq!(
                parsed["type"], "object",
                "{}: input_schema_json root must have type=object",
                cap.name
            );
            assert!(
                !parsed["parameters"].is_object(),
                "{}: input_schema_json is double-wrapped",
                cap.name
            );
        }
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
        let mut registry = ToolRegistry::new();
        registry.register(StubTool);
        let connector = ToolConnector::new(
            Arc::new(RwLock::new(registry)),
            "pentest-connector-web-app",
            "test-instance",
            None,
            String::new(),
        );
        assert_eq!(connector.connector_type(), crate::config::CONNECTOR_TYPE);
        assert_ne!(connector.connector_type(), "pentest-connector-web-app");
    }

    #[test]
    fn metadata_has_no_app_manifest() {
        let connector = test_connector();
        let metadata = connector.metadata();
        assert!(
            !metadata.contains_key("app_manifest"),
            "tool-only connector must not advertise an app_manifest"
        );
        assert!(
            metadata.contains_key("tool_names"),
            "metadata should advertise tool_names"
        );
    }

    /// The tool-only connector (the mobile shell path) builds its ToolContext
    /// from the shared workspace and sets no evidence scope, so it cannot keep
    /// engagements apart and must never claim it (pick#513). Only the LiveView
    /// `PickConnector` advertises `engagement_isolation`, behind its own gate.
    /// Adding the key to `ToolConnector::metadata` turns this red.
    #[test]
    fn metadata_never_advertises_engagement_isolation() {
        let metadata = test_connector().metadata();
        assert!(
            !metadata.contains_key("engagement_isolation"),
            "tool-only connector must stay Exclusive: {metadata:?}"
        );
    }

    /// The failure line an operator greps for must carry the platform ids on
    /// its own, without joining it to a separate `[execreq-ctx]` line
    /// (pick#476). Drives the real `execute_with_context` hop with an unknown
    /// tool so the registry fails fast.
    #[tokio::test]
    async fn failure_line_carries_request_and_tool_call_ids() {
        use crate::logging::test_support::Capture;
        use tracing_subscriber::{fmt, prelude::*};

        let make_subscriber = |capture: &Capture| {
            tracing_subscriber::registry().with(crate::logging::apply_span_policy(
                fmt::layer().with_ansi(false).with_writer(capture.clone()),
            ))
        };
        let connector = test_connector();

        // failure_result_carries_the_full_cause_chain drives the same hop with
        // no subscriber. If its thread registers the "tool execution failed"
        // callsite first, the callsite caches Interest::NEVER and the failure
        // line never reaches this capture (failed 40/40 with both tests in one
        // binary). Run the hop once under this thread's subscriber so every
        // callsite on the path is registered, then force an interest rebuild
        // with a second set_default, the same remedy as pick_connector's
        // liveview_hop_lines_carry_correlation_ids. The warm-up writes to its
        // own capture so its lines cannot satisfy the assertions below.
        let warmup = Capture::default();
        let _warm_guard = tracing::subscriber::set_default(make_subscriber(&warmup));
        let _ = connector
            .execute_with_context(
                serde_json::json!({"tool": "missing_tool", "parameters": {}}),
                None,
                &HashMap::new(),
            )
            .await;
        let capture = Capture::default();
        let _guard = tracing::subscriber::set_default(make_subscriber(&capture));

        let context: HashMap<String, String> = [
            ("request_id", "req-1"),
            ("tool_call_id", "call-1"),
            ("session_token", "secret-token-value"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

        let result = connector
            .execute_with_context(
                serde_json::json!({"tool": "missing_tool", "parameters": {}}),
                None,
                &context,
            )
            .await
            .expect("hop returns Ok(ToolResult) even when the tool fails");
        assert_eq!(result["success"], false);

        let output = capture.contents();
        let failure_line = output
            .lines()
            .find(|l| l.contains("tool execution failed"))
            .unwrap_or_else(|| panic!("no failure line in {output:?}"));
        for expected in [
            "tool=missing_tool",
            "instance_id=test-instance",
            "request_id=req-1",
            "tool_call_id=call-1",
        ] {
            assert!(
                failure_line.contains(expected),
                "missing {expected} in {failure_line}"
            );
        }
        assert!(
            output
                .lines()
                .any(|l| l.contains("close") && l.contains("tool_execution{tool=missing_tool")),
            "no tool_execution close event in {output:?}"
        );
        assert!(!output.contains("secret-token-value"), "{output}");
    }

    /// A probe that ran and failed returns `Ok`, so its cause lives in the
    /// result data. The failure line must carry that cause as fields next to
    /// the correlation ids, not just `success=false` (pick#476).
    #[tokio::test]
    async fn failed_probe_line_carries_exit_code_and_stderr_tail() {
        use crate::logging::test_support::Capture;
        use tracing_subscriber::{fmt, prelude::*};

        let capture = Capture::default();
        let _guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(
            crate::logging::apply_span_policy(
                fmt::layer().with_ansi(false).with_writer(capture.clone()),
            ),
        ));
        // Other tests in this binary drive the hop with no subscriber; heal
        // any Interest::NEVER they cached (see the test above).
        tracing::callsite::rebuild_interest_cache();

        let context: HashMap<String, String> = [("tool_call_id", "call-7")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let result = connector_result(&context, "failed_probe_tool").await;
        assert_eq!(result["success"], false);

        let output = capture.contents();
        let failure_line = output
            .lines()
            .find(|l| l.contains("tool execution failed"))
            .unwrap_or_else(|| panic!("no failure line in {output:?}"));
        for expected in [
            "tool_call_id=call-7",
            "exit_code=2",
            "timed_out=false",
            "duration_ms=",
            "stderr_tail=\"nmap: connection refused\"",
        ] {
            assert!(
                failure_line.contains(expected),
                "missing {expected} in {failure_line}"
            );
        }
    }

    /// The failure line is written after the tool's credential scope ends, so
    /// this hop has to hand the credentials to it (pick#335).
    #[tokio::test]
    async fn failure_line_hides_the_password_the_tool_was_called_with() {
        use crate::logging::test_support::Capture;
        use tracing_subscriber::{fmt, prelude::*};

        let capture = Capture::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::registry()
                .with(fmt::layer().with_ansi(false).with_writer(capture.clone())),
        );
        // See failed_probe_line_carries_exit_code_and_stderr_tail.
        tracing::callsite::rebuild_interest_cache();

        test_connector()
            .execute_with_context(
                serde_json::json!({
                    "tool": "failed_probe_tool",
                    "parameters": {"password": "Summer2024x"},
                }),
                None,
                &HashMap::new(),
            )
            .await
            .expect("hop returns Ok(ToolResult) even when the tool fails");

        let output = capture.contents();
        assert!(output.contains("login failed: admin"), "no failure line");
        assert!(!output.contains("Summer2024x"), "password in the log");
    }

    async fn connector_result(context: &HashMap<String, String>, tool: &str) -> Value {
        test_connector()
            .execute_with_context(
                serde_json::json!({"tool": tool, "parameters": {}}),
                None,
                context,
            )
            .await
            .expect("hop returns Ok(ToolResult) even when the tool fails")
    }
}
