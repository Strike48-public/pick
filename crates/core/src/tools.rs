//! Tool trait definitions and schemas

use crate::error::Result;
use crate::provenance::Provenance;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

/// Platform identifier
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Platform {
    Desktop,
    Web,
    Android,
    Ios,
    Tui,
}

/// Default platforms supported by most tools.
///
/// iOS is intentionally NOT in the default: the iOS app sandbox can't spawn
/// subprocesses, open raw sockets, or run the proot toolchain, so almost no
/// tool works there. iOS is opt-in — a tool that genuinely runs natively on
/// iOS (in-process / outbound-network only) declares `Platform::Ios` in its
/// own `supported_platforms` override.
pub const DEFAULT_TOOL_PLATFORMS: &[Platform] =
    &[Platform::Desktop, Platform::Android, Platform::Tui];

impl Platform {
    /// Get the current platform
    #[cfg(target_arch = "wasm32")]
    pub fn current() -> Self {
        Platform::Web
    }

    #[cfg(all(
        not(target_arch = "wasm32"),
        not(target_os = "android"),
        not(target_os = "ios")
    ))]
    pub fn current() -> Self {
        Platform::Desktop
    }

    #[cfg(target_os = "android")]
    pub fn current() -> Self {
        Platform::Android
    }

    #[cfg(target_os = "ios")]
    pub fn current() -> Self {
        Platform::Ios
    }
}

/// Desktop operating system, used for per-OS capability gating.
///
/// `Platform::Desktop` deliberately collapses every desktop OS into one
/// variant so tools do not have to enumerate three OSes just to say
/// "runs on the desktop." `DesktopOs` is the orthogonal axis that lets a
/// tool declare it only works on a subset of desktop OSes (e.g. Linux-only
/// tools that shell out to `iw`/`aircrack-ng`). See GitHub issue #183.
///
/// The `Other` variant covers desktop targets that are neither Linux, macOS,
/// nor Windows (e.g. the BSDs). Support is matched exactly: a tool that
/// declares `supported_os = [DesktopOs::Linux]` is NOT offered on an `Other`
/// host. Tools that also run on BSD/POSIX targets must list `DesktopOs::Other`
/// explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DesktopOs {
    Linux,
    MacOS,
    Windows,
    Other,
}

/// Every desktop OS. This is the default `supported_os` for a tool: unless a
/// tool opts into a narrower set, it is assumed to run on all desktop OSes,
/// which preserves the historical "everything is `Platform::Desktop`" behavior.
pub const ALL_DESKTOP_OS: &[DesktopOs] = &[
    DesktopOs::Linux,
    DesktopOs::MacOS,
    DesktopOs::Windows,
    DesktopOs::Other,
];

impl DesktopOs {
    /// The desktop OS this binary was compiled for.
    ///
    /// Returns `None` on non-desktop targets (wasm/Android/iOS), where the
    /// desktop-OS axis is not meaningful and gating is driven by `Platform`.
    pub fn current() -> Option<Self> {
        #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
        {
            None
        }

        #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
        {
            #[cfg(target_os = "linux")]
            {
                Some(DesktopOs::Linux)
            }
            #[cfg(target_os = "macos")]
            {
                Some(DesktopOs::MacOS)
            }
            #[cfg(target_os = "windows")]
            {
                Some(DesktopOs::Windows)
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            {
                Some(DesktopOs::Other)
            }
        }
    }
}

/// Parameter type for tool schemas
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamType {
    String,
    Number,
    Integer,
    Boolean,
    Array,
    Object,
}

/// Parameter definition for a tool
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolParam {
    pub name: String,
    pub param_type: ParamType,
    pub description: String,
    pub required: bool,
    pub default: Option<Value>,
}

impl ToolParam {
    /// Create a new required parameter
    pub fn required(
        name: impl Into<String>,
        param_type: ParamType,
        description: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            param_type,
            description: description.into(),
            required: true,
            default: None,
        }
    }

    /// Create a new optional parameter with default
    pub fn optional(
        name: impl Into<String>,
        param_type: ParamType,
        description: impl Into<String>,
        default: Value,
    ) -> Self {
        Self {
            name: name.into(),
            param_type,
            description: description.into(),
            required: false,
            default: Some(default),
        }
    }
}

/// How an external dependency is installed on the host or in the sandbox.
///
/// The default (`Pacman`) preserves the historical behavior: every tool that
/// only called [`ExternalDependency::new`] installs via `pacman` inside the
/// BlackArch sandbox and is expected on the host PATH in native mode. Tools
/// that need a different mechanism (pip/uv, a vendor installer, or a
/// license-gated download) opt into it with the builder methods below.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstallMethod {
    /// Install from the BlackArch/Arch repos via `pacman -S` (sandbox only).
    /// The package name is [`ExternalDependency::package_name`].
    #[default]
    Pacman,
    /// Install on the host via `apt-get install <pkg>` when sandbox is disabled.
    /// Used for tools that are not BlackArch packages but are apt-installable.
    AptHost,
    /// A bespoke installer keyed by `id`, dispatched through the installer
    /// registry (e.g. "webwright", "metasploit", "zap"). Use for anything that
    /// is not a single repo package — pip/uv installs, multi-step setups,
    /// services that need initialization.
    Custom { id: String },
    /// Cannot be auto-installed (licensing, EULA click-through, or operator
    /// choice). The UI shows `instructions` and an optional download `url`;
    /// no automated install is attempted. Burp Suite is the canonical example.
    Manual {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        instructions: String,
    },
}

/// Broad grouping used to organize tools in the catalog UI. Free-form-ish but
/// kept as an enum so the UI can render stable section headers and so we don't
/// accumulate typo'd category strings across ~80 tools.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCategory {
    /// Host/port/service discovery and network mapping.
    Network,
    /// Web application scanning and exploitation (nikto, sqlmap, nuclei, ...).
    Web,
    /// Web content/endpoint discovery and fuzzing (gobuster, ffuf, katana, ...).
    WebDiscovery,
    /// Intercepting/scanning web proxies (Burp Suite, OWASP ZAP).
    Proxy,
    /// Active Directory, SMB, Kerberos, LDAP.
    ActiveDirectory,
    /// Credential attacks: cracking, spraying, wordlist generation.
    Credentials,
    /// Exploitation frameworks and exploit lookup (Metasploit, searchsploit).
    Exploitation,
    /// Post-exploitation, C2, lateral movement, payload generation.
    PostExploit,
    /// Traffic sniffing and network spoofing/poisoning.
    Sniffing,
    /// Wireless.
    Wireless,
    /// OSINT and reconnaissance.
    Recon,
    /// TLS/SSL and cryptography analysis.
    Crypto,
    /// Forensics and evidence handling.
    Forensics,
    /// General-purpose networking/support utilities (socat, ncat, exiftool).
    Utilities,
    /// Anything that doesn't fit a more specific group.
    #[default]
    Other,
}

/// External dependency information for tools that require installation.
///
/// The first three fields are the historical contract used by every external
/// tool. `install_method`, `category`, and `recommended` were added for the
/// tool catalog (issue: unified installer) and all default such that the ~80
/// existing `ExternalDependency::new(...)` call sites keep their original
/// pacman-in-sandbox behavior with zero changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalDependency {
    pub binary_name: String,
    pub package_name: String,
    pub description: String,
    /// How to install this dependency. Defaults to [`InstallMethod::Pacman`].
    #[serde(default)]
    pub install_method: InstallMethod,
    /// Catalog grouping for the UI. Defaults to [`ToolCategory::Other`].
    #[serde(default)]
    pub category: ToolCategory,
    /// Whether this tool is part of the default "install all recommended" set.
    /// Dual-use / heavyweight / licensed tools set this to `false` so they are
    /// only installed on explicit operator action.
    #[serde(default = "default_recommended")]
    pub recommended: bool,
}

/// Default for [`ExternalDependency::recommended`]: standard tooling is
/// recommended unless a tool explicitly opts out (C2, licensed, very large).
fn default_recommended() -> bool {
    true
}

impl ExternalDependency {
    /// Create a dependency installed via `pacman` in the sandbox (the default
    /// for the vast majority of BlackArch-packaged tools). This is the
    /// historical constructor — its three-argument shape is unchanged.
    pub fn new(
        binary_name: impl Into<String>,
        package_name: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            binary_name: binary_name.into(),
            package_name: package_name.into(),
            description: description.into(),
            install_method: InstallMethod::default(),
            category: ToolCategory::default(),
            recommended: true,
        }
    }

    /// Set an explicit install method (builder).
    pub fn install_method(mut self, method: InstallMethod) -> Self {
        self.install_method = method;
        self
    }

    /// Mark this dependency as installed by a bespoke installer registered
    /// under `id` (shorthand for `.install_method(InstallMethod::Custom{id})`).
    pub fn custom_installer(mut self, id: impl Into<String>) -> Self {
        self.install_method = InstallMethod::Custom { id: id.into() };
        self
    }

    /// Mark this dependency as manual-install only (licensing / EULA / operator
    /// choice). `instructions` is shown verbatim in the catalog UI.
    pub fn manual(mut self, instructions: impl Into<String>, url: Option<String>) -> Self {
        self.install_method = InstallMethod::Manual {
            url,
            instructions: instructions.into(),
        };
        self
    }

    /// Set the catalog category (builder).
    pub fn category(mut self, category: ToolCategory) -> Self {
        self.category = category;
        self
    }

    /// Set whether this tool is part of the recommended default set (builder).
    pub fn recommended(mut self, recommended: bool) -> Self {
        self.recommended = recommended;
        self
    }
}

/// Schema for a pentest tool
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSchema {
    pub name: String,
    pub description: String,
    pub params: Vec<ToolParam>,
    pub supported_platforms: Vec<Platform>,
    /// Desktop OSes this tool runs on. Only consulted when the current
    /// platform is `Platform::Desktop`; ignored on Android/iOS/Web where the
    /// `Platform` axis already gates support. Defaults to every desktop OS so
    /// existing tools keep advertising everywhere they did before. See #183.
    #[serde(default = "default_supported_os")]
    pub supported_os: Vec<DesktopOs>,
    #[serde(default)]
    pub external_dependencies: Vec<ExternalDependency>,
}

/// Serde default for [`ToolSchema::supported_os`] — every desktop OS.
fn default_supported_os() -> Vec<DesktopOs> {
    ALL_DESKTOP_OS.to_vec()
}

impl ToolSchema {
    /// Create a new tool schema
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            params: Vec::new(),
            supported_platforms: DEFAULT_TOOL_PLATFORMS.to_vec(),
            supported_os: ALL_DESKTOP_OS.to_vec(),
            external_dependencies: Vec::new(),
        }
    }

    /// Add a parameter
    pub fn param(mut self, param: ToolParam) -> Self {
        self.params.push(param);
        self
    }

    /// Set supported platforms
    pub fn platforms(mut self, platforms: Vec<Platform>) -> Self {
        self.supported_platforms = platforms;
        self
    }

    /// Restrict the desktop OSes this tool runs on (e.g. `[DesktopOs::Linux]`
    /// for tools that shell out to Linux-only binaries). See #183.
    ///
    /// An empty vec is almost certainly a mistake: `is_supported()` would then
    /// return false for *every* desktop OS, so the tool is advertised nowhere
    /// and silently vanishes from the host tool list. (A likely cause is
    /// reaching for `.os(vec![])` when `.platforms(vec![])` was meant.) We warn
    /// loudly rather than change the value — the "supported nowhere" footgun in
    /// #197. Tools that should run everywhere simply omit `.os(...)` and take
    /// the [`ALL_DESKTOP_OS`] default.
    pub fn os(mut self, os: Vec<DesktopOs>) -> Self {
        if os.is_empty() {
            debug_assert!(
                false,
                "ToolSchema::os(vec![]) leaves '{}' supported on no desktop OS; \
                 omit .os(...) for all-OS, or did you mean .platforms(vec![])?",
                self.name
            );
            tracing::warn!(
                tool = %self.name,
                "ToolSchema::os(vec![]) sets an empty supported_os: this tool will be \
                 advertised on NO desktop OS. Omit .os(...) for the all-OS default."
            );
        }
        self.supported_os = os;
        self
    }

    /// Add an external dependency
    pub fn external_dependency(mut self, dep: ExternalDependency) -> Self {
        self.external_dependencies.push(dep);
        self
    }

    /// Check if supported on the current platform *and* desktop OS.
    ///
    /// On desktop, a tool is supported only if the current `DesktopOs` is in
    /// its `supported_os` set. On non-desktop platforms the OS axis does not
    /// apply, so only `supported_platforms` is consulted.
    pub fn is_supported(&self) -> bool {
        if !self.supported_platforms.contains(&Platform::current()) {
            return false;
        }
        match DesktopOs::current() {
            Some(os) => self.supported_os.contains(&os),
            None => true,
        }
    }

    /// Check if this tool has external dependencies
    pub fn has_external_dependencies(&self) -> bool {
        !self.external_dependencies.is_empty()
    }

    /// Convert to JSON schema format (for Strike48 SDK)
    pub fn to_json_schema(&self) -> Value {
        let mut properties = serde_json::Map::new();
        let mut required = Vec::new();

        for param in &self.params {
            let type_str = match param.param_type {
                ParamType::String => "string",
                ParamType::Number => "number",
                ParamType::Integer => "integer",
                ParamType::Boolean => "boolean",
                ParamType::Array => "array",
                ParamType::Object => "object",
            };

            let mut prop = serde_json::json!({
                "type": type_str,
                "description": param.description
            });

            // A JSON-schema `array` without `items` is under-specified: the LLM
            // doesn't know the element type and may emit a bracketed literal that
            // gets stringified into a CLI flag (e.g. `--exclude=[10.0.0.1,...]`),
            // which the tool rejects. Every array param in this codebase is a
            // list of strings (hosts, args, commands), so declare `items` as
            // string to give the model a well-formed schema.
            if matches!(param.param_type, ParamType::Array) {
                prop["items"] = serde_json::json!({ "type": "string" });
            }

            if let Some(default) = &param.default {
                prop["default"] = default.clone();
            }

            properties.insert(param.name.clone(), prop);

            if param.required {
                required.push(Value::String(param.name.clone()));
            }
        }

        let mut schema = serde_json::json!({
            "name": self.name,
            "description": self.description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required
            }
        });

        if !self.external_dependencies.is_empty() {
            schema["external_dependencies"] =
                serde_json::to_value(&self.external_dependencies).unwrap();
        }

        schema
    }
}

/// Whether a tool actually completed a probe, distinct from whether it
/// "succeeded".
///
/// `success` is a legacy boolean that conflates two very different things: a
/// tool that ran and legitimately found nothing (`success:true`, empty data)
/// vs. one that failed to probe at all (which several wrappers *also* reported
/// as `success:true`). That ambiguity is the fabrication substrate #184
/// closes: the model cannot tell "ran, found nothing" from "never ran," so it
/// fills the gap. `ToolOutcome` makes the distinction explicit and trustworthy.
///
/// Serialized `snake_case` and defaulted to [`ToolOutcome::Ran`] so payloads
/// from older connectors (which omit the field) deserialize unchanged over the
/// Matrix wire — no lockstep backend deploy required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolOutcome {
    /// The tool ran to completion; `data` is trustworthy. A zero-finding scan
    /// that genuinely ran is still `Ran` (a truthful empty result).
    #[default]
    Ran,
    /// The tool did not complete a real probe (nonzero exit, timeout,
    /// unparseable output, crash). `data` is NOT trustworthy — the model and
    /// the report gate must treat it as "no data," never as a finding.
    Failed,
    /// A precondition was not met (missing dependency, unsupported platform),
    /// so the probe never started. Distinct from `Failed`: nothing went wrong,
    /// the work simply did not run.
    Skipped,
}

/// Result from a tool execution.
///
/// `provenance` is `Option` because not every tool produces a finding —
/// utilities like `device_info` or `list_files` have nothing to reproduce.
/// Tools that produce findings (scanners, probes, exploits) must attach a
/// `Provenance` so the Report Agent can render a reproducible evidence
/// block. See [`crate::provenance`] and GitHub issue #52.
///
/// `outcome` distinguishes "ran" from "failed"/"skipped" so a functional
/// failure can never masquerade as a legitimate empty result (#184). It is
/// additive and defaulted for wire compatibility; `success` is retained
/// unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub success: bool,
    pub data: Value,
    pub error: Option<String>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    /// Whether the tool actually completed a probe. See [`ToolOutcome`].
    #[serde(default)]
    pub outcome: ToolOutcome,
}

impl ToolResult {
    /// Create a successful result
    pub fn success(data: Value) -> Self {
        Self {
            success: true,
            data,
            error: None,
            duration_ms: 0,
            provenance: None,
            outcome: ToolOutcome::Ran,
        }
    }

    /// Create a successful result with duration
    pub fn success_with_duration(data: Value, duration_ms: u64) -> Self {
        Self {
            success: true,
            data,
            error: None,
            duration_ms,
            provenance: None,
            outcome: ToolOutcome::Ran,
        }
    }

    /// Create an error result.
    ///
    /// An error means the tool did not complete a real probe, so the outcome
    /// is [`ToolOutcome::Failed`] — the structured "this did not run" signal
    /// the model and report gate rely on (#184).
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            success: false,
            data: Value::Null,
            error: Some(message.into()),
            duration_ms: 0,
            provenance: None,
            outcome: ToolOutcome::Failed,
        }
    }

    /// Create an error result with duration
    pub fn error_with_duration(message: impl Into<String>, duration_ms: u64) -> Self {
        Self {
            success: false,
            data: Value::Null,
            error: Some(message.into()),
            duration_ms,
            provenance: None,
            outcome: ToolOutcome::Failed,
        }
    }

    /// Create a skipped result: a precondition was not met (missing
    /// dependency, unsupported platform) so the probe never started. Distinct
    /// from an error — nothing went wrong, the work simply did not run (#184).
    pub fn skipped(message: impl Into<String>) -> Self {
        Self {
            success: false,
            data: Value::Null,
            error: Some(message.into()),
            duration_ms: 0,
            provenance: None,
            outcome: ToolOutcome::Skipped,
        }
    }

    /// Attach provenance to this result. Finding-producing tools must call
    /// this before returning.
    pub fn with_provenance(mut self, provenance: Provenance) -> Self {
        self.provenance = Some(provenance);
        self
    }

    /// Override the outcome classification.
    ///
    /// Use when a tool ran the subprocess but the run was not a completed
    /// probe — e.g. `execute_command` with a nonzero exit or a timeout — so it
    /// can keep the captured stdout/stderr in `data` while still telling the
    /// model and the report gate the probe did not complete (`Failed`). See
    /// [`ToolOutcome`] and #184.
    ///
    /// Enforces the `success`/`outcome` invariant: a `Failed` or `Skipped`
    /// probe is never a success. `success = true, outcome = Failed` is a
    /// contradiction and exactly the ambiguity #184 exists to remove, so it is
    /// unrepresentable through this builder. Setting `Ran` leaves `success`
    /// untouched.
    #[must_use = "with_outcome consumes self; assign the returned result or the outcome is lost"]
    pub fn with_outcome(mut self, outcome: ToolOutcome) -> Self {
        self.outcome = outcome;
        if matches!(outcome, ToolOutcome::Failed | ToolOutcome::Skipped) {
            self.success = false;
        }
        self
    }

    /// Whether this run counts as progress for the session stall budget.
    ///
    /// Only a run that completed a probe counts, and then only when it
    /// produced evidence, data, or success. A failed or skipped run never
    /// counts, even though it may carry diagnostic `data` (a failed probe's
    /// exit code and stderr): an agent repeating a failing command is stalled.
    pub fn made_progress(&self) -> bool {
        self.outcome == ToolOutcome::Ran
            && (self.provenance.is_some() || !self.data.is_null() || self.success)
    }
}

/// Reclassify a completed discovery run from the platform probe outcome (#309).
///
/// The shared mDNS and SSDP implementations degrade an unsendable probe
/// (blocked sandbox, no available socket) to an empty result rather than an
/// error. `data.probe` carries the probe outcome; a `skipped` status downgrades
/// the result to [`ToolOutcome::Skipped`] (`with_outcome` also clears
/// `success`), so the model and the report gate read it as "the probe never
/// ran", never as evidence of a clean network. A `Ran` result (including a
/// truthful zero-finding sweep) passes through unchanged.
///
/// One policy shared by `network_discover` and `ssdp_discover` so the two
/// cannot drift.
pub fn classify_probe_outcome(result: ToolResult) -> ToolResult {
    // Only a `Ran` result needs reclassification; anything the tool body
    // already marked Failed/Skipped passes through.
    if result.outcome != ToolOutcome::Ran {
        return result;
    }
    match probe_status(&result.data) {
        Some("skipped") => result.with_outcome(ToolOutcome::Skipped),
        _ => result,
    }
}

/// The `status` tag of the `probe` outcome recorded in a tool payload, if any.
fn probe_status(data: &Value) -> Option<&str> {
    data.get("probe")
        .and_then(|p| p.get("status"))
        .and_then(Value::as_str)
}

/// Execute an async tool body, automatically timing the execution and wrapping
/// the result in a `ToolResult` with the elapsed duration.
pub async fn execute_timed<F, Fut>(f: F) -> Result<ToolResult>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<serde_json::Value, crate::error::Error>>,
{
    let start = std::time::Instant::now();
    match f().await {
        Ok(data) => {
            let duration_ms = start.elapsed().as_millis() as u64;
            Ok(ToolResult::success_with_duration(data, duration_ms))
        }
        Err(e) => Ok(ToolResult::error(e.chain())),
    }
}

/// Like [`execute_timed`], but the tool body also returns `Provenance` so
/// finding-producing tools can attach reproducibility metadata.
pub async fn execute_timed_with_provenance<F, Fut>(f: F) -> Result<ToolResult>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<
        Output = std::result::Result<(serde_json::Value, Provenance), crate::error::Error>,
    >,
{
    let start = std::time::Instant::now();
    match f().await {
        Ok((data, provenance)) => {
            let duration_ms = start.elapsed().as_millis() as u64;
            Ok(ToolResult::success_with_duration(data, duration_ms).with_provenance(provenance))
        }
        Err(e) => Ok(ToolResult::error(e.chain())),
    }
}

/// Context provided to tool execution
#[derive(Clone)]
pub struct ToolContext {
    pub platform: Platform,
    pub metadata: HashMap<String, String>,
    pub workspace_path: Option<PathBuf>,

    /// Matrix chat client for spawning specialist agents.
    /// Available when the connector is connected to Strike48.
    matrix_client: Option<Arc<crate::matrix::MatrixChatClient>>,

    /// Aggression level controlling specialist spawning behavior.
    aggression_level: crate::aggression::AggressionLevel,

    /// Name of the parent agent executing tools (e.g., "pentest-connector-red-team").
    /// Used by spawn_specialist to name spawned agents.
    agent_name: String,

    /// Operator-provided test identities for differential authorization testing
    /// (pick#162). Keyed by the `label` the LLM references in tool calls; a tool
    /// resolves the label to session material and injects auth locally at
    /// execution time. Connector-local and never serialized - the secret does
    /// not cross the Matrix/LLM boundary. Empty unless identities were
    /// provisioned for the engagement.
    identities: crate::identity::IdentityStore,

    /// The engagement this call serves (pick#513). Tools push evidence under
    /// it, so one Pick can run several engagements without mixing findings.
    /// `Default` when the call carries no engagement id.
    evidence_scope: crate::evidence::EvidenceScope,
}

impl std::fmt::Debug for ToolContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolContext")
            .field("platform", &self.platform)
            .field("metadata", &self.metadata)
            .field("workspace_path", &self.workspace_path)
            .field("has_matrix_client", &self.matrix_client.is_some())
            .field("aggression_level", &self.aggression_level)
            .field("agent_name", &self.agent_name)
            .field("identities", &self.identities)
            .field("evidence_scope", &self.evidence_scope)
            .finish()
    }
}

impl Default for ToolContext {
    fn default() -> Self {
        Self {
            platform: Platform::current(),
            metadata: HashMap::new(),
            workspace_path: None,
            matrix_client: None,
            aggression_level: crate::aggression::AggressionLevel::default(),
            agent_name: "pentest-connector".to_string(),
            identities: crate::identity::IdentityStore::new(),
            evidence_scope: crate::evidence::EvidenceScope::Default,
        }
    }
}

impl ToolContext {
    /// Set the workspace path for this context
    pub fn with_workspace(mut self, path: PathBuf) -> Self {
        self.workspace_path = Some(path);
        self
    }

    /// Set the Matrix client for specialist spawning
    pub fn with_matrix_client(mut self, client: Arc<crate::matrix::MatrixChatClient>) -> Self {
        self.matrix_client = Some(client);
        self
    }

    /// Set the aggression level
    pub fn with_aggression_level(mut self, level: crate::aggression::AggressionLevel) -> Self {
        self.aggression_level = level;
        self
    }

    /// Set the agent name
    pub fn with_agent_name(mut self, name: impl Into<String>) -> Self {
        self.agent_name = name.into();
        self
    }

    /// Set the operator-provided identity store for differential authorization
    /// testing (pick#162).
    pub fn with_identities(mut self, identities: crate::identity::IdentityStore) -> Self {
        self.identities = identities;
        self
    }

    /// Set the engagement this call's evidence belongs to (pick#513).
    pub fn with_evidence_scope(mut self, scope: crate::evidence::EvidenceScope) -> Self {
        self.evidence_scope = scope;
        self
    }

    /// The engagement this call's evidence belongs to.
    pub fn evidence_scope(&self) -> &crate::evidence::EvidenceScope {
        &self.evidence_scope
    }

    /// Get the Matrix client if available
    pub fn matrix_client(&self) -> Option<&Arc<crate::matrix::MatrixChatClient>> {
        self.matrix_client.as_ref()
    }

    /// Get the aggression level
    pub fn aggression_level(&self) -> crate::aggression::AggressionLevel {
        self.aggression_level
    }

    /// Get the agent name
    pub fn agent_name(&self) -> &str {
        &self.agent_name
    }

    /// Resolve an identity `label` (as referenced by the LLM in a tool call) to
    /// its session material for local auth injection (pick#162).
    ///
    /// Returns `None` when the label is unknown - the caller must fail loudly
    /// rather than silently replay unauthenticated, which would misreport an
    /// authorization result.
    pub fn resolve_identity(&self, label: &str) -> Option<&crate::identity::StoredIdentity> {
        self.identities.resolve(label)
    }

    /// Borrow the full identity store (e.g. to check how many identities were
    /// provisioned before deciding differential-authz coverage).
    pub fn identities(&self) -> &crate::identity::IdentityStore {
        &self.identities
    }
}

/// Trait for pentest tools
#[async_trait]
pub trait PentestTool: Send + Sync {
    /// Get the tool name
    fn name(&self) -> &str;

    /// Get the tool description
    fn description(&self) -> &str;

    /// Get the tool schema
    fn schema(&self) -> ToolSchema {
        ToolSchema::new(self.name(), self.description())
            .platforms(self.supported_platforms())
            .os(self.supported_os())
    }

    /// Get supported platforms
    fn supported_platforms(&self) -> Vec<Platform> {
        DEFAULT_TOOL_PLATFORMS.to_vec()
    }

    /// Get supported desktop OSes.
    ///
    /// Defaults to every desktop OS. Tools that only work on a subset (e.g.
    /// Linux-only tools that require `iw`/`aircrack-ng`) override this to
    /// return a narrower set so they are not advertised on unsupported hosts.
    /// See GitHub issue #183.
    fn supported_os(&self) -> Vec<DesktopOs> {
        ALL_DESKTOP_OS.to_vec()
    }

    /// Check if supported on the current platform and desktop OS.
    fn is_supported(&self) -> bool {
        if !self.supported_platforms().contains(&Platform::current()) {
            return false;
        }
        match DesktopOs::current() {
            Some(os) => self.supported_os().contains(&os),
            None => true,
        }
    }

    /// Execute the tool with the given parameters
    async fn execute(&self, params: Value, ctx: &ToolContext) -> Result<ToolResult>;
}

/// Type alias for a boxed tool
pub type BoxedTool = Arc<dyn PentestTool>;

/// Tool registry for managing available tools
#[derive(Default)]
pub struct ToolRegistry {
    tools: HashMap<String, BoxedTool>,
}

impl ToolRegistry {
    /// Create a new tool registry
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a tool
    pub fn register<T: PentestTool + 'static>(&mut self, tool: T) {
        let name = tool.name().to_string();
        self.tools.insert(name, Arc::new(tool));
    }

    /// Get a tool by name
    pub fn get(&self, name: &str) -> Option<&BoxedTool> {
        self.tools.get(name)
    }

    /// Get all tools
    pub fn tools(&self) -> &HashMap<String, BoxedTool> {
        &self.tools
    }

    /// Get all tool schemas
    pub fn schemas(&self) -> Vec<ToolSchema> {
        self.tools.values().map(|t| t.schema()).collect()
    }

    /// Get schemas for tools supported on the current host (platform + desktop
    /// OS). This is what should be advertised to Strike48: a Linux-only tool
    /// must not appear in the tool list on a Windows host, otherwise the agent
    /// believes it can call a capability that will only fail (or worse, return
    /// a plausible empty) at runtime. See GitHub issue #183.
    pub fn supported_schemas(&self) -> Vec<ToolSchema> {
        self.tools
            .values()
            .filter(|t| self.is_supported_logged(t.as_ref()))
            .map(|t| t.schema())
            .collect()
    }

    /// Schemas for tools that declare support for `platform`, gated on the
    /// trait-level `supported_platforms()` (the source of truth a tool
    /// intentionally overrides — the `ToolSchema.supported_platforms` field is
    /// only kept in sync when a tool doesn't override `schema()`).
    ///
    /// Takes an explicit platform (rather than `Platform::current()`) so the
    /// per-platform tool list is testable off-target.
    pub fn schemas_for_platform(&self, platform: Platform) -> Vec<ToolSchema> {
        self.tools
            .values()
            .filter(|t| t.supported_platforms().contains(&platform))
            .map(|t| t.schema())
            .collect()
    }

    /// `is_supported()` with an observability side-effect: when a tool is
    /// filtered *out* of the advertised set, emit a `debug` line naming the
    /// tool and the host platform/OS. Per the epic's "fail loudly, no silent
    /// empties" principle (#198), an operator debugging a missing capability can
    /// then see *why* it was excluded instead of it silently disappearing.
    fn is_supported_logged(&self, tool: &dyn PentestTool) -> bool {
        let supported = tool.is_supported();
        if !supported {
            tracing::debug!(
                tool = %tool.name(),
                platform = ?Platform::current(),
                desktop_os = ?DesktopOs::current(),
                "tool filtered from advertised set (unsupported on this host)"
            );
        }
        supported
    }

    /// Get tool names
    pub fn names(&self) -> Vec<&str> {
        self.tools.keys().map(|s| s.as_str()).collect()
    }

    /// Get names of tools supported on the current host, matching
    /// [`Self::supported_schemas`]. See GitHub issue #183.
    pub fn supported_names(&self) -> Vec<&str> {
        self.tools
            .values()
            .filter(|t| self.is_supported_logged(t.as_ref()))
            .map(|t| t.name())
            .collect()
    }

    /// Execute a tool by name.
    ///
    /// Runs inside its own `tool.registry` span so the tool's own run time is
    /// separable from the connector hop around it (context build, evidence
    /// drain, artifact upload) when reading the close events (pick#476).
    #[tracing::instrument(name = "tool.registry", skip_all, fields(tool = %name))]
    pub async fn execute(
        &self,
        name: &str,
        params: Value,
        ctx: &ToolContext,
    ) -> Result<ToolResult> {
        match self.get(name) {
            Some(tool) if !tool.is_supported() => {
                // The tool is registered but not supported on this host's OS
                // (tools are registered unconditionally; the OS gate is at
                // advertise/execute time — see #183). Without this arm, an
                // OS-incompatible tool would run and fail cryptically deep in
                // its own logic. Fail early with a message that says *why*
                // (required OS vs current OS), not a generic "not found" (#208).
                let required = tool.supported_os();
                let current = DesktopOs::current();
                tracing::error!(
                    tool = %name,
                    ?required,
                    ?current,
                    "tool exists but is not supported on this OS"
                );
                Err(crate::error::Error::PlatformNotSupported(format!(
                    "Tool '{name}' exists but is not supported on this OS \
                     (required: {required:?}, current: {current:?})"
                )))
            }
            Some(tool) => {
                // Telemetry (#278): time the tool run as a Sentry span WITH
                // DURATION — opened before execute(), finished after — so it
                // nests under the open conversation session as a child span
                // (the waterfall). Only the tool name, a coarse outcome, and the
                // network-check flag are attached — never arguments, targets, or
                // output.
                let is_net = is_network_check_tool(name);
                // Continue the distributed trace from headers the backend
                // forwarded in the tool request (carried in ctx.metadata), so
                // this tool span nests under the backend's conversation trace as
                // one cross-process trace. Absent headers -> standalone span.
                let span = crate::telemetry::start_tool_span(
                    &[
                        ("tool", name),
                        ("network_check", if is_net { "true" } else { "false" }),
                    ],
                    ctx.metadata
                        .get(crate::telemetry::SENTRY_TRACE_HEADER)
                        .map(String::as_str),
                    ctx.metadata
                        .get(crate::telemetry::BAGGAGE_HEADER)
                        .map(String::as_str),
                );
                // The command layer scrubs the credentials this tool was
                // called with from its log lines by value (pick#335).
                let secrets = crate::tool_secrets::from_params(&params);
                let result = crate::tool_secrets::scope(secrets, tool.execute(params, ctx)).await;
                let outcome = if result.is_ok() { "ok" } else { "error" };
                span.finish(&[("outcome", outcome)]);
                // Network-discovery tools also fire the network.check activity so
                // the "did they check their network" funnel is measurable.
                if is_net {
                    crate::telemetry::record(
                        crate::telemetry::Activity::NetworkCheck,
                        &[("tool", name), ("outcome", outcome)],
                    );
                }
                // Single choke point for the "never an empty error" contract
                // (Strike48/matrix#4715, defect 2): a failure that reaches the
                // platform with a blank message is invisible to the model AND
                // the operator. Replace blanks with an actionable message.
                result.map(|r| Self::ensure_actionable_error(name, r))
            }
            None => {
                // Find similar tool names for suggestions
                let suggestions = self.find_similar_tools(name);

                tracing::error!("✗ Tool '{}' not found in registry", name);

                if !suggestions.is_empty() {
                    tracing::error!("");
                    tracing::error!("Did you mean one of these?");
                    for suggestion in &suggestions {
                        tracing::error!("  - {}", suggestion);
                    }
                }

                tracing::error!("");
                tracing::error!("Available tools:");
                // Show only host-supported tools, matching what was advertised
                // to Strike48 — a Linux-only tool must not appear as "available"
                // on a Windows host. See #183.
                let mut names: Vec<&str> = self.supported_names();
                names.sort();
                for tool_name in names.iter().take(10) {
                    tracing::error!("  - {}", tool_name);
                }
                if names.len() > 10 {
                    tracing::error!("  ... and {} more", names.len() - 10);
                }
                tracing::error!("");

                Err(crate::error::Error::ToolNotFound(format!(
                    "Tool '{}' not found. See logs for available tools.",
                    name
                )))
            }
        }
    }

    /// Guarantee a failed `ToolResult` carries a human-actionable error
    /// message (Strike48/matrix#4715, defect 2).
    ///
    /// An empty or whitespace-only `error` on a failed result surfaces on the
    /// Matrix side as a blank string in workflow node outputs and agent tool
    /// results — the model has nothing to act on ("the model diagnosed blind
    /// all night" is this exact failure), and the operator cannot tell what
    /// went wrong. A blank failure gets a message that names the tool and
    /// points at the connector's logs. Only the message is filled in: `data`
    /// (a failed probe's exit code and stderr), `provenance`, `outcome` and
    /// `duration_ms` are kept, so the cause still reaches the model and the
    /// hop's failure line (pick#476). Successful results and failures that
    /// already carry a real message are returned untouched.
    fn ensure_actionable_error(tool_name: &str, result: ToolResult) -> ToolResult {
        let has_message = result
            .error
            .as_deref()
            .map(str::trim)
            .map(|m| !m.is_empty())
            .unwrap_or(false);

        if result.success || has_message {
            result
        } else {
            tracing::warn!(
                tool = tool_name,
                "tool failed with an EMPTY error message — substituting actionable message"
            );
            ToolResult {
                error: Some(format!(
                    "Tool '{tool_name}' failed without returning an error message. Check the pick connector's logs for the underlying failure and retry; if the request was malformed, retry with the tool's documented parameters (a minimal `target` alone is a good starting point)."
                )),
                ..result
            }
        }
    }

    /// Find similar tool names using Levenshtein distance
    fn find_similar_tools(&self, name: &str) -> Vec<String> {
        let mut scored: Vec<(String, usize)> = self
            .names()
            .iter()
            .map(|&tool_name| {
                let distance = levenshtein_distance(name, tool_name);
                (tool_name.to_string(), distance)
            })
            .collect();

        // Sort by distance (lower is better)
        scored.sort_by_key(|(_, dist)| *dist);

        // Return tools with distance <= 3 (close matches)
        scored
            .into_iter()
            .filter(|(_, dist)| *dist <= 3)
            .take(5)
            .map(|(name, _)| name)
            .collect()
    }
}

/// Whether a tool name is a local-network discovery/check tool, for the
/// `network.check` telemetry event (#278). Matches the tools the Easy Mode scan
/// drives (interface/host/service discovery) — not every scanner.
fn is_network_check_tool(name: &str) -> bool {
    matches!(
        name,
        "network_discover" | "ssdp_discover" | "arp_table" | "port_scan" | "device_info"
    )
}

/// Calculate Levenshtein distance between two strings
fn levenshtein_distance(s1: &str, s2: &str) -> usize {
    let len1 = s1.len();
    let len2 = s2.len();

    if len1 == 0 {
        return len2;
    }
    if len2 == 0 {
        return len1;
    }

    let mut matrix = vec![vec![0; len2 + 1]; len1 + 1];

    #[allow(clippy::needless_range_loop)]
    for (i, row) in matrix.iter_mut().enumerate().take(len1 + 1) {
        row[0] = i;
    }
    #[allow(clippy::needless_range_loop)]
    for j in 0..=len2 {
        matrix[0][j] = j;
    }

    for (i, c1) in s1.chars().enumerate() {
        for (j, c2) in s2.chars().enumerate() {
            let cost = if c1 == c2 { 0 } else { 1 };
            matrix[i + 1][j + 1] = std::cmp::min(
                std::cmp::min(
                    matrix[i][j + 1] + 1, // deletion
                    matrix[i + 1][j] + 1, // insertion
                ),
                matrix[i][j] + cost, // substitution
            );
        }
    }

    matrix[len1][len2]
}

#[cfg(test)]
mod tool_outcome_tests {
    //! pick#184 Lever 2: `ToolOutcome` must distinguish a completed probe from
    //! a failed/skipped one, and the field must be additive + wire-compatible
    //! so older connector payloads (which omit it) still deserialize.
    use super::*;
    use serde_json::json;

    #[test]
    fn success_constructors_are_ran() {
        assert_eq!(ToolResult::success(json!({})).outcome, ToolOutcome::Ran);
        assert_eq!(
            ToolResult::success_with_duration(json!({}), 5).outcome,
            ToolOutcome::Ran
        );
    }

    #[test]
    fn error_constructors_are_failed() {
        // An error is the structured "did not complete a probe" signal (#184).
        assert_eq!(ToolResult::error("boom").outcome, ToolOutcome::Failed);
        assert_eq!(
            ToolResult::error_with_duration("boom", 5).outcome,
            ToolOutcome::Failed
        );
    }

    #[test]
    fn skipped_constructor_is_skipped_and_not_success() {
        let r = ToolResult::skipped("dependency missing");
        assert_eq!(r.outcome, ToolOutcome::Skipped);
        assert!(!r.success);
    }

    #[test]
    fn with_outcome_overrides() {
        let r = ToolResult::success(json!({})).with_outcome(ToolOutcome::Failed);
        assert_eq!(r.outcome, ToolOutcome::Failed);
    }

    #[test]
    fn made_progress_counts_completed_runs_only() {
        assert!(ToolResult::success(json!({"hosts": []})).made_progress());
        assert!(!ToolResult::error("boom").made_progress());
        // A failed probe keeps its exit code and stderr in data; that is
        // diagnostics, not progress.
        let failed = ToolResult::success(json!({"exit_code": 2, "stderr": "refused"}))
            .with_outcome(ToolOutcome::Failed);
        assert!(!failed.made_progress());
        assert!(!ToolResult::skipped("not installed").made_progress());
    }

    #[test]
    fn with_outcome_failed_or_skipped_forces_success_false() {
        // `success=true, outcome=Failed` is the exact ambiguity #184 removes;
        // the builder must make it unrepresentable.
        let failed = ToolResult::success(json!({})).with_outcome(ToolOutcome::Failed);
        assert!(!failed.success);
        let skipped = ToolResult::success(json!({})).with_outcome(ToolOutcome::Skipped);
        assert!(!skipped.success);
        // Ran leaves success untouched.
        let ran = ToolResult::success(json!({})).with_outcome(ToolOutcome::Ran);
        assert!(ran.success);
    }

    #[test]
    fn legacy_json_without_outcome_deserializes_as_ran() {
        // A payload from an older connector omits `outcome` entirely. It must
        // deserialize as `Ran` (the pre-#184 implicit contract), not error.
        let legacy = json!({
            "success": true,
            "data": {"ports": []},
            "error": null,
            "duration_ms": 12
        });
        let r: ToolResult = serde_json::from_value(legacy).unwrap();
        assert_eq!(r.outcome, ToolOutcome::Ran);
        assert!(r.success);
    }

    #[test]
    fn outcome_round_trips_snake_case() {
        for (oc, wire) in [
            (ToolOutcome::Ran, "\"ran\""),
            (ToolOutcome::Failed, "\"failed\""),
            (ToolOutcome::Skipped, "\"skipped\""),
        ] {
            assert_eq!(serde_json::to_string(&oc).unwrap(), wire);
            let back: ToolOutcome = serde_json::from_str(wire).unwrap();
            assert_eq!(back, oc);
        }
    }

    #[tokio::test]
    async fn execute_timed_err_arm_yields_failed_outcome() {
        // The Err branch of execute_timed is the shared path scanner wrappers
        // now flow through on a nonzero exit; it must stamp Failed.
        let r = execute_timed(|| async {
            Err::<serde_json::Value, _>(crate::error::Error::ToolExecution("nonzero exit".into()))
        })
        .await
        .unwrap();
        assert_eq!(r.outcome, ToolOutcome::Failed);
        assert!(!r.success);
    }

    /// `ToolRegistry::execute` runs under its own `tool.registry` span so the
    /// tool's run time can be read apart from the connector hop around it
    /// (pick#476). Dropping the `#[tracing::instrument]` turns this red.
    #[tokio::test]
    async fn registry_execute_emits_its_own_close_event() {
        use crate::logging::test_support::Capture;
        use tracing_subscriber::{fmt, prelude::*};

        let capture = Capture::default();
        let subscriber = tracing_subscriber::registry().with(crate::logging::apply_span_policy(
            fmt::layer().with_ansi(false).with_writer(capture.clone()),
        ));
        let _guard = tracing::subscriber::set_default(subscriber);

        let registry = ToolRegistry::new();
        registry
            .execute("missing_tool", json!({}), &ToolContext::default())
            .await
            .expect_err("unknown tool must fail");

        let output = capture.contents();
        let close_line = output
            .lines()
            .find(|l| l.contains("close") && l.contains("tool.registry{tool=missing_tool}"))
            .unwrap_or_else(|| panic!("no tool.registry close event in {output:?}"));
        assert!(close_line.contains("time.busy="), "{close_line}");
    }
}

#[cfg(test)]
mod external_dependency_tests {
    //! Tests for the tool-catalog extensions to `ExternalDependency`.
    //!
    //! The central invariant is backward compatibility: ~80 existing tools
    //! construct dependencies with the three-argument `new(...)` and serialize
    //! schemas onto the Matrix wire. The new fields must default such that
    //! those tools are unaffected, and old serialized schemas (no
    //! install_method/category/recommended) must still deserialize.
    use super::*;

    #[test]
    fn new_defaults_to_pacman_recommended_other() {
        let dep = ExternalDependency::new("nmap", "nmap", "scanner");
        assert_eq!(dep.install_method, InstallMethod::Pacman);
        assert_eq!(dep.category, ToolCategory::Other);
        assert!(dep.recommended);
    }

    #[test]
    fn builders_compose() {
        let dep = ExternalDependency::new("zaproxy", "zaproxy", "DAST")
            .custom_installer("zap")
            .category(ToolCategory::Web)
            .recommended(true);
        assert_eq!(
            dep.install_method,
            InstallMethod::Custom { id: "zap".into() }
        );
        assert_eq!(dep.category, ToolCategory::Web);
    }

    #[test]
    fn manual_method_carries_instructions_and_url() {
        let dep = ExternalDependency::new("burpsuite", "burpsuite", "proxy").manual(
            "Download from PortSwigger and run the installer.",
            Some("https://portswigger.net/burp/releases".into()),
        );
        match dep.install_method {
            InstallMethod::Manual { url, instructions } => {
                assert!(instructions.contains("PortSwigger"));
                assert_eq!(
                    url.as_deref(),
                    Some("https://portswigger.net/burp/releases")
                );
            }
            other => panic!("expected Manual, got {other:?}"),
        }
    }

    #[test]
    fn old_schema_without_new_fields_still_deserializes() {
        // A schema serialized before the catalog fields existed.
        let legacy = serde_json::json!({
            "binary_name": "ffuf",
            "package_name": "ffuf",
            "description": "web fuzzer"
        });
        let dep: ExternalDependency = serde_json::from_value(legacy).expect("deserialize legacy");
        assert_eq!(dep.install_method, InstallMethod::Pacman);
        assert_eq!(dep.category, ToolCategory::Other);
        assert!(dep.recommended);
    }

    #[test]
    fn install_method_round_trips_through_json() {
        for method in [
            InstallMethod::Pacman,
            InstallMethod::AptHost,
            InstallMethod::Custom {
                id: "metasploit".into(),
            },
            InstallMethod::Manual {
                url: None,
                instructions: "manual".into(),
            },
        ] {
            let json = serde_json::to_value(&method).expect("serialize");
            let back: InstallMethod = serde_json::from_value(json).expect("deserialize");
            assert_eq!(method, back);
        }
    }

    #[test]
    fn schema_json_includes_new_dependency_fields() {
        // to_json_schema serializes the full dependency; the catalog UI and the
        // Matrix metadata both read these, so pin that the new fields appear.
        let schema = ToolSchema::new("zap", "DAST").external_dependency(
            ExternalDependency::new("zaproxy", "zaproxy", "DAST")
                .custom_installer("zap")
                .category(ToolCategory::Web),
        );
        let json = schema.to_json_schema();
        let dep = &json["external_dependencies"][0];
        assert_eq!(dep["install_method"]["kind"], "custom");
        assert_eq!(dep["install_method"]["id"], "zap");
        assert_eq!(dep["category"], "web");
        assert_eq!(dep["recommended"], true);
    }

    #[test]
    fn array_params_declare_string_items_in_json_schema() {
        // An array param must serialize with `items: {type: string}` so the LLM
        // emits a well-formed array instead of a bracketed literal that gets
        // stringified into a CLI flag (the `--exclude=[...]` failure). Non-array
        // params must NOT carry `items`.
        let schema = ToolSchema::new("scan", "test")
            .param(ToolParam::optional(
                "exclude",
                ParamType::Array,
                "hosts to exclude",
                serde_json::json!([]),
            ))
            .param(ToolParam::required(
                "target",
                ParamType::String,
                "the target",
            ));

        let json = schema.to_json_schema();
        let props = &json["parameters"]["properties"];

        assert_eq!(props["exclude"]["type"], "array");
        assert_eq!(props["exclude"]["items"]["type"], "string");
        assert_eq!(props["target"]["type"], "string");
        assert!(
            props["target"].get("items").is_none(),
            "non-array param must not declare items"
        );
    }
}

#[cfg(test)]
mod transport_tests {
    //! Round-trip tests covering the Matrix transport contract.
    //!
    //! `connector.rs` forwards `ToolResult` to Matrix as JSON via
    //! `serde_json::to_value(&result)`. These tests pin the on-wire shape
    //! so the Report Agent can always locate `provenance` and its fields
    //! at the documented path.
    use super::*;
    use crate::provenance::{ProbeCommand, Provenance};

    #[test]
    fn tool_result_without_provenance_omits_the_field() {
        // Contract: tools that don't emit provenance (list_files,
        // device_info, ...) must not ship a null `provenance` key. The
        // Report Agent keys off presence, not nullness.
        let result = ToolResult::success(serde_json::json!({"ok": true}));
        let wire = serde_json::to_value(&result).expect("serialize");
        assert!(
            !wire.as_object().unwrap().contains_key("provenance"),
            "absent provenance must be omitted, got: {wire}"
        );
    }

    #[test]
    fn tool_result_with_provenance_round_trips_through_json() {
        // Contract: once a tool attaches provenance, the wire-facing fields must
        // survive a JSON round-trip — this is what the SDK does at
        // connector.rs:237 before sending over the wire. The raw `command` is
        // deliberately NOT on the wire (`#[serde(skip_serializing)]`, #317
        // review): it can carry an injected credential, so only the redacted
        // `effective_command` crosses the boundary.
        let prov = Provenance::new(
            "nmap",
            "7.95",
            ProbeCommand::from_exact("nmap -sV 192.168.1.1"),
            "Nmap scan report for 192.168.1.1",
        );
        let original = ToolResult::success(serde_json::json!({
            "hosts": [{"ip": "192.168.1.1"}]
        }))
        .with_provenance(prov);

        let wire = serde_json::to_value(&original).expect("serialize");

        // Verify the documented JSON path exists.
        let prov_json = wire
            .get("provenance")
            .expect("provenance key present on the wire");
        assert_eq!(prov_json["underlying_tool"], "nmap");
        assert_eq!(prov_json["tool_version"], "7.95");
        assert_eq!(prov_json["probe_commands"].as_array().unwrap().len(), 1);
        // The raw command must be absent from the wire; the redacted form present.
        assert!(
            prov_json["probe_commands"][0].get("command").is_none(),
            "raw `command` must not be serialized: {prov_json}"
        );
        assert_eq!(
            prov_json["probe_commands"][0]["effective_command"],
            "nmap -sV 192.168.1.1"
        );

        // Round-trip: Report Agent parses this back into a typed Provenance. The
        // raw `command` comes back empty (skip_serializing + default) while every
        // wire-facing field is intact.
        let back: ToolResult = serde_json::from_value(wire).expect("deserialize");
        let back_prov = back.provenance.expect("provenance present");
        assert_eq!(back_prov.underlying_tool, "nmap");
        assert_eq!(back_prov.probe_commands[0].command, "");
        assert_eq!(
            back_prov.probe_commands[0].effective_command,
            "nmap -sV 192.168.1.1"
        );
    }

    #[test]
    fn tool_result_with_provenance_strips_secrets_on_the_wire() {
        // Contract: what goes over the wire in `effective_command` must
        // never contain secrets, even if the `command` field does. This
        // is the end-to-end property the Report Agent relies on when it
        // publishes probe steps into a customer-facing report.
        let prov = Provenance::new(
            "curl",
            "8.5.0",
            ProbeCommand::from_exact("curl -u admin:hunter2 https://internal.example.com"),
            "200 OK",
        );
        let result = ToolResult::success(serde_json::json!({})).with_provenance(prov);

        let wire = serde_json::to_value(&result).expect("serialize");
        let eff = wire["provenance"]["probe_commands"][0]["effective_command"]
            .as_str()
            .expect("effective_command string");
        assert!(!eff.contains("hunter2"), "secret on the wire: {eff}");
        assert!(eff.contains("<REDACTED>"));
    }
}

#[cfg(test)]
mod os_capability_tests {
    //! Tests for OS-aware capability gating (GitHub issue #183, Child A).
    //!
    //! Invariants:
    //! - The desktop-OS axis is additive: a tool that doesn't opt in defaults
    //!   to every desktop OS, so Linux behavior is preserved exactly.
    //! - `supported_os` never crosses the Matrix wire (`to_json_schema` is
    //!   hand-built and omits it), and old serialized schemas still deserialize.
    //! - The registry advertises only host-supported tools.
    use super::*;

    /// A tool that runs everywhere (uses all trait defaults).
    struct UbiquitousTool;
    #[async_trait]
    impl PentestTool for UbiquitousTool {
        fn name(&self) -> &str {
            "ubiquitous"
        }
        fn description(&self) -> &str {
            "runs on every desktop OS"
        }
        async fn execute(&self, _params: Value, _ctx: &ToolContext) -> Result<ToolResult> {
            Ok(ToolResult::success(Value::Null))
        }
    }

    /// A tool that only runs on Linux (e.g. shells out to `iw`/`aircrack-ng`).
    struct LinuxOnlyTool;
    #[async_trait]
    impl PentestTool for LinuxOnlyTool {
        fn name(&self) -> &str {
            "linux_only"
        }
        fn description(&self) -> &str {
            "requires Linux-only binaries"
        }
        fn supported_os(&self) -> Vec<DesktopOs> {
            vec![DesktopOs::Linux]
        }
        async fn execute(&self, _params: Value, _ctx: &ToolContext) -> Result<ToolResult> {
            Ok(ToolResult::success(Value::Null))
        }
    }

    #[test]
    fn desktop_os_current_matches_compile_target() {
        // On any desktop build this is Some; only wasm/mobile yield None.
        #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
        {
            let os = DesktopOs::current().expect("desktop build has a DesktopOs");
            #[cfg(target_os = "linux")]
            assert_eq!(os, DesktopOs::Linux);
            #[cfg(target_os = "macos")]
            assert_eq!(os, DesktopOs::MacOS);
            #[cfg(target_os = "windows")]
            assert_eq!(os, DesktopOs::Windows);
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            assert_eq!(
                os,
                DesktopOs::Other,
                "BSD and other Unix-likes map to Other"
            );
        }
        #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
        assert_eq!(DesktopOs::current(), None);
    }

    #[test]
    fn default_supported_os_is_every_desktop_os() {
        // A tool with no opt-in advertises on all desktop OSes: this is the
        // backward-compat guarantee (nothing regresses on Linux).
        let tool = UbiquitousTool;
        assert_eq!(tool.supported_os(), ALL_DESKTOP_OS.to_vec());
        assert_eq!(tool.schema().supported_os, ALL_DESKTOP_OS.to_vec());
        assert!(tool.is_supported(), "ubiquitous tool must run on this host");
    }

    #[test]
    fn linux_only_tool_is_supported_only_on_linux() {
        let tool = LinuxOnlyTool;
        assert_eq!(tool.supported_os(), vec![DesktopOs::Linux]);
        let expect_supported = matches!(DesktopOs::current(), Some(DesktopOs::Linux) | None);
        assert_eq!(tool.is_supported(), expect_supported);
    }

    /// A registered tool supported on no desktop OS a CI runner ever reports
    /// (`Other` = BSD/unknown; Linux/macOS/Windows all map to their own
    /// variant). Lets us exercise the unsupported-on-this-OS execute path
    /// deterministically on Linux, macOS, and Windows CI alike.
    struct NowhereTool;
    #[async_trait]
    impl PentestTool for NowhereTool {
        fn name(&self) -> &str {
            "nowhere"
        }
        fn description(&self) -> &str {
            "supported only on DesktopOs::Other"
        }
        fn supported_os(&self) -> Vec<DesktopOs> {
            vec![DesktopOs::Other]
        }
        async fn execute(&self, _params: Value, _ctx: &ToolContext) -> Result<ToolResult> {
            // Must NOT be reached on a Linux/macOS/Windows host: the registry
            // gate should reject before dispatch. Panics prove the gate ran.
            panic!("execute() must not run for an OS-unsupported tool");
        }
    }

    #[tokio::test]
    async fn execute_rejects_os_unsupported_tool_with_clear_error() {
        // #208: a registered-but-unsupported tool must fail early with a
        // PlatformNotSupported error that names the required + current OS,
        // NOT run its body and NOT return a generic "not found".
        // (Skip on an exotic Other host, where `nowhere` would be supported.)
        if matches!(DesktopOs::current(), Some(DesktopOs::Other)) {
            return;
        }
        let mut registry = ToolRegistry::new();
        registry.register(NowhereTool);

        let err = registry
            .execute("nowhere", Value::Null, &ToolContext::default())
            .await
            .expect_err("OS-unsupported tool must not execute");

        match err {
            crate::error::Error::PlatformNotSupported(msg) => {
                assert!(
                    msg.contains("nowhere") && msg.contains("not supported on this OS"),
                    "message should explain the OS incompatibility, got: {msg}"
                );
            }
            other => panic!("expected PlatformNotSupported, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn execute_unknown_tool_still_reports_not_found() {
        // Guard the discriminator: a genuinely absent tool must remain a
        // ToolNotFound, not get reclassified as an OS problem (#208).
        let registry = ToolRegistry::new();
        let err = registry
            .execute("does_not_exist", Value::Null, &ToolContext::default())
            .await
            .expect_err("unknown tool must error");
        assert!(
            matches!(err, crate::error::Error::ToolNotFound(_)),
            "unknown tool should be ToolNotFound, got {err:?}"
        );
    }

    #[test]
    fn empty_supported_os_is_advertised_nowhere() {
        // #197: an empty supported_os is the "supported nowhere" footgun. The
        // builder warns (and debug_asserts), but the resulting schema must at
        // least be observably unsupported so it can't masquerade as all-OS.
        // Build the schema directly to bypass the debug_assert in `.os()` (which
        // would panic this test in debug builds) while still asserting the
        // is_supported() consequence the guard is protecting against.
        let schema = ToolSchema {
            supported_os: Vec::new(),
            ..ToolSchema::new("empty_os", "no OS")
        };
        assert!(
            !schema.is_supported(),
            "empty supported_os must be supported on no desktop OS"
        );
    }

    #[test]
    fn schema_is_supported_agrees_with_trait_is_supported() {
        // The registry filters on trait `is_supported`; the schema carries the
        // same data. They must agree so the advertised list is coherent.
        for supported in [
            tool_supported(&UbiquitousTool),
            tool_supported(&LinuxOnlyTool),
        ] {
            assert_eq!(supported.0, supported.1);
        }
    }

    fn tool_supported<T: PentestTool>(tool: &T) -> (bool, bool) {
        (tool.is_supported(), tool.schema().is_supported())
    }

    #[test]
    fn supported_os_is_not_serialized_to_the_wire() {
        // to_json_schema is what reaches Strike48. It must not carry the OS
        // axis (the host filter already applied), keeping the wire unchanged.
        let json = LinuxOnlyTool.schema().to_json_schema();
        assert!(
            json.get("supported_os").is_none(),
            "supported_os leaked onto the wire: {json}"
        );
    }

    #[test]
    fn old_schema_without_supported_os_still_deserializes() {
        // A ToolSchema serialized before the field existed must round-trip in
        // and default to every desktop OS.
        let legacy = serde_json::json!({
            "name": "legacy_tool",
            "description": "pre-#183 schema",
            "params": [],
            "supported_platforms": ["Desktop"]
        });
        let schema: ToolSchema = serde_json::from_value(legacy).expect("deserialize legacy");
        assert_eq!(schema.supported_os, ALL_DESKTOP_OS.to_vec());
    }

    #[test]
    fn registry_advertises_only_host_supported_tools() {
        let mut registry = ToolRegistry::new();
        registry.register(UbiquitousTool);
        registry.register(LinuxOnlyTool);

        let names = registry.supported_names();
        assert!(
            names.contains(&"ubiquitous"),
            "ubiquitous tool must always be advertised"
        );

        // On Linux both are advertised; on macOS/Windows the Linux-only tool
        // is filtered out. Assert the exact host-appropriate behavior.
        let linux_only_advertised = names.contains(&"linux_only");
        let expect = matches!(DesktopOs::current(), Some(DesktopOs::Linux) | None);
        assert_eq!(
            linux_only_advertised, expect,
            "linux_only advertised={linux_only_advertised}, expected={expect}"
        );

        // supported_schemas and supported_names must agree in cardinality.
        assert_eq!(registry.supported_schemas().len(), names.len());
    }
}
