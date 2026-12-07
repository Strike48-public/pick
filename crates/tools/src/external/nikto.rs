//! Nikto - Web server vulnerability scanner
//!
//! Nikto is a comprehensive web server scanner that tests for dangerous files,
//! outdated server software, and server configuration issues.

use async_trait::async_trait;
use pentest_core::error::Result;
use pentest_core::timeout::ToolTimeouts;
use pentest_core::tools::{
    execute_timed, ParamType, PentestTool, Platform, ToolContext, ToolParam, ToolResult, ToolSchema,
};
use pentest_core::url_validation::{target_validation_mode, validate_url};
use pentest_platform::{get_platform, CommandExec, CommandResult};
use serde_json::{json, Value};
use std::time::Duration;

use super::install::ensure_tool_installed;
use super::runner::{param_str_opt, param_str_or, CommandBuilder};
use crate::util::param_u64;

/// Nikto web server vulnerability scanner
pub struct NiktoTool;

#[async_trait]
impl PentestTool for NiktoTool {
    fn name(&self) -> &str {
        "nikto"
    }

    fn description(&self) -> &str {
        "Comprehensive web server vulnerability scanner that tests for 6700+ dangerous files and configurations"
    }

    fn schema(&self) -> ToolSchema {
        use pentest_core::tools::{ExternalDependency, ToolCategory};

        ToolSchema::new(self.name(), self.description())
            .external_dependency(
                ExternalDependency::new("nikto", "nikto", "Web server vulnerability scanner")
                    .category(ToolCategory::Web),
            )
            .param(ToolParam::required(
                "target",
                ParamType::String,
                "Target URL (e.g., 'http://example.com' or 'https://example.com:8443')",
            ))
            .param(ToolParam::optional(
                "port",
                ParamType::Integer,
                "Port to scan (default: 80 for http, 443 for https)",
                json!(0),
            ))
            .param(ToolParam::optional(
                "ssl",
                ParamType::Boolean,
                "Force SSL mode (default: auto-detect from URL)",
                json!(false),
            ))
            .param(ToolParam::optional(
                "tuning",
                ParamType::String,
                "Scan tuning: '1' (interesting files), '2' (misconfig), '3' (info disclosure), etc.",
                json!(""),
            ))
            .param(ToolParam::optional(
                "timeout",
                ParamType::Integer,
                "Timeout in seconds (default: 1800, range: 30-7200)",
                json!(1800),
            ))
            .platforms(vec![Platform::Desktop, Platform::Tui])
    }

    fn supported_platforms(&self) -> Vec<Platform> {
        vec![Platform::Desktop, Platform::Tui]
    }

    async fn execute(&self, params: Value, _ctx: &ToolContext) -> Result<ToolResult> {
        execute_timed(|| async move {
            let platform = get_platform();

            // Ensure nikto is installed
            ensure_tool_installed(&platform, "nikto", "nikto").await?;

            // Extract parameters
            let target = param_str_or(&params, "target", "");
            if target.is_empty() {
                return Err(pentest_core::error::Error::InvalidParams(
                    "target parameter is required".into(),
                ));
            }

            // Validate URL to prevent SSRF and command injection. The mode
            // honors PENTEST_ALLOW_PRIVATE_IPS so private-network engagements can
            // scan RFC-1918 targets; defaults to Production (private IPs blocked).
            let target = validate_url(&target, target_validation_mode(), None)?;

            let port = param_u64(&params, "port", 0);
            let ssl = crate::util::param_bool(&params, "ssl", false);

            // Get timeout with intelligent defaults and bounds checking
            let timeouts = ToolTimeouts::default();
            let default_timeout = timeouts.get_by_tool_name("nikto");
            let user_timeout =
                Duration::from_secs(param_u64(&params, "timeout", default_timeout.as_secs()));
            let timeout = pentest_core::timeout::clamp_timeout(
                user_timeout,
                pentest_core::timeout::categorize_tool("nikto"),
            );

            // Parse URL to extract host
            let host = if let Some(stripped) = target.strip_prefix("http://") {
                stripped.split('/').next().unwrap_or(stripped)
            } else if let Some(stripped) = target.strip_prefix("https://") {
                stripped.split('/').next().unwrap_or(stripped)
            } else {
                target.as_str()
            };

            // Build nikto command
            let mut builder = CommandBuilder::new()
                .arg("-h", host)
                .arg("-Format", "json")
                .arg("-output", "/tmp/nikto-output.json");

            // Port specification
            if port > 0 {
                builder = builder.arg("-p", &port.to_string());
            }

            // SSL mode
            if ssl || target.starts_with("https://") {
                builder = builder.flag("-ssl");
            }

            // Tuning options
            if let Some(tuning) = param_str_opt(&params, "tuning") {
                if !tuning.is_empty() {
                    builder = builder.arg("-Tuning", &tuning);
                }
            }

            // Disable interactive prompts
            builder = builder.flag("-ask").positional("no");

            let args = builder.build();
            let args_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

            // Execute nikto with configured timeout
            let result = platform
                .execute_command("nikto", &args_refs, timeout)
                .await?;

            interpret_nikto_result(&result, &target, timeout)
        })
        .await
    }
}

/// Turn a nikto run into a tool result.
///
/// A run cut off by the time limit is a failure even when nikto printed
/// something first (its banner, a few findings): the scan did not finish, so
/// it must not read as "Found N vulnerabilities". The output printed before
/// the limit goes into the error so it is not lost. A finished run fails only
/// when it printed nothing but an error: nikto may exit non-zero on success.
fn interpret_nikto_result(result: &CommandResult, target: &str, limit: Duration) -> Result<Value> {
    if result.timed_out {
        return Err(pentest_core::error::Error::ToolExecution(format!(
            "nikto timed out after {}s; the scan of {target} did not finish. {}",
            limit.as_secs(),
            crate::util::partial_output_note(&result.stdout)
        )));
    }
    if result.stdout.is_empty() && !result.stderr.is_empty() {
        return Err(pentest_core::error::Error::ToolExecution(format!(
            "nikto failed: {}",
            result.stderr
        )));
    }

    // Parse Nikto output (JSON or plain text)
    parse_nikto_output(&result.stdout, target)
}

/// Parse Nikto output
fn parse_nikto_output(stdout: &str, target: &str) -> Result<Value> {
    let mut vulnerabilities = Vec::new();
    let mut info_items = Vec::new();

    // Try JSON parsing first
    if let Ok(json_data) = serde_json::from_str::<Value>(stdout) {
        // Nikto JSON format parsing
        if let Some(vulns) = json_data.get("vulnerabilities").and_then(|v| v.as_array()) {
            for vuln in vulns {
                vulnerabilities.push(json!({
                    "id": vuln.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                    "description": vuln.get("msg").and_then(|v| v.as_str()).unwrap_or(""),
                    "uri": vuln.get("uri").and_then(|v| v.as_str()).unwrap_or(""),
                    "method": vuln.get("method").and_then(|v| v.as_str()).unwrap_or("GET"),
                }));
            }
        }
    } else {
        // Plain text parsing
        for line in stdout.lines() {
            let line = line.trim();
            if line.starts_with('+') && !line.starts_with("+ Target") {
                // Vulnerability or info line
                if line.contains("OSVDB") || line.contains("CVE") {
                    vulnerabilities.push(json!({
                        "description": line.trim_start_matches('+').trim(),
                    }));
                } else {
                    info_items.push(json!({
                        "description": line.trim_start_matches('+').trim(),
                    }));
                }
            }
        }
    }

    Ok(json!({
        "target": target,
        "vulnerabilities": vulnerabilities,
        "info": info_items,
        "vulnerability_count": vulnerabilities.len(),
        "info_count": info_items.len(),
        "summary": format!("Found {} vulnerabilities and {} info items", vulnerabilities.len(), info_items.len()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = "http://10.0.0.5";
    const BANNER: &str = "- Nikto v2.5.0\n+ Target IP: 10.0.0.5\n+ Server: Apache/2.4.1\n";

    #[test]
    fn a_timed_out_run_is_a_failure_even_with_output() {
        let result = CommandResult::timeout(BANNER.into(), "Command timed out".into(), 30_000);
        let err = interpret_nikto_result(&result, TARGET, Duration::from_secs(30))
            .unwrap_err()
            .to_string();
        assert!(err.contains("nikto timed out after 30s"), "{err}");
        assert!(err.contains("did not finish"), "{err}");
        assert!(err.contains("Server: Apache/2.4.1"), "{err}");
    }

    #[test]
    fn a_finished_run_parses_its_output() {
        let result = CommandResult::success(BANNER.into(), String::new(), 1, 9_000);
        let v = interpret_nikto_result(&result, TARGET, Duration::from_secs(30)).unwrap();
        assert_eq!(v["info_count"], 1);
    }

    #[test]
    fn a_finished_run_with_only_an_error_is_a_failure() {
        let result = CommandResult::success(String::new(), "boom".into(), 1, 10);
        let err = interpret_nikto_result(&result, TARGET, Duration::from_secs(30))
            .unwrap_err()
            .to_string();
        assert!(err.contains("nikto failed: boom"), "{err}");
    }

    /// The case from the review of https://github.com/Strike48-public/pick/pull/664:
    /// a `nikto` that prints its banner and then hangs past the limit. Run
    /// through the platform's real executor, it must come back as a failure,
    /// not "Found 0 vulnerabilities and 1 info items".
    #[cfg(unix)]
    #[tokio::test]
    async fn a_nikto_that_prints_then_hangs_is_a_failure() {
        // Stand-in for nikto: print, then hang past the limit.
        let script = "printf '+ Server: fake-nikto\\n'; exec sleep 30";
        pentest_platform::set_use_sandbox(false);
        let limit = Duration::from_millis(700);
        let result = get_platform()
            .execute_command("sh", &["-c", script], limit)
            .await
            .expect("a timeout is a result, not an error");
        assert!(result.timed_out, "{result:?}");
        assert!(result.stdout.contains("fake-nikto"), "{result:?}");
        let err = interpret_nikto_result(&result, TARGET, limit)
            .unwrap_err()
            .to_string();
        assert!(err.contains("did not finish"), "{err}");
    }
}
