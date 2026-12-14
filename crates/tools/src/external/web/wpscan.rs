//! WPScan - WordPress security scanner
//!
//! WPScan is a free, non-commercial black box WordPress security scanner written in Ruby.

use async_trait::async_trait;
use pentest_core::error::{Error, Result};
use pentest_core::provenance::truncate_excerpt;
use pentest_core::tools::{
    execute_timed, ExternalDependency, ParamType, PentestTool, Platform, ToolCategory, ToolContext,
    ToolParam, ToolResult, ToolSchema,
};
use pentest_platform::{get_platform, CommandExec, CommandResult};
use serde_json::{json, Value};
use std::time::Duration;

use crate::external::install::ensure_tool_installed;
use crate::external::runner::{failure_detail, param_str_opt, param_str_or, CommandBuilder};
use crate::util::param_bool;

/// wpscan exit code: the scan finished and found no vulnerability.
const EXIT_OK: i32 = 0;
/// wpscan exit code: the scan finished and the target has a vulnerability.
const EXIT_VULNERABLE: i32 = 5;

/// WPScan WordPress security scanner
pub struct WpscanTool;

#[async_trait]
impl PentestTool for WpscanTool {
    fn name(&self) -> &str {
        "wpscan"
    }

    fn description(&self) -> &str {
        "WordPress security scanner for vulnerabilities, themes, plugins, and user enumeration"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema::new(self.name(), self.description())
            .external_dependency(
                ExternalDependency::new(
                    "wpscan",
                    "wpscan",
                    "WordPress vulnerability scanner (Ruby-based)",
                )
                .category(ToolCategory::Web),
            )
            .param(ToolParam::required(
                "url",
                ParamType::String,
                "Target WordPress URL (e.g., 'https://example.com')",
            ))
            .param(ToolParam::optional(
                "enumerate",
                ParamType::String,
                "Enumerate: 'vp' (vulnerable plugins), 'vt' (themes), 'u' (users), 'ap' (all plugins), 'at' (all themes)",
                json!("vp,vt,u"),
            ))
            .param(ToolParam::optional(
                "api_token",
                ParamType::String,
                "WPScan API token for vulnerability data (optional)",
                json!(""),
            ))
            .param(ToolParam::optional(
                "detection_mode",
                ParamType::String,
                "Detection mode: 'mixed', 'passive', 'aggressive' (default: mixed)",
                json!("mixed"),
            ))
            .param(ToolParam::optional(
                "plugins_detection",
                ParamType::String,
                "Plugin detection mode: 'mixed', 'passive', 'aggressive' (default: passive)",
                json!("passive"),
            ))
            .param(ToolParam::optional(
                "user_agent",
                ParamType::String,
                "Custom User-Agent string",
                json!(""),
            ))
            .param(ToolParam::optional(
                "timeout",
                ParamType::Integer,
                "Timeout in seconds (default: 300)",
                json!(300),
            ))
            .param(ToolParam::optional(
                "random_user_agent",
                ParamType::Boolean,
                "Use random User-Agent (default: false)",
                json!(false),
            ))
            .platforms(vec![Platform::Desktop, Platform::Tui])
    }

    fn supported_platforms(&self) -> Vec<Platform> {
        vec![Platform::Desktop, Platform::Tui]
    }

    async fn execute(&self, params: Value, _ctx: &ToolContext) -> Result<ToolResult> {
        execute_timed(|| async move {
            let platform = get_platform();

            // Ensure wpscan is installed
            ensure_tool_installed(&platform, "wpscan", "wpscan").await?;

            // Extract parameters
            let url = param_str_or(&params, "url", "");
            if url.is_empty() {
                return Err(pentest_core::error::Error::InvalidParams(
                    "url parameter is required".into(),
                ));
            }

            let enumerate = param_str_or(&params, "enumerate", "vp,vt,u");
            let api_token = param_str_opt(&params, "api_token");
            let detection_mode = param_str_or(&params, "detection_mode", "mixed");
            let plugins_detection = param_str_or(&params, "plugins_detection", "passive");
            let user_agent = param_str_opt(&params, "user_agent");
            let timeout_secs = crate::util::param_u64(&params, "timeout", 300);
            let random_ua = param_bool(&params, "random_user_agent", false);

            // Build wpscan command
            let mut builder = CommandBuilder::new()
                .arg("--url", &url)
                .arg("--enumerate", &enumerate)
                .arg("--detection-mode", &detection_mode)
                .arg("--plugins-detection", &plugins_detection)
                .flag("--format")
                .positional("json"); // JSON output

            if let Some(token) = api_token {
                if !token.is_empty() {
                    builder = builder.arg("--api-token", &token);
                }
            }

            if random_ua {
                builder = builder.flag("--random-user-agent");
            } else if let Some(ua) = user_agent {
                if !ua.is_empty() {
                    builder = builder.arg("--user-agent", &ua);
                }
            }

            let args = builder.build();
            let args_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

            // Execute wpscan
            let result = platform
                .execute_command("wpscan", &args_refs, Duration::from_secs(timeout_secs))
                .await?;

            interpret_wpscan_result(&result, &url, timeout_secs)
        })
        .await
    }
}

/// Turn a wpscan run (finished or cut off by the tool's `timeout`) into a tool
/// result. wpscan prints its JSON report in one piece at the end, so a run that
/// was cut off has no findings to keep and is always a failure.
fn interpret_wpscan_result(result: &CommandResult, url: &str, timeout_secs: u64) -> Result<Value> {
    if result.timed_out {
        return Err(Error::ToolExecution(format!(
            "wpscan timed out after {timeout_secs}s on {url}; the scan did not finish, so this is \
             not a clean result. Raise `timeout` or narrow `enumerate`. wpscan said: {}",
            truncate_excerpt(&failure_detail(&result.stdout, &result.stderr))
        )));
    }
    interpret_wpscan_run(result.exit_code, &result.stdout, &result.stderr, url)
}

/// Turn a finished wpscan process into a tool result.
///
/// With `--format json` wpscan prints everything to stdout, an abort included,
/// so stderr does not tell a failed run from a finished one. Only exit 0 and
/// exit 5 (the target is vulnerable) mean that the scan finished.
fn interpret_wpscan_run(exit_code: i32, stdout: &str, stderr: &str, url: &str) -> Result<Value> {
    let report = serde_json::from_str::<Value>(stdout);

    if let Some(reason) = report.as_ref().ok().and_then(|r| r.get("scan_aborted")) {
        let reason = reason
            .as_str()
            .map_or_else(|| reason.to_string(), String::from);
        return Err(Error::ToolExecution(format!(
            "wpscan aborted the scan of {url} (exit {exit_code}): {}",
            truncate_excerpt(&reason)
        )));
    }

    if !matches!(exit_code, EXIT_OK | EXIT_VULNERABLE) {
        return Err(Error::ToolExecution(format!(
            "wpscan failed (exit {exit_code}): {}",
            truncate_excerpt(&failure_detail(stdout, stderr))
        )));
    }

    match report {
        Ok(report) => Ok(summarize_wpscan_report(&report, url)),
        Err(e) => Err(Error::ToolExecution(format!(
            "wpscan exited {exit_code} without a readable JSON report ({e}): {}",
            truncate_excerpt(&failure_detail(stdout, stderr))
        ))),
    }
}

/// Summarize the JSON report of a finished scan.
fn summarize_wpscan_report(scan_result: &Value, url: &str) -> Value {
    let mut vulnerabilities = Vec::new();
    let mut plugins = Vec::new();
    let mut themes = Vec::new();
    let mut users = Vec::new();

    // Extract plugins with vulnerabilities
    if let Some(plugins_obj) = scan_result.get("plugins").and_then(|v| v.as_object()) {
        for (plugin_name, plugin_data) in plugins_obj {
            let mut plugin_info = json!({
                "name": plugin_name,
                "version": plugin_data.get("version").and_then(|v| v.get("number")).and_then(|v| v.as_str()).unwrap_or("unknown"),
            });

            if let Some(vulns) = plugin_data
                .get("vulnerabilities")
                .and_then(|v| v.as_array())
            {
                plugin_info["vulnerabilities"] = json!(vulns);
                if !vulns.is_empty() {
                    vulnerabilities.extend_from_slice(vulns);
                }
            }

            plugins.push(plugin_info);
        }
    }

    // Extract themes with vulnerabilities
    if let Some(themes_obj) = scan_result.get("themes").and_then(|v| v.as_object()) {
        for (theme_name, theme_data) in themes_obj {
            let mut theme_info = json!({
                "name": theme_name,
                "version": theme_data.get("version").and_then(|v| v.get("number")).and_then(|v| v.as_str()).unwrap_or("unknown"),
            });

            if let Some(vulns) = theme_data.get("vulnerabilities").and_then(|v| v.as_array()) {
                theme_info["vulnerabilities"] = json!(vulns);
                if !vulns.is_empty() {
                    vulnerabilities.extend_from_slice(vulns);
                }
            }

            themes.push(theme_info);
        }
    }

    // Extract users
    if let Some(users_obj) = scan_result.get("users").and_then(|v| v.as_object()) {
        for (user_id, user_data) in users_obj {
            users.push(json!({
                "id": user_id,
                "username": user_data.get("username").and_then(|v| v.as_str()).unwrap_or(""),
                "found_by": user_data.get("found_by").and_then(|v| v.as_str()).unwrap_or(""),
            }));
        }
    }

    let vuln_count = vulnerabilities.len();
    let summary = format!(
        "Found {} vulnerabilities, {} plugins, {} themes, {} users",
        vuln_count,
        plugins.len(),
        themes.len(),
        users.len()
    );

    json!({
        "url": url,
        "vulnerabilities": vulnerabilities,
        "plugins": plugins,
        "themes": themes,
        "users": users,
        "wordpress_version": scan_result.get("version").and_then(|v| v.get("number")).and_then(|v| v.as_str()).unwrap_or("unknown"),
        "summary": summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "http://10.0.0.5";
    const ABORTED: &str = r#"{"scan_aborted":"The target is down","target_url":"http://10.0.0.5"}"#;
    const CLEAN: &str = r#"{"version":{"number":"6.8"},"plugins":{},"themes":{},"users":{}}"#;
    const VULNERABLE: &str = r#"{"version":{"number":"6.8"},"plugins":{"forms":{"version":{"number":"1.2"},"vulnerabilities":[{"title":"Forms < 1.3 - SQLi"}]}}}"#;

    fn error_of(result: Result<Value>) -> String {
        match result {
            Ok(value) => panic!("expected a tool error, got {value}"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn aborted_scan_is_an_error_with_the_reason() {
        for exit_code in [0, 1, 2, 3, 4, 5] {
            let msg = error_of(interpret_wpscan_run(exit_code, ABORTED, "", URL));
            assert!(msg.contains("aborted"), "exit {exit_code}: {msg}");
            assert!(
                msg.contains("The target is down"),
                "exit {exit_code}: {msg}"
            );
        }
    }

    #[test]
    fn failed_exit_is_an_error_even_with_empty_stderr() {
        for exit_code in [-1, 1, 2, 3, 4] {
            let msg = error_of(interpret_wpscan_run(exit_code, "bad option", "", URL));
            assert!(msg.contains(&format!("exit {exit_code}")), "{msg}");
            assert!(msg.contains("bad option"), "{msg}");
            error_of(interpret_wpscan_run(exit_code, CLEAN, "", URL));
        }
    }

    #[test]
    fn vulnerable_exit_keeps_findings_even_with_stderr_noise() {
        for stderr in ["", "warning: already initialized constant"] {
            let value = interpret_wpscan_run(5, VULNERABLE, stderr, URL).unwrap();
            assert_eq!(value["vulnerabilities"][0]["title"], "Forms < 1.3 - SQLi");
            assert_eq!(value["plugins"][0]["name"], "forms");
            assert_eq!(value["plugins"][0]["version"], "1.2");
            assert_eq!(
                value["summary"],
                "Found 1 vulnerabilities, 1 plugins, 0 themes, 0 users"
            );
        }
    }

    #[test]
    fn finished_scan_without_findings_stays_clean() {
        let value = interpret_wpscan_run(0, CLEAN, "", URL).unwrap();
        assert_eq!(value["url"], URL);
        assert_eq!(value["wordpress_version"], "6.8");
        assert_eq!(value["vulnerabilities"], json!([]));
        assert!(value.get("error").is_none(), "{value}");
    }

    #[test]
    fn finished_exit_without_json_is_an_error() {
        for (exit_code, stdout) in [(0, ""), (0, "not json"), (5, "not json")] {
            let msg = error_of(interpret_wpscan_run(exit_code, stdout, "", URL));
            assert!(msg.contains("without a readable JSON report"), "{msg}");
        }
    }

    #[test]
    fn timed_out_scan_is_an_error_not_a_clean_result() {
        for stdout in ["", CLEAN] {
            let run = CommandResult::timeout(stdout.to_string(), String::new(), 300_000);
            let msg = error_of(interpret_wpscan_result(&run, URL, 300));
            assert!(msg.contains("timed out after 300s"), "{msg}");
        }
    }
}
