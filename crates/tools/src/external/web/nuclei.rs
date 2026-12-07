//! Nuclei - Fast and customizable vulnerability scanner
//!
//! Nuclei is used to send requests across targets based on a template, leading to
//! zero false positives and providing fast scanning on a large number of hosts.

use async_trait::async_trait;
use pentest_core::error::Result;
use pentest_core::tools::{
    execute_timed, ExternalDependency, ParamType, PentestTool, Platform, ToolCategory, ToolContext,
    ToolParam, ToolResult, ToolSchema,
};
use pentest_platform::{get_platform, CommandExec, CommandResult};
use serde_json::{json, Value};
use std::time::Duration;

use crate::external::install::ensure_tool_installed;
use crate::external::runner::{param_str_opt, param_str_or, CommandBuilder};
use crate::util::param_bool;

/// Nuclei vulnerability scanner
pub struct NucleiTool;

#[async_trait]
impl PentestTool for NucleiTool {
    fn name(&self) -> &str {
        "nuclei"
    }

    fn description(&self) -> &str {
        "Fast template-based vulnerability scanner with 1000+ community templates"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema::new(self.name(), self.description())
            .external_dependency(
                ExternalDependency::new(
                    "nuclei",
                    "nuclei",
                    "Template-based vulnerability scanner (Go binary + ~500MB templates on first run)",
                )
                .category(ToolCategory::Web),
            )
            .param(ToolParam::required(
                "target",
                ParamType::String,
                "Target URL or host (e.g., 'https://example.com' or '192.168.1.1')",
            ))
            .param(ToolParam::optional(
                "templates",
                ParamType::String,
                "Template or template directory path (default: all templates)",
                json!(""),
            ))
            .param(ToolParam::optional(
                "severity",
                ParamType::String,
                "Filter by severity: info, low, medium, high, critical (comma-separated)",
                json!(""),
            ))
            .param(ToolParam::optional(
                "tags",
                ParamType::String,
                "Filter by tags (e.g., 'cve,xss,sqli')",
                json!(""),
            ))
            .param(ToolParam::optional(
                "exclude_tags",
                ParamType::String,
                "Exclude templates with tags",
                json!(""),
            ))
            .param(ToolParam::optional(
                "rate_limit",
                ParamType::Integer,
                "Maximum requests per second (default: 150)",
                json!(150),
            ))
            .param(ToolParam::optional(
                "concurrency",
                ParamType::Integer,
                "Maximum parallel templates (default: 25)",
                json!(25),
            ))
            .param(ToolParam::optional(
                "timeout",
                ParamType::Integer,
                "Timeout in seconds (default: 300)",
                json!(300),
            ))
            .param(ToolParam::optional(
                "silent",
                ParamType::Boolean,
                "Display only results (default: true)",
                json!(true),
            ))
            .platforms(vec![Platform::Desktop, Platform::Tui])
    }

    fn supported_platforms(&self) -> Vec<Platform> {
        vec![Platform::Desktop, Platform::Tui]
    }

    async fn execute(&self, params: Value, _ctx: &ToolContext) -> Result<ToolResult> {
        execute_timed(|| async move {
            let platform = get_platform();

            // Ensure nuclei is installed
            ensure_tool_installed(&platform, "nuclei", "nuclei").await?;

            // Extract parameters
            let target = param_str_or(&params, "target", "");
            if target.is_empty() {
                return Err(pentest_core::error::Error::InvalidParams(
                    "target parameter is required".into(),
                ));
            }

            let timeout_secs = crate::util::param_u64(&params, "timeout", 300);
            let args = build_nuclei_args(&params, &target);
            let args_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

            // Execute nuclei
            let result = platform
                .execute_command("nuclei", &args_refs, Duration::from_secs(timeout_secs))
                .await?;

            interpret_nuclei_result(&result, &target, timeout_secs)
        })
        .await
    }
}

/// Build the nuclei argument list.
///
/// Output uses `-jsonl` (one JSON object per line). Nuclei v3 removed the old
/// `-json` flag; passing it makes nuclei print `flag provided but not
/// defined: -json` and exit before any template is loaded. `-nc` keeps ANSI
/// colour codes out of stderr so failure messages stay readable. `-or` drops
/// the full HTTP request/response pair from each JSONL record (about 65 KB
/// per HTTP finding), which keeps the raw `stdout` in the result small. The update
/// check is left enabled on purpose: on a fresh install it is what downloads
/// the community templates (the image does not ship them).
fn build_nuclei_args(params: &Value, target: &str) -> Vec<String> {
    let templates = param_str_opt(params, "templates");
    let severity = param_str_opt(params, "severity");
    let tags = param_str_opt(params, "tags");
    let exclude_tags = param_str_opt(params, "exclude_tags");
    let rate_limit = crate::util::param_u64(params, "rate_limit", 150);
    let concurrency = crate::util::param_u64(params, "concurrency", 25);
    let silent = param_bool(params, "silent", true);

    let mut builder = CommandBuilder::new()
        .arg("-u", target)
        .arg("-rate-limit", &rate_limit.to_string())
        .arg("-c", &concurrency.to_string())
        .flag("-jsonl")
        .flag("-nc")
        .flag("-or");

    if silent {
        builder = builder.flag("-silent");
    }

    let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());

    if let Some(templates_path) = non_empty(templates) {
        builder = builder.arg("-t", &templates_path);
    }
    if let Some(severity_str) = non_empty(severity) {
        builder = builder.arg("-severity", &severity_str);
    }
    if let Some(tags_str) = non_empty(tags) {
        builder = builder.arg("-tags", &tags_str);
    }
    if let Some(exclude_str) = non_empty(exclude_tags) {
        builder = builder.arg("-exclude-tags", &exclude_str);
    }

    builder.build()
}

/// Turn a nuclei run (finished or cut off by the tool's `timeout`) into a
/// tool result. This is the one place that decides on `timed_out`: a timed-out
/// run keeps the findings it printed as a partial result, never a clean one.
fn interpret_nuclei_result(
    result: &CommandResult,
    target: &str,
    timeout_secs: u64,
) -> Result<Value> {
    if result.timed_out {
        return interpret_timed_out_nuclei_run(
            &result.stdout,
            &result.stderr,
            target,
            timeout_secs,
        );
    }
    interpret_nuclei_run(result.exit_code, &result.stdout, &result.stderr, target)
}

/// Turn a finished nuclei process into a tool result.
///
/// A run only counts as "scanned, nothing found" when nuclei exited 0 and
/// printed nothing but JSONL. Any non-zero exit (bad flag, no templates,
/// fatal error) is a tool failure, whatever stream the message went to:
/// nuclei's flag parser writes to stdout, its fatal errors to stderr.
fn interpret_nuclei_run(exit_code: i32, stdout: &str, stderr: &str, target: &str) -> Result<Value> {
    if exit_code != 0 {
        let detail = failure_detail(stdout, stderr);
        if detail.contains("no templates provided") {
            return Err(pentest_core::error::Error::ToolExecution(format!(
                "nuclei did not scan {target}: no nuclei templates are available for this \
                 selection (templates not installed, or the -t/-tags filter matched none). \
                 Run `nuclei -update-templates` on the connector host. nuclei said: {detail}"
            )));
        }
        return Err(pentest_core::error::Error::ToolExecution(format!(
            "nuclei failed (exit {exit_code}): {detail}"
        )));
    }

    // Exit 0 but stdout carries non-JSONL text and no finding: nuclei did not
    // produce scan output, so do not report a clean "no vulnerabilities".
    let stray: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('{'))
        .collect();
    let result = parse_nuclei_output(stdout, target)?;
    if result["count"] == 0 && !stray.is_empty() {
        return Err(pentest_core::error::Error::ToolExecution(format!(
            "nuclei produced no JSONL output: {}",
            stray.join(" | ")
        )));
    }
    Ok(result)
}

/// Turn a nuclei run cut off by the tool's own `timeout` into a tool result.
///
/// Nuclei prints each finding as one JSONL line as soon as it matches, so the
/// findings printed before the limit are real. They are returned as a partial
/// result (`timed_out: true`, `partial: true`, the summary saying the scan did
/// not finish) instead of being dropped. A run that printed no finding before
/// the limit is a failure: it is not a clean "no vulnerabilities".
fn interpret_timed_out_nuclei_run(
    stdout: &str,
    stderr: &str,
    target: &str,
    timeout_secs: u64,
) -> Result<Value> {
    let mut result = parse_nuclei_output(stdout, target)?;
    if result["count"] == 0 {
        return Err(pentest_core::error::Error::ToolExecution(format!(
            "nuclei timed out after {timeout_secs}s before reporting any finding on {target}; \
             the scan did not finish, so this is not a clean result. Raise `timeout` or \
             narrow the selection (templates, tags, severity). nuclei said: {}",
            failure_detail("", stderr)
        )));
    }
    let summary = format!(
        "Timed out after {timeout_secs}s; the scan did not finish. Partial results: {}",
        result["summary"].as_str().unwrap_or_default()
    );
    result["summary"] = json!(summary);
    result["timed_out"] = json!(true);
    result["partial"] = json!(true);
    Ok(result)
}

/// Best human-readable reason from a failed nuclei run.
fn failure_detail(stdout: &str, stderr: &str) -> String {
    let parts: Vec<&str> = [stderr.trim(), stdout.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        "no output".to_string()
    } else {
        parts.join(" | ")
    }
}

/// Parse nuclei JSON output (one JSON object per line).
///
/// The result keeps nuclei's native JSONL as `stdout` next to the summary, so
/// consumers that parse native nuclei records (StrikeKit's findings ingest) get
/// the scanner's own output instead of only this summary.
fn parse_nuclei_output(stdout: &str, target: &str) -> Result<Value> {
    let mut vulnerabilities = Vec::new();

    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }

        // Parse each JSON line
        if let Ok(finding) = serde_json::from_str::<Value>(line) {
            vulnerabilities.push(json!({
                "template_id": finding.get("template-id").and_then(|v| v.as_str()).unwrap_or(""),
                "name": finding.get("info").and_then(|i| i.get("name")).and_then(|v| v.as_str()).unwrap_or(""),
                "severity": finding.get("info").and_then(|i| i.get("severity")).and_then(|v| v.as_str()).unwrap_or(""),
                "type": finding.get("type").and_then(|v| v.as_str()).unwrap_or(""),
                "matched_at": finding.get("matched-at").and_then(|v| v.as_str()).unwrap_or(""),
                "extracted_results": finding.get("extracted-results"),
                "curl_command": finding.get("curl-command").and_then(|v| v.as_str()).unwrap_or(""),
            }));
        }
    }

    let count = vulnerabilities.len();
    let summary = if count > 0 {
        let critical = vulnerabilities
            .iter()
            .filter(|v| v["severity"] == "critical")
            .count();
        let high = vulnerabilities
            .iter()
            .filter(|v| v["severity"] == "high")
            .count();
        let medium = vulnerabilities
            .iter()
            .filter(|v| v["severity"] == "medium")
            .count();
        let low = vulnerabilities
            .iter()
            .filter(|v| v["severity"] == "low")
            .count();

        format!(
            "Found {} vulnerabilities: {} critical, {} high, {} medium, {} low",
            count, critical, high, medium, low
        )
    } else {
        "No vulnerabilities found".to_string()
    };

    Ok(json!({
        "target": target,
        "vulnerabilities": vulnerabilities,
        "count": count,
        "summary": summary,
        "stdout": stdout,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = "http://10.0.0.5:3000";

    /// Trimmed copy of a real nuclei v3.11.1 `-jsonl` line (grafana-detect).
    const GRAFANA_LINE: &str = r#"{"template":"http/exposed-panels/grafana-detect.yaml","template-id":"grafana-detect","info":{"name":"Grafana Login Panel - Detect","severity":"info","tags":["panel","grafana"]},"type":"http","host":"10.0.0.5","port":"3000","url":"http://10.0.0.5:3000","matched-at":"http://10.0.0.5:3000/login","extracted-results":["12.1.0"],"curl-command":"curl -X 'GET' 'http://10.0.0.5:3000/login'"}"#;

    fn args_for(params: Value) -> Vec<String> {
        build_nuclei_args(&params, TARGET)
    }

    fn value_after<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .map(String::as_str)
    }

    #[test]
    fn args_use_jsonl_not_removed_json_flag() {
        let args = args_for(json!({}));
        assert!(args.iter().any(|a| a == "-jsonl"), "{args:?}");
        assert!(!args.iter().any(|a| a == "-json"), "{args:?}");
        assert!(args.iter().any(|a| a == "-nc"), "{args:?}");
        assert!(args.iter().any(|a| a == "-or"), "{args:?}");
    }

    #[test]
    fn args_keep_template_auto_install_enabled() {
        // -duc would stop nuclei from installing templates on a fresh host.
        let args = args_for(json!({}));
        assert!(!args.iter().any(|a| a == "-duc"), "{args:?}");
    }

    #[test]
    fn args_defaults() {
        let args = args_for(json!({}));
        assert_eq!(value_after(&args, "-u"), Some(TARGET));
        assert_eq!(value_after(&args, "-rate-limit"), Some("150"));
        assert_eq!(value_after(&args, "-c"), Some("25"));
        assert!(args.iter().any(|a| a == "-silent"));
        for flag in ["-t", "-severity", "-tags", "-exclude-tags"] {
            assert!(!args.iter().any(|a| a == flag), "{flag} in {args:?}");
        }
    }

    #[test]
    fn args_selection_filters() {
        let args = args_for(json!({
            "templates": "http/exposed-panels/grafana-detect.yaml",
            "severity": "high,critical",
            "tags": "tech",
            "exclude_tags": "dos",
            "rate_limit": 10,
            "concurrency": 5,
            "silent": false,
        }));
        assert_eq!(
            value_after(&args, "-t"),
            Some("http/exposed-panels/grafana-detect.yaml")
        );
        assert_eq!(value_after(&args, "-severity"), Some("high,critical"));
        assert_eq!(value_after(&args, "-tags"), Some("tech"));
        assert_eq!(value_after(&args, "-exclude-tags"), Some("dos"));
        assert_eq!(value_after(&args, "-rate-limit"), Some("10"));
        assert_eq!(value_after(&args, "-c"), Some("5"));
        assert!(!args.iter().any(|a| a == "-silent"));
    }

    #[test]
    fn args_skip_blank_filters() {
        let args = args_for(json!({"templates": "  ", "tags": ""}));
        assert!(!args.iter().any(|a| a == "-t" || a == "-tags"), "{args:?}");
    }

    #[test]
    fn successful_run_parses_findings() {
        let stdout = format!("{GRAFANA_LINE}\n");
        let v = interpret_nuclei_run(0, &stdout, "", TARGET).unwrap();
        assert_eq!(v["count"], 1);
        let f = &v["vulnerabilities"][0];
        assert_eq!(f["template_id"], "grafana-detect");
        assert_eq!(f["name"], "Grafana Login Panel - Detect");
        assert_eq!(f["severity"], "info");
        assert_eq!(f["type"], "http");
        assert_eq!(f["matched_at"], "http://10.0.0.5:3000/login");
        assert_eq!(f["extracted_results"], json!(["12.1.0"]));
        // Native JSONL is passed through for downstream parsers.
        assert_eq!(v["stdout"], json!(stdout));
    }

    #[test]
    fn empty_successful_run_is_no_vulnerabilities() {
        let v = interpret_nuclei_run(0, "", "", TARGET).unwrap();
        assert_eq!(v["count"], 0);
        assert_eq!(v["summary"], "No vulnerabilities found");
        assert_eq!(v["target"], TARGET);
        assert_eq!(v["stdout"], "");
    }

    #[test]
    fn unknown_flag_on_stdout_with_empty_stderr_is_a_failure() {
        // Exact nuclei v3 behaviour for the removed -json flag: exit 2, the
        // message on stdout, nothing on stderr. This used to be reported as
        // "No vulnerabilities found".
        let err = interpret_nuclei_run(2, "flag provided but not defined: -json\n", "", TARGET)
            .unwrap_err()
            .to_string();
        assert!(err.contains("exit 2"), "{err}");
        assert!(err.contains("flag provided but not defined"), "{err}");
    }

    #[test]
    fn missing_templates_is_reported_clearly() {
        let err = interpret_nuclei_run(
            1,
            "",
            "[FTL] Could not run nuclei: no templates provided for scan\n",
            TARGET,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("no nuclei templates are available"), "{err}");
        assert!(err.contains("nuclei -update-templates"), "{err}");
    }

    #[test]
    fn nonzero_exit_without_output_is_a_failure() {
        let err = interpret_nuclei_run(1, "", "", TARGET)
            .unwrap_err()
            .to_string();
        assert!(err.contains("exit 1"), "{err}");
        assert!(err.contains("no output"), "{err}");
    }

    #[test]
    fn exit_zero_with_only_non_jsonl_text_is_a_failure() {
        let err = interpret_nuclei_run(0, "something unexpected\n", "", TARGET)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no JSONL output"), "{err}");
    }

    #[test]
    fn exit_zero_findings_tolerate_stray_lines() {
        let stdout = format!("[INF] banner\n{GRAFANA_LINE}\n");
        let v = interpret_nuclei_run(0, &stdout, "", TARGET).unwrap();
        assert_eq!(v["count"], 1);
    }

    /// The result the platform returns for a run cut off by the time limit.
    fn timed_out(stdout: &str) -> CommandResult {
        CommandResult::timeout(stdout.to_string(), "Command timed out".into(), 240_000)
    }

    #[test]
    fn timed_out_run_keeps_the_findings_printed_before_the_limit() {
        let stdout = format!("{GRAFANA_LINE}\n");
        let v = interpret_nuclei_result(&timed_out(&stdout), TARGET, 240).unwrap();
        assert_eq!(v["count"], 1);
        assert_eq!(v["timed_out"], true);
        assert_eq!(v["partial"], true);
        assert_eq!(v["vulnerabilities"][0]["template_id"], "grafana-detect");
        assert_eq!(v["stdout"], json!(stdout));
        let summary = v["summary"].as_str().unwrap();
        assert!(summary.starts_with("Timed out after 240s"), "{summary}");
        assert!(summary.contains("Found 1 vulnerabilities"), "{summary}");
    }

    #[test]
    fn finished_result_is_not_reported_as_partial() {
        let stdout = format!("{GRAFANA_LINE}\n");
        let finished = CommandResult::success(stdout, String::new(), 0, 1_000);
        let v = interpret_nuclei_result(&finished, TARGET, 240).unwrap();
        assert_eq!(v["count"], 1);
        assert!(v.get("partial").is_none(), "{v}");
        assert!(v.get("timed_out").is_none(), "{v}");
    }

    #[test]
    fn timed_out_run_without_findings_is_a_failure_not_a_clean_result() {
        let err = interpret_nuclei_result(&timed_out(""), TARGET, 60)
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out after 60s"), "{err}");
        assert!(err.contains("not a clean result"), "{err}");
    }
}
