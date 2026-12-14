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
        Ok(report) => {
            let mut result = summarize_wpscan_report(&report, url);
            if exit_code == EXIT_VULNERABLE && !names_a_weakness(&result) {
                let summary = result["summary"].as_str().unwrap_or_default();
                result["summary"] = json!(format!(
                    "wpscan reports {url} as vulnerable (exit {EXIT_VULNERABLE}), but this tool \
                     found no known finding in the report. Run wpscan by hand to see it. {summary}"
                ));
            }
            Ok(result)
        }
        Err(e) => Err(Error::ToolExecution(format!(
            "wpscan exited {exit_code} without a readable JSON report ({e}): {}",
            truncate_excerpt(&failure_detail(stdout, stderr))
        ))),
    }
}

/// Whether the result holds something that makes wpscan call a target vulnerable.
fn names_a_weakness(result: &Value) -> bool {
    ["vulnerabilities", "config_backups", "db_exports"]
        .iter()
        .any(|key| {
            result[key]
                .as_array()
                .is_some_and(|items| !items.is_empty())
        })
}

/// Summarize the JSON report of a finished scan.
///
/// Reads every part of the report that makes wpscan call a target vulnerable:
/// core, plugins, themes, TimThumb files, config backups and database exports.
fn summarize_wpscan_report(report: &Value, url: &str) -> Value {
    let mut vulnerabilities = tagged_vulnerabilities(&report["version"], "WordPress core");

    let mut plugins = Vec::new();
    for (slug, plugin) in entries(report, "plugins") {
        vulnerabilities.extend(tagged_vulnerabilities(plugin, &format!("plugin {slug}")));
        plugins.push(component_info(slug, plugin));
    }

    let mut themes = Vec::new();
    for (slug, theme, active) in all_themes(report) {
        vulnerabilities.extend(tagged_vulnerabilities(theme, &format!("theme {slug}")));
        let mut info = component_info(slug, theme);
        info["active"] = json!(active);
        themes.push(info);
    }

    let mut timthumbs = Vec::new();
    for (file, timthumb) in entries(report, "timthumbs") {
        vulnerabilities.extend(tagged_vulnerabilities(
            timthumb,
            &format!("timthumb {file}"),
        ));
        timthumbs.push(component_info(file, timthumb));
    }

    // wpscan keys `users` by username; the numeric ID is inside the entry.
    let users: Vec<Value> = entries(report, "users")
        .map(|(username, user)| {
            json!({
                "id": user["id"],
                "username": username,
                "found_by": user["found_by"].as_str().unwrap_or(""),
            })
        })
        .collect();

    // Both are keyed by the URL of the exposed file.
    let config_backups: Vec<&String> = entries(report, "config_backups").map(|(u, _)| u).collect();
    let db_exports: Vec<&String> = entries(report, "db_exports").map(|(u, _)| u).collect();

    // Exposed files come first, so that the summary of a target that has them
    // never opens with "Found 0 vulnerabilities".
    let mut counts = Vec::new();
    for (count, what) in [
        (config_backups.len(), "exposed config backups"),
        (db_exports.len(), "exposed database exports"),
    ] {
        if count > 0 {
            counts.push(format!("{count} {what}"));
        }
    }
    counts.push(format!("{} vulnerabilities", vulnerabilities.len()));
    counts.push(format!("{} plugins", plugins.len()));
    counts.push(format!("{} themes", themes.len()));
    counts.push(format!("{} users", users.len()));
    if !timthumbs.is_empty() {
        counts.push(format!("{} TimThumb files", timthumbs.len()));
    }
    let mut summary = format!("Found {}", counts.join(", "));
    let lookup_error = vulnerability_lookup_error(report);
    if let Some(reason) = lookup_error {
        summary = format!("Vulnerability lookup did not run ({reason}). {summary}");
    }

    json!({
        "url": url,
        "vulnerabilities": vulnerabilities,
        "plugins": plugins,
        "themes": themes,
        "users": users,
        "timthumbs": timthumbs,
        "config_backups": config_backups,
        "db_exports": db_exports,
        "wordpress_version": version_number(report),
        "vulnerability_lookup_error": lookup_error,
        "summary": summary,
    })
}

/// Why wpscan has no vulnerability data for core, plugins and themes, if so.
///
/// That data comes from the WPScan API. Without an API token the scan still
/// finishes with exit 0 and lists no vulnerability, whatever the target runs.
fn vulnerability_lookup_error(report: &Value) -> Option<&str> {
    ["error", "http_error", "parse_error"]
        .iter()
        .find_map(|key| report["vuln_api"][key].as_str())
        .map(|reason| reason.lines().next().unwrap_or("no reason given"))
}

/// The entries of an object in the report; none when the key is missing or null.
fn entries<'a>(report: &'a Value, key: &str) -> impl Iterator<Item = (&'a String, &'a Value)> {
    report[key].as_object().into_iter().flatten()
}

/// Every theme once, as `(slug, theme, is_active)`.
///
/// wpscan reports the active theme and its parents under `main_theme`, and
/// `themes` can list the same theme again when theme enumeration finds it.
fn all_themes(report: &Value) -> Vec<(&str, &Value, bool)> {
    let main_theme = &report["main_theme"];
    let parents = main_theme["parents"].as_array().into_iter().flatten();

    let mut themes: Vec<(&str, &Value, bool)> = Vec::new();
    let candidates = std::iter::once((main_theme, true))
        .chain(parents.map(|parent| (parent, false)))
        .filter_map(|(theme, active)| Some((theme["slug"].as_str()?, theme, active)))
        .chain(entries(report, "themes").map(|(slug, theme)| (slug.as_str(), theme, false)));
    for candidate in candidates {
        if !themes.iter().any(|(slug, ..)| *slug == candidate.0) {
            themes.push(candidate);
        }
    }
    themes
}

/// Name, version and vulnerabilities of one plugin, theme or TimThumb file.
fn component_info(name: &str, item: &Value) -> Value {
    json!({
        "name": name,
        "version": version_number(item),
        "vulnerabilities": item["vulnerabilities"].as_array().cloned().unwrap_or_default(),
    })
}

fn version_number(item: &Value) -> &str {
    item["version"]["number"].as_str().unwrap_or("unknown")
}

/// The vulnerabilities of one item, each marked with the component it is in.
fn tagged_vulnerabilities(item: &Value, component: &str) -> Vec<Value> {
    let mut vulnerabilities = item["vulnerabilities"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for vulnerability in vulnerabilities.iter_mut().filter_map(Value::as_object_mut) {
        vulnerability.insert("component".to_string(), json!(component));
    }
    vulnerabilities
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

    fn vulnerable_run(report: Value) -> Value {
        interpret_wpscan_run(5, &report.to_string(), "", URL).unwrap()
    }

    fn found(result: &Value) -> Vec<(&str, &str)> {
        result["vulnerabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    v["component"].as_str().unwrap(),
                    v["title"].as_str().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn core_vulnerability_is_reported() {
        let result = vulnerable_run(json!({
            "version": {"number": "5.0", "vulnerabilities": [{"title": "Core RCE"}]},
            "main_theme": null,
        }));
        assert_eq!(found(&result), [("WordPress core", "Core RCE")]);
        assert_eq!(result["wordpress_version"], "5.0");
        assert_eq!(
            result["summary"],
            "Found 1 vulnerabilities, 0 plugins, 0 themes, 0 users"
        );
    }

    #[test]
    fn active_theme_and_its_parents_are_reported_once() {
        let child = json!({
            "slug": "child",
            "version": {"number": "1.0"},
            "vulnerabilities": [{"title": "Child XSS"}],
            "parents": [{"slug": "parent", "version": null, "vulnerabilities": [{"title": "Parent LFI"}]}],
        });
        let other = json!({"slug": "other", "vulnerabilities": [{"title": "Other SQLi"}]});
        let result = vulnerable_run(json!({
            "version": null,
            "main_theme": child.clone(),
            "themes": {"child": child, "other": other},
        }));
        assert_eq!(
            found(&result),
            [
                ("theme child", "Child XSS"),
                ("theme parent", "Parent LFI"),
                ("theme other", "Other SQLi"),
            ]
        );
        let themes: Vec<_> = result["themes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["name"].as_str().unwrap(),
                    t["version"].as_str().unwrap(),
                    t["active"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            themes,
            [
                ("child", "1.0", true),
                ("parent", "unknown", false),
                ("other", "unknown", false)
            ]
        );
    }

    #[test]
    fn plugin_vulnerability_names_its_plugin() {
        let result = interpret_wpscan_run(5, VULNERABLE, "", URL).unwrap();
        assert_eq!(found(&result), [("plugin forms", "Forms < 1.3 - SQLi")]);
    }

    #[test]
    fn exposed_files_are_reported() {
        let result = vulnerable_run(json!({
            "config_backups": {"http://10.0.0.5/wp-config.php~": {"found_by": "Direct Access"}},
            "db_exports": {"http://10.0.0.5/db.sql": {"found_by": "Direct Access"}},
        }));
        assert_eq!(
            result["config_backups"],
            json!(["http://10.0.0.5/wp-config.php~"])
        );
        assert_eq!(result["db_exports"], json!(["http://10.0.0.5/db.sql"]));
        assert_eq!(
            result["summary"],
            "Found 1 exposed config backups, 1 exposed database exports, \
             0 vulnerabilities, 0 plugins, 0 themes, 0 users"
        );
    }

    #[test]
    fn timthumb_vulnerability_is_reported() {
        let file = "http://10.0.0.5/timthumb.php";
        let result = vulnerable_run(json!({
            "timthumbs": {file: {"version": {"number": "1.3"}, "vulnerabilities": [{"title": "TimThumb RCE"}]}},
        }));
        assert_eq!(
            found(&result),
            [("timthumb http://10.0.0.5/timthumb.php", "TimThumb RCE")]
        );
        assert_eq!(result["timthumbs"][0]["version"], "1.3");
        assert!(result["summary"]
            .as_str()
            .unwrap()
            .ends_with("1 TimThumb files"));
    }

    #[test]
    fn users_carry_username_and_numeric_id() {
        let report = json!({"users": {"admin": {"id": 1, "found_by": "Author Posts"}}});
        let result = interpret_wpscan_run(0, &report.to_string(), "", URL).unwrap();
        assert_eq!(
            result["users"],
            json!([{"id": 1, "username": "admin", "found_by": "Author Posts"}])
        );
    }

    #[test]
    fn unexplained_vulnerable_exit_leads_the_summary() {
        let result = vulnerable_run(json!({
            "a_new_section": {},
            "users": {"admin": {"id": 1}},
            "vuln_api": {"error": "No API Token given"},
        }));
        assert_eq!(
            result["summary"],
            "wpscan reports http://10.0.0.5 as vulnerable (exit 5), but this tool found no known \
             finding in the report. Run wpscan by hand to see it. Vulnerability lookup did not \
             run (No API Token given). Found 0 vulnerabilities, 0 plugins, 0 themes, 1 users"
        );

        let clean = interpret_wpscan_run(0, CLEAN, "", URL).unwrap();
        assert_eq!(
            clean["summary"],
            "Found 0 vulnerabilities, 0 plugins, 0 themes, 0 users"
        );
    }

    #[test]
    fn missing_vulnerability_lookup_is_not_a_clean_result() {
        for key in ["error", "http_error", "parse_error"] {
            let report = json!({"vuln_api": {key: "No API Token given\nsecond line"}});
            let result = interpret_wpscan_run(0, &report.to_string(), "", URL).unwrap();
            assert_eq!(result["vulnerability_lookup_error"], "No API Token given");
            assert_eq!(
                result["summary"],
                "Vulnerability lookup did not run (No API Token given). \
                 Found 0 vulnerabilities, 0 plugins, 0 themes, 0 users"
            );
        }

        let report = json!({"vuln_api": {"http_error": ""}});
        assert_eq!(vulnerability_lookup_error(&report), Some("no reason given"));

        let report = json!({"vuln_api": {"plan": "free", "requests_remaining": 20}});
        let result = interpret_wpscan_run(0, &report.to_string(), "", URL).unwrap();
        assert_eq!(result["vulnerability_lookup_error"], Value::Null);
        assert_eq!(
            result["summary"],
            "Found 0 vulnerabilities, 0 plugins, 0 themes, 0 users"
        );
    }
}
