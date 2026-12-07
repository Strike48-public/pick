//! Enum4linux - SMB/Windows enumeration tool
//!
//! Enum4linux is a tool for enumerating information from Windows and Samba systems.
//! It's a wrapper around smbclient, rpcclient, net, and nmblookup.

use async_trait::async_trait;
use pentest_core::error::Result;
use pentest_core::tools::{
    execute_timed, ParamType, PentestTool, Platform, ToolContext, ToolParam, ToolResult, ToolSchema,
};
use pentest_core::validation::validate_target;
use pentest_platform::{get_platform, CommandExec, CommandResult};
use serde_json::{json, Value};
use std::time::Duration;

use super::install::ensure_tool_installed;
use super::runner::{param_str_opt, param_str_or, CommandBuilder};

/// Enum4linux SMB enumeration tool
pub struct Enum4linuxTool;

#[async_trait]
impl PentestTool for Enum4linuxTool {
    fn name(&self) -> &str {
        "enum4linux"
    }

    fn description(&self) -> &str {
        "Enumerate information from Windows and Samba systems (users, shares, groups, policies)"
    }

    fn schema(&self) -> ToolSchema {
        use pentest_core::tools::{ExternalDependency, ToolCategory};

        ToolSchema::new(self.name(), self.description())
            .external_dependency(
                ExternalDependency::new("enum4linux", "enum4linux", "SMB/Windows enumeration tool")
                    .category(ToolCategory::ActiveDirectory),
            )
            .param(ToolParam::required(
                "target",
                ParamType::String,
                "Target IP address or hostname",
            ))
            .param(ToolParam::optional(
                "username",
                ParamType::String,
                "Username for authentication (optional)",
                json!(""),
            ))
            .param(ToolParam::optional(
                "password",
                ParamType::String,
                "Password for authentication (optional)",
                json!(""),
            ))
            .param(ToolParam::optional(
                "enumerate_all",
                ParamType::Boolean,
                "Enumerate all (users, shares, groups, policies, etc.)",
                json!(true),
            ))
            .param(ToolParam::optional(
                "verbose",
                ParamType::Boolean,
                "Verbose output",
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

            // Ensure enum4linux is installed
            ensure_tool_installed(&platform, "enum4linux", "enum4linux").await?;

            // Extract parameters
            let target = param_str_or(&params, "target", "");

            // Validate target to prevent command injection
            let target = validate_target(&target)?;
            if target.is_empty() {
                return Err(pentest_core::error::Error::InvalidParams(
                    "target parameter is required".into(),
                ));
            }

            let enumerate_all = crate::util::param_bool(&params, "enumerate_all", true);
            let verbose = crate::util::param_bool(&params, "verbose", false);

            // Build enum4linux command
            let mut builder = CommandBuilder::new();

            // Enumerate all
            if enumerate_all {
                builder = builder.flag("-a");
            }

            // Verbose mode
            if verbose {
                builder = builder.flag("-v");
            }

            // Authentication
            if let Some(username) = param_str_opt(&params, "username") {
                if !username.is_empty() {
                    builder = builder.arg("-u", &username);

                    if let Some(password) = param_str_opt(&params, "password") {
                        if !password.is_empty() {
                            builder = builder.arg("-p", &password);
                        }
                    }
                }
            }

            // Add target
            builder = builder.positional(&target);

            let args = builder.build();
            let args_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

            // Execute enum4linux
            let limit = Duration::from_secs(300);
            let result = platform
                .execute_command("enum4linux", &args_refs, limit)
                .await?;

            interpret_enum4linux_result(&result, &target, limit)
        })
        .await
    }
}

/// Turn an enum4linux run into a tool result.
///
/// A run cut off by the time limit is a failure even when enum4linux printed
/// some sections first: the enumeration did not finish, so its user, share
/// and group counts are not the target's. The output printed before the limit
/// goes into the error so it is not lost. A finished run fails only when it
/// printed nothing but an error: enum4linux may exit non-zero on partial
/// success.
fn interpret_enum4linux_result(
    result: &CommandResult,
    target: &str,
    limit: Duration,
) -> Result<Value> {
    if result.timed_out {
        return Err(pentest_core::error::Error::ToolExecution(format!(
            "enum4linux timed out after {}s; the enumeration of {target} did not finish. {}",
            limit.as_secs(),
            crate::util::partial_output_note(&result.stdout)
        )));
    }
    if result.stdout.is_empty() && !result.stderr.is_empty() {
        return Err(pentest_core::error::Error::ToolExecution(format!(
            "enum4linux failed: {}",
            result.stderr
        )));
    }

    // Parse enum4linux output
    parse_enum4linux_output(&result.stdout, target)
}

/// Parse enum4linux output
fn parse_enum4linux_output(stdout: &str, target: &str) -> Result<Value> {
    let mut users = Vec::new();
    let mut shares = Vec::new();
    let mut groups = Vec::new();
    let mut domain_info = serde_json::Map::new();

    let mut in_users_section = false;
    let mut in_shares_section = false;
    let mut in_groups_section = false;

    for line in stdout.lines() {
        let line = line.trim();

        // Detect sections
        if line.contains("Users on") {
            in_users_section = true;
            in_shares_section = false;
            in_groups_section = false;
            continue;
        } else if line.contains("Share Enumeration on") {
            in_users_section = false;
            in_shares_section = true;
            in_groups_section = false;
            continue;
        } else if line.contains("Groups on") {
            in_users_section = false;
            in_shares_section = false;
            in_groups_section = true;
            continue;
        }

        // Parse users
        if in_users_section && line.starts_with("user:") {
            if let Some(username) = line.strip_prefix("user:") {
                let username = username
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                users.push(username.to_string());
            }
        }

        // Parse shares
        if in_shares_section && line.contains("Mapping:") {
            if let Some(share_name) = line.split_whitespace().next() {
                shares.push(share_name.to_string());
            }
        }

        // Parse groups
        if in_groups_section && line.starts_with("group:") {
            if let Some(groupname) = line.strip_prefix("group:") {
                let groupname = groupname
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                groups.push(groupname.to_string());
            }
        }

        // Parse domain/workgroup info
        if line.contains("Domain Name:") {
            if let Some(domain) = line.split(':').nth(1) {
                domain_info.insert("domain_name".to_string(), json!(domain.trim()));
            }
        }
        if line.contains("Domain Sid:") {
            if let Some(sid) = line.split(':').nth(1) {
                domain_info.insert("domain_sid".to_string(), json!(sid.trim()));
            }
        }
    }

    Ok(json!({
        "target": target,
        "domain_info": domain_info,
        "users": users,
        "shares": shares,
        "groups": groups,
        "user_count": users.len(),
        "share_count": shares.len(),
        "group_count": groups.len(),
        "summary": format!("Found {} users, {} shares, {} groups", users.len(), shares.len(), groups.len()),
        "raw_output": stdout,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = "10.0.0.7";
    const PARTIAL: &str =
        "Starting enum4linux v0.9.1\n ==== Users on 10.0.0.7 ====\nuser:[alice] rid:[0x3e8]\n";

    #[test]
    fn a_timed_out_run_is_a_failure_even_with_output() {
        let result = CommandResult::timeout(PARTIAL.into(), "Command timed out".into(), 300_000);
        let err = interpret_enum4linux_result(&result, TARGET, Duration::from_secs(300))
            .unwrap_err()
            .to_string();
        assert!(err.contains("enum4linux timed out after 300s"), "{err}");
        assert!(err.contains("did not finish"), "{err}");
        assert!(err.contains("user:[alice]"), "{err}");
    }

    #[test]
    fn a_finished_run_parses_its_output() {
        let result = CommandResult::success(PARTIAL.into(), String::new(), 0, 9_000);
        let v = interpret_enum4linux_result(&result, TARGET, Duration::from_secs(300)).unwrap();
        assert_eq!(v["user_count"], 1);
    }

    #[test]
    fn a_finished_run_with_only_an_error_is_a_failure() {
        let result = CommandResult::success(String::new(), "boom".into(), 1, 10);
        let err = interpret_enum4linux_result(&result, TARGET, Duration::from_secs(300))
            .unwrap_err()
            .to_string();
        assert!(err.contains("enum4linux failed: boom"), "{err}");
    }

    /// An `enum4linux` that prints its first section and then hangs past the
    /// limit, run through the platform's real executor: a failure, not
    /// "Found 1 users, 0 shares, 0 groups".
    #[cfg(unix)]
    #[tokio::test]
    async fn an_enum4linux_that_prints_then_hangs_is_a_failure() {
        // Stand-in for enum4linux: print, then hang past the limit.
        let script =
            "printf ' ==== Users on 10.0.0.7 ====\\nuser:[alice] rid:[0x3e8]\\n'; exec sleep 30";
        pentest_platform::set_use_sandbox(false);
        let limit = Duration::from_millis(700);
        let result = get_platform()
            .execute_command("sh", &["-c", script], limit)
            .await
            .expect("a timeout is a result, not an error");
        assert!(result.timed_out, "{result:?}");
        assert!(result.stdout.contains("user:[alice]"), "{result:?}");
        let err = interpret_enum4linux_result(&result, TARGET, limit)
            .unwrap_err()
            .to_string();
        assert!(err.contains("did not finish"), "{err}");
    }
}
