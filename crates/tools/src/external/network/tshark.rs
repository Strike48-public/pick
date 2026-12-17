//! TShark - Network protocol analyzer (CLI Wireshark)

use async_trait::async_trait;
use pentest_core::error::{Error, Result};
use pentest_core::provenance::truncate_excerpt;
use pentest_core::tools::{
    execute_timed, ExternalDependency, ParamType, PentestTool, Platform, ToolCategory, ToolContext,
    ToolOutcome, ToolParam, ToolResult, ToolSchema,
};
use pentest_platform::{get_platform, CommandExec, CommandResult, MAX_COMMAND_OUTPUT};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::time::Duration;

use crate::external::install::ensure_tool_installed;
use crate::external::runner::{failure_detail, param_str_opt, CommandBuilder};
use crate::util::param_u64;

const DEFAULT_COUNT: u64 = 100;
const DEFAULT_TIMEOUT_SECS: u64 = 60;

/// The statistics a caller can ask for, with the tshark `-z` tap behind each.
/// A fixed list, because raw tshark options can run Lua scripts and write files.
const STATISTICS: [(&str, &str); 6] = [
    ("protocol_hierarchy", "io,phs"),
    ("eth_conversations", "conv,eth"),
    ("ip_conversations", "conv,ip"),
    ("ipv6_conversations", "conv,ipv6"),
    ("tcp_conversations", "conv,tcp"),
    ("udp_conversations", "conv,udp"),
];

pub struct TsharkTool;

#[async_trait]
impl PentestTool for TsharkTool {
    fn name(&self) -> &str {
        "tshark"
    }

    fn description(&self) -> &str {
        "Network protocol analyzer - CLI version of Wireshark. Reads a saved capture file or \
         captures live, and returns packet summaries, chosen fields or traffic statistics"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema::new(self.name(), self.description())
            .external_dependency(
                ExternalDependency::new("tshark", "wireshark-cli", "Packet analyzer")
                    .category(ToolCategory::Sniffing),
            )
            .param(ToolParam::optional(
                "interface",
                ParamType::String,
                "Network interface for a live capture. Do not combine with capture_file",
                json!(""),
            ))
            .param(ToolParam::optional(
                "capture_file",
                ParamType::String,
                "Saved capture file (pcap, pcapng) to read instead of capturing live, as a path \
                 relative to the workspace. With the sandbox on, files outside the workspace \
                 cannot be read",
                json!(""),
            ))
            .param(ToolParam::optional(
                "filter",
                ParamType::String,
                "Wireshark display filter (e.g. 'dns' or 'tcp.port == 80')",
                json!(""),
            ))
            .param(ToolParam::optional(
                "count",
                ParamType::Integer,
                "With capture_file: the most packets to return; the filter still searches the \
                 whole file. Live: how many packets to capture, counted before the filter. \
                 Not used with statistics",
                json!(DEFAULT_COUNT),
            ))
            .param(ToolParam::optional(
                "fields",
                ParamType::Array,
                "Return these fields per packet instead of the summary line (e.g. 'ip.src', \
                 'dns.qry.name')",
                json!([]),
            ))
            .param(ToolParam::optional(
                "statistics",
                ParamType::String,
                "Return statistics for the whole capture_file instead of packets: \
                 'protocol_hierarchy', 'eth_conversations', 'ip_conversations', \
                 'ipv6_conversations', 'tcp_conversations' or 'udp_conversations'",
                json!(""),
            ))
            .param(ToolParam::optional(
                "timeout",
                ParamType::Integer,
                "Timeout in seconds",
                json!(DEFAULT_TIMEOUT_SECS),
            ))
            .platforms(vec![Platform::Desktop, Platform::Tui])
    }

    fn supported_platforms(&self) -> Vec<Platform> {
        vec![Platform::Desktop, Platform::Tui]
    }

    async fn execute(&self, params: Value, ctx: &ToolContext) -> Result<ToolResult> {
        let workspace = ctx.workspace_path.clone();
        let result = execute_timed(|| async move {
            let mut request = Request::from_params(&params)?;
            if let (Source::File(file), Some(workspace)) = (&mut request.source, &workspace) {
                *file = workspace_relative(file, workspace);
            }
            let platform = get_platform();
            ensure_tool_installed(&platform, "tshark", "wireshark-cli").await?;

            let args = request.args();
            let args_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let result = platform
                .execute_command_in_dir(
                    "tshark",
                    &args_refs,
                    Duration::from_secs(request.timeout_secs),
                    workspace.as_deref(),
                )
                .await?;

            request.interpret(&result)
        })
        .await?;
        Ok(fail_incomplete_run(result))
    }
}

/// Where the packets come from.
#[derive(Debug, PartialEq)]
enum Source {
    File(String),
    /// A live capture; `None` leaves the choice of interface to tshark.
    Live(Option<String>),
}

/// What to return about them.
#[derive(Debug, PartialEq)]
enum Output {
    Summary,
    Fields(Vec<String>),
    /// The `-z` tap to run.
    Statistics(&'static str),
}

/// A validated tshark call.
#[derive(Debug)]
struct Request {
    source: Source,
    output: Output,
    filter: Option<String>,
    count: u64,
    timeout_secs: u64,
}

impl Request {
    fn from_params(params: &Value) -> Result<Self> {
        let text = |key| param_str_opt(params, key).filter(|s| !s.trim().is_empty());

        let source =
            match (text("capture_file"), text("interface")) {
                (Some(_), Some(_)) => return Err(Error::InvalidParams(
                    "set either interface (live capture) or capture_file (saved capture), not both"
                        .into(),
                )),
                (Some(file), None) => Source::File(file),
                (None, interface) => Source::Live(interface),
            };

        let fields = fields_param(params)?;
        let output = match (text("statistics"), fields.is_empty()) {
            (Some(_), false) => {
                return Err(Error::InvalidParams(
                    "set either fields or statistics, not both".into(),
                ))
            }
            (Some(name), true) => {
                if !matches!(source, Source::File(_)) {
                    return Err(Error::InvalidParams(
                        "statistics needs a capture_file".into(),
                    ));
                }
                Output::Statistics(statistics_tap(name.trim())?)
            }
            (None, false) => Output::Fields(fields),
            (None, true) => Output::Summary,
        };

        Ok(Self {
            source,
            output,
            filter: text("filter"),
            count: param_u64(params, "count", DEFAULT_COUNT).max(1),
            timeout_secs: param_u64(params, "timeout", DEFAULT_TIMEOUT_SECS),
        })
    }

    fn args(&self) -> Vec<String> {
        // `-n`: the user's Wireshark preferences can turn on name resolution, and
        // tshark then sends every address it sees to a DNS server.
        let mut builder = CommandBuilder::new().flag("-n");
        let filter = self.filter.as_deref();

        match &self.source {
            Source::File(file) => {
                builder = builder.arg("-r", file);
                // `-c` limits the packets read, not the packets matched, so with
                // a filter it would hide every match after the limit (pick#691).
                // Without one, reading one extra packet shows there are more.
                if filter.is_none() && !matches!(self.output, Output::Statistics(_)) {
                    builder = builder.arg("-c", &self.count.saturating_add(1).to_string());
                }
            }
            Source::Live(interface) => {
                // `-l` flushes each packet, so a capture that ends at the
                // timeout still returns what it saw.
                builder = builder
                    .flag("-l")
                    .arg("-c", &self.count.to_string())
                    .arg_opt("-i", interface.as_deref());
            }
        }

        match &self.output {
            Output::Summary => builder = builder.arg_opt("-Y", filter),
            Output::Fields(fields) => {
                builder = builder
                    .arg_opt("-Y", filter)
                    .arg("-T", "fields")
                    .arg("-E", "separator=/t");
                for field in fields {
                    builder = builder.arg("-e", field);
                }
            }
            // Statistics ignore `-Y`; the filter has to be part of the tap.
            Output::Statistics(tap) => {
                let tap = filter.map_or_else(|| tap.to_string(), |f| format!("{tap},{f}"));
                builder = builder.flag("-q").arg("-z", &tap);
            }
        }

        builder.build()
    }

    /// Turn a tshark run into a tool result that never passes an incomplete
    /// read off as "no such traffic".
    fn interpret(&self, result: &CommandResult) -> Result<Value> {
        let from_file = matches!(self.source, Source::File(_));
        let failure = (!result.timed_out && result.exit_code != 0).then(|| {
            format!(
                "tshark failed (exit {}): {}",
                result.exit_code,
                truncate_excerpt(&failure_detail("", &result.stderr))
            )
        });

        if result.stdout.trim().is_empty() {
            if let Some(failure) = failure {
                return Err(Error::ToolExecution(failure));
            }
            if result.timed_out && from_file {
                return Err(Error::ToolExecution(format!(
                    "tshark timed out after {}s with no output; the file was not read to the end, \
                     so this does not mean that nothing matches. Raise `timeout`",
                    self.timeout_secs
                )));
            }
        }

        let output_cut = result.stdout.len() >= MAX_COMMAND_OUTPUT;
        let mut limits = Vec::new();
        if output_cut {
            limits.push(format!(
                "the output reached the {} KB limit",
                MAX_COMMAND_OUTPUT / 1024
            ));
        }
        if result.timed_out && from_file {
            limits.push(format!(
                "tshark hit the {}s timeout before the end of the file",
                self.timeout_secs
            ));
        }

        let mut data = if matches!(self.output, Output::Statistics(_)) {
            json!({"statistics": result.stdout})
        } else {
            let mut lines: Vec<&str> = result.stdout.lines().collect();
            // A cut can land inside a line; half a packet is not a packet.
            if (output_cut || result.timed_out) && !result.stdout.ends_with('\n') {
                lines.pop();
            }
            let count = usize::try_from(self.count).unwrap_or(usize::MAX);
            if from_file && lines.len() > count {
                lines.truncate(count);
                limits.push(format!(
                    "there are more than {count} packets; raise `count` or narrow `filter`"
                ));
            }
            if !from_file && !result.timed_out && failure.is_none() {
                limits.push(format!(
                    "the capture stopped after {count} packets, counted before the filter"
                ));
            }
            let packets = match &self.output {
                Output::Fields(fields) => lines.iter().map(|l| field_row(fields, l)).collect(),
                _ => json!(lines.join("\n")),
            };
            json!({"packets": packets, "packet_count": lines.len()})
        };

        data["success"] = json!(failure.is_none());
        data["exit_code"] = json!(result.exit_code);
        data["timed_out"] = json!(result.timed_out);
        // A failure after some output (a damaged file, say) keeps the output.
        data["truncated"] = json!(failure.is_some() || !limits.is_empty());
        data["truncated_because"] = json!(limits);
        data["error"] = json!(failure);
        Ok(data)
    }
}

/// A path inside the workspace, relative to it. tshark runs in the workspace,
/// which the sandbox mounts elsewhere, so the host path does not exist there.
/// Any other path is left as it is.
fn workspace_relative(file: &str, workspace: &Path) -> String {
    Path::new(file)
        .strip_prefix(workspace)
        .map_or_else(|_| file.to_string(), |p| p.to_string_lossy().into_owned())
}

/// Report a run that failed after some output (a damaged file, say) as failed,
/// with the packets it did read still in `data`.
fn fail_incomplete_run(mut result: ToolResult) -> ToolResult {
    match result.data["error"].as_str().map(String::from) {
        Some(error) => {
            result.error = Some(error);
            result.with_outcome(ToolOutcome::Failed)
        }
        None => result,
    }
}

/// The `fields` parameter: an array, or the comma-separated string that LLM
/// callers also send.
fn fields_param(params: &Value) -> Result<Vec<String>> {
    let invalid = || Error::InvalidParams("fields must be an array of field names".into());
    let names: Vec<&str> = match params.get("fields") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().ok_or_else(invalid))
            .collect::<Result<_>>()?,
        Some(Value::String(s)) => s.split(',').collect(),
        Some(_) => return Err(invalid()),
    };
    let mut fields: Vec<String> = Vec::new();
    for name in names.into_iter().map(str::trim) {
        // A row is keyed by field name, so a repeated name adds nothing.
        if !name.is_empty() && !fields.iter().any(|known| known == name) {
            fields.push(name.to_string());
        }
    }
    Ok(fields)
}

fn statistics_tap(name: &str) -> Result<&'static str> {
    STATISTICS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, tap)| *tap)
        .ok_or_else(|| {
            let known: Vec<&str> = STATISTICS.iter().map(|(known, _)| *known).collect();
            Error::InvalidParams(format!(
                "unknown statistics '{name}'; use one of: {}",
                known.join(", ")
            ))
        })
}

/// One `-T fields` line as an object. tshark escapes a tab or line break inside
/// a value, so splitting on tabs is safe.
fn field_row(fields: &[String], line: &str) -> Value {
    let row: Map<String, Value> = fields
        .iter()
        .cloned()
        .zip(line.split('\t').map(|value| json!(value)))
        .collect();
    Value::Object(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(params: Value) -> Request {
        Request::from_params(&params).expect("valid params")
    }

    fn rejection(params: Value) -> String {
        Request::from_params(&params)
            .expect_err("params must be rejected")
            .to_string()
    }

    fn ran(stdout: &str) -> CommandResult {
        CommandResult::success(stdout.into(), String::new(), 0, 1)
    }

    fn failed(stdout: &str, stderr: &str, exit_code: i32) -> CommandResult {
        CommandResult::success(stdout.into(), stderr.into(), exit_code, 1)
    }

    /// pick#691: `-c` counts packets read, so it must not go with a filter,
    /// not even when the caller sends the schema default itself.
    #[test]
    fn a_filter_searches_the_whole_file() {
        for params in [
            json!({"capture_file": "a.pcap", "filter": "dns"}),
            json!({"capture_file": "a.pcap", "filter": "dns", "count": 100}),
        ] {
            assert_eq!(request(params).args(), ["-n", "-r", "a.pcap", "-Y", "dns"]);
        }
    }

    #[test]
    fn a_file_without_a_filter_reads_one_packet_past_the_count() {
        let args = request(json!({"capture_file": "a.pcap", "count": 5})).args();
        assert_eq!(args, ["-n", "-r", "a.pcap", "-c", "6"]);
    }

    #[test]
    fn a_path_inside_the_workspace_becomes_relative() {
        let workspace = Path::new("/data/ws");
        for (file, expected) in [
            ("/data/ws/captures/a.pcap", "captures/a.pcap"),
            ("captures/a.pcap", "captures/a.pcap"),
            ("/data/ws-other/a.pcap", "/data/ws-other/a.pcap"),
        ] {
            assert_eq!(workspace_relative(file, workspace), expected);
        }
    }

    #[test]
    fn a_live_capture_is_always_bounded() {
        let live = request(json!({}));
        assert_eq!(live.args(), ["-n", "-l", "-c", "100"]);
        assert_eq!(live.timeout_secs, 60);
        let args = request(json!({"interface": "eth0", "filter": "dns", "count": 7})).args();
        assert_eq!(args, ["-n", "-l", "-c", "7", "-i", "eth0", "-Y", "dns"]);
    }

    #[test]
    fn fields_accept_an_array_or_a_comma_string() {
        for fields in [
            json!(["ip.src", "dns.qry.name"]),
            json!("ip.src, dns.qry.name, ip.src"),
        ] {
            let args = request(json!({"capture_file": "a", "filter": "dns", "fields": fields}));
            assert_eq!(
                args.args().join(" "),
                "-n -r a -Y dns -T fields -E separator=/t -e ip.src -e dns.qry.name"
            );
        }
    }

    #[test]
    fn statistics_carry_the_filter_in_the_tap() {
        let args = |params| request(params).args().join(" ");
        assert_eq!(
            args(json!({"capture_file": "a", "statistics": "protocol_hierarchy"})),
            "-n -r a -q -z io,phs"
        );
        assert_eq!(
            args(json!({"capture_file": "a", "statistics": "tcp_conversations", "filter": "http"})),
            "-n -r a -q -z conv,tcp,http"
        );
    }

    #[test]
    fn conflicting_or_unknown_params_are_rejected() {
        assert!(rejection(json!({"capture_file": "a", "interface": "eth0"})).contains("not both"));
        assert!(rejection(
            json!({"capture_file": "a", "fields": ["ip.src"], "statistics": "protocol_hierarchy"})
        )
        .contains("not both"));
        assert!(rejection(json!({"statistics": "protocol_hierarchy"})).contains("capture_file"));
        assert!(rejection(json!({"capture_file": "a", "fields": [1]})).contains("fields"));
        let raw = rejection(json!({"capture_file": "a", "statistics": "io,phs"}));
        assert!(raw.contains("use one of: protocol_hierarchy"), "{raw}");
    }

    #[test]
    fn a_failure_reports_the_exit_code_and_redacted_stderr() {
        let stderr = "Authorization: Bearer s3cr.e7-tok.en\ntshark: \"x\" is not a valid field.";
        let error = request(json!({"capture_file": "a", "filter": "x"}))
            .interpret(&failed("", stderr, 4))
            .expect_err("a failed run is an error")
            .to_string();
        assert!(error.contains("exit 4"), "{error}");
        assert!(error.contains("is not a valid field"), "{error}");
        assert!(!error.contains("s3cr.e7"), "secret in the error");
    }

    #[test]
    fn a_damaged_file_keeps_its_packets_and_says_it_is_incomplete() {
        let data = request(json!({"capture_file": "a"}))
            .interpret(&failed(
                "one\ntwo\n",
                "cut short in the middle of a packet",
                14,
            ))
            .unwrap();
        assert_eq!(data["packets"], "one\ntwo");
        assert_eq!(data["success"], false);
        assert_eq!(data["truncated"], true);
        assert!(data["error"].as_str().unwrap().contains("cut short"));

        let result = fail_incomplete_run(ToolResult::success(data));
        assert!(!result.success);
        assert_eq!(result.outcome, ToolOutcome::Failed);
        assert!(result.error.unwrap().contains("cut short"));
        assert_eq!(result.data["packets"], "one\ntwo");

        let complete = fail_incomplete_run(ToolResult::success(json!({"error": null})));
        assert!(complete.success);
    }

    #[test]
    fn the_packet_limit_marks_the_result_as_truncated() {
        let request = request(json!({"capture_file": "a", "count": 2}));
        let cut = request.interpret(&ran("1\n2\n3\n")).unwrap();
        assert_eq!(cut["packets"], "1\n2");
        assert_eq!(cut["packet_count"], 2);
        assert_eq!(cut["truncated"], true);

        let whole = request.interpret(&ran("1\n2\n")).unwrap();
        assert_eq!(whole["truncated"], false);
        assert_eq!(whole["packet_count"], 2);
    }

    #[test]
    fn the_output_cap_marks_the_result_as_truncated_and_drops_the_half_line() {
        let mut stdout = "12345678\n".repeat(MAX_COMMAND_OUTPUT / 9 + 1);
        stdout.truncate(MAX_COMMAND_OUTPUT);
        assert!(!stdout.ends_with('\n'), "the cap must cut a line");
        let data = request(json!({"capture_file": "a", "filter": "x", "count": 1_000_000}))
            .interpret(&ran(&stdout))
            .unwrap();
        assert_eq!(data["truncated"], true);
        assert_eq!(data["packet_count"], MAX_COMMAND_OUTPUT / 9);

        let stats = request(json!({"capture_file": "a", "statistics": "ip_conversations"}))
            .interpret(&ran(&stdout))
            .unwrap();
        assert_eq!(stats["truncated"], true);
    }

    #[test]
    fn a_file_read_that_times_out_is_never_a_clean_result() {
        let request = request(json!({"capture_file": "a", "filter": "dns"}));
        let timeout = |out: &str| CommandResult::timeout(out.into(), String::new(), 1);
        let error = request.interpret(&timeout("")).unwrap_err().to_string();
        assert!(error.contains("timed out after 60s"), "{error}");

        let data = request.interpret(&timeout("1\nhal")).unwrap();
        assert_eq!(data["packets"], "1");
        assert_eq!(data["truncated"], true);
    }

    #[test]
    fn a_quiet_live_capture_is_a_result_and_a_full_one_says_it_stopped() {
        let request = request(json!({"interface": "eth0"}));
        let quiet = request
            .interpret(&CommandResult::timeout(String::new(), String::new(), 1))
            .unwrap();
        assert_eq!(quiet["packet_count"], 0);
        assert_eq!(quiet["timed_out"], true);
        assert_eq!(quiet["truncated"], false);

        let full = request.interpret(&ran("1\n")).unwrap();
        assert_eq!(full["truncated"], true);
    }

    #[test]
    fn field_rows_keep_empty_values() {
        let data = request(json!({"capture_file": "a", "fields": ["ip.src", "dns.qry.name"]}))
            .interpret(&ran("192.0.2.1\t\n192.0.2.1\texample.test\n"))
            .unwrap();
        assert_eq!(
            data["packets"],
            json!([
                {"ip.src": "192.0.2.1", "dns.qry.name": ""},
                {"ip.src": "192.0.2.1", "dns.qry.name": "example.test"},
            ])
        );
    }
}
