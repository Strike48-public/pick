//! A credential a tool is called with never reaches the command log (pick#335).
//!
//! A tool puts its `password` parameter on the command line of the binary it
//! runs, as hydra does with `-p`. Pattern redaction cannot tell a bare password
//! argument from any other word, so only the registry's by-value scrub keeps
//! it out of the log. This file is its own test binary because it turns the
//! sandbox off for the whole process. Unix only: the test tool runs `echo`.

#![cfg(all(feature = "desktop", unix))]

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use pentest_core::error::Result;
use pentest_core::tools::{PentestTool, ToolContext, ToolRegistry, ToolResult};
use pentest_platform::{get_platform, CommandExec};
use serde_json::{json, Value};

const PASSWORD: &str = "Summer2024x";
const TARGET_PASSWORD: &str = "Wint3r'24";

/// Runs `echo` with its credentials on the command line, the way the
/// credential tools run their binaries. With `shell` set it passes one whole
/// shell line instead, the way the execute_command tool does.
struct EchoLogin;

#[async_trait]
impl PentestTool for EchoLogin {
    fn name(&self) -> &str {
        "echo_login"
    }
    fn description(&self) -> &str {
        "puts its credentials on a command line"
    }
    async fn execute(&self, params: Value, _ctx: &ToolContext) -> Result<ToolResult> {
        let password = params["password"].as_str().unwrap_or_default();
        let target = params["target"].as_str().unwrap_or_default();
        let platform = get_platform();
        if params["shell"].as_bool().unwrap_or_default() {
            let line = format!("echo -l admin -p {password}");
            platform
                .execute_command(&line, &[], Duration::from_secs(10))
                .await?;
        } else {
            platform
                .execute_command(
                    "echo",
                    &["-l", "admin", "-p", password, target],
                    Duration::from_secs(10),
                )
                .await?;
        }
        Ok(ToolResult::success(Value::Null))
    }
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

#[tokio::test]
async fn tool_credentials_are_scrubbed_from_the_command_log() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(capture.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    tracing::callsite::rebuild_interest_cache();
    pentest_platform::set_use_sandbox(false);

    let params = json!({
        "password": PASSWORD,
        "target": format!("CORP/admin:{TARGET_PASSWORD}@dc01"),
    });

    // Control: run outside the registry, nothing marks the credentials, and
    // they reach the log. This proves the log line fires and is captured.
    EchoLogin
        .execute(params.clone(), &ToolContext::default())
        .await
        .unwrap();
    let unscoped = capture.take();
    assert!(
        unscoped.contains(PASSWORD),
        "precondition: the command log line was not captured:\n{unscoped}"
    );

    let mut registry = ToolRegistry::new();
    registry.register(EchoLogin);
    registry
        .execute("echo_login", params, &ToolContext::default())
        .await
        .unwrap();
    let logged = capture.take();

    assert!(
        logged.contains("executing directly"),
        "no command log line:\n{logged}"
    );
    assert!(
        logged.contains("admin"),
        "non-secret argument kept:\n{logged}"
    );
    let secrets = [PASSWORD, TARGET_PASSWORD, "24@dc01", "Wint3r"];
    for (i, secret) in secrets.iter().enumerate() {
        assert!(!logged.contains(secret), "secret {i} is in the log");
    }

    // Impacket targets with no host after the password, and with a space in it.
    let targets = [
        ("corp.local/alice:Autumn2025x", "Autumn2025x"),
        ("corp.local/alice:P@utumn2025x", "utumn2025x"),
        ("CORP/admin:correct horse@dc01", "correct horse"),
    ];
    for (i, (target, secret)) in targets.iter().enumerate() {
        registry
            .execute(
                "echo_login",
                json!({"target": target}),
                &ToolContext::default(),
            )
            .await
            .unwrap();
        let logged = capture.take();
        assert!(logged.contains("executing directly"), "target {i}: no log");
        assert!(!logged.contains(secret), "target {i}: password in the log");
    }

    // A whole shell line as the command, with the password inside it.
    registry
        .execute(
            "echo_login",
            json!({"password": PASSWORD, "shell": true}),
            &ToolContext::default(),
        )
        .await
        .unwrap();
    let logged = capture.take();
    assert!(
        logged.contains("echo -l admin -p"),
        "no shell-line log:\n{logged}"
    );
    assert!(!logged.contains(PASSWORD), "password in the log:\n{logged}");
}
