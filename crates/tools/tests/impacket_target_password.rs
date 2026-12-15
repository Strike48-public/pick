//! A password inside an impacket target never reaches published evidence.
//!
//! Runs the real tools against fake `impacket-*` scripts and inspects the
//! evidence they push. Its own test binary, with one test, because it changes
//! PATH and turns the sandbox off for the whole process. Unix only: the fakes
//! are shell scripts.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;

use pentest_core::tools::{PentestTool, ToolContext};
use pentest_tools::evidence_producer::drain_pending_evidence;
use pentest_tools::external::{
    ImpacketGetuserspnsTool, ImpacketPsexecTool, ImpacketSecretsdumpTool, ImpacketWmiexecTool,
};
use serde_json::json;

/// Parts of every password below. None may appear in the evidence.
const PASSWORD_PARTS: [&str; 2] = ["Summer", "Wint3r"];

/// Evidence of one run of `tool` on `target`, as the JSON that is published.
async fn published_evidence(tool: &dyn PentestTool, target: &str) -> String {
    let ctx = ToolContext::default();
    let result = tool
        .execute(json!({"target": target, "command": "whoami"}), &ctx)
        .await
        .expect("tool runs");
    assert!(result.success, "{} failed", tool.name());
    let nodes = drain_pending_evidence(ctx.evidence_scope());
    assert_eq!(nodes.len(), 1, "{} evidence nodes", tool.name());
    serde_json::to_string(&nodes).expect("serialize")
}

#[tokio::test]
async fn a_password_in_the_target_is_not_published() {
    let bin = tempfile::tempdir().unwrap();
    for (name, output) in [
        ("impacket-psexec", "nt authority\\system"),
        ("impacket-wmiexec", "corp\\admin"),
        ("impacket-secretsdump", "Administrator:500:aad3:31d6:::"),
        ("impacket-getuserspns", "$krb5tgs$23$*svc"),
    ] {
        let path = bin.path().join(name);
        std::fs::write(&path, format!("#!/bin/sh\necho '{output}'\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", bin.path().display()));
    pentest_platform::set_use_sandbox(false);

    let host_tools: [&dyn PentestTool; 3] = [
        &ImpacketPsexecTool,
        &ImpacketWmiexecTool,
        &ImpacketSecretsdumpTool,
    ];
    let mut leaks = Vec::new();
    for tool in host_tools {
        // A plain password, then one with the characters that split a target.
        for target in [
            "CORP/admin:Summer2024x@dc01",
            "CORP/admin:Summer 20:24/x@Wint3r@dc01",
        ] {
            let evidence = published_evidence(tool, target).await;
            assert!(evidence.contains("CORP/admin:"), "account kept");
            assert!(evidence.contains("@dc01"), "host kept");
            if PASSWORD_PARTS.iter().any(|part| evidence.contains(part)) {
                leaks.push(tool.name().to_string());
            }
        }
    }
    // GetUserSPNs takes `domain/user:password`, with no host.
    for target in ["corp.local/svc:Summer2024x", "corp.local/svc:Summer@Wint3r"] {
        let evidence = published_evidence(&ImpacketGetuserspnsTool, target).await;
        assert!(evidence.contains("corp.local/svc:"), "account kept");
        if PASSWORD_PARTS.iter().any(|part| evidence.contains(part)) {
            leaks.push("impacket-getuserspns".to_string());
        }
    }
    assert!(leaks.is_empty(), "password published by {leaks:?}");
}
