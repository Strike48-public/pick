//! Runs the real tshark on a generated capture file.
//!
//! Ignored by default because CI has no tshark. It runs in the sandbox unless
//! DISABLE_SANDBOX=true, and both ways have to pass. Run with:
//! cargo test --package pentest-tools --test tshark_runtime_test -- --ignored

use pentest_core::tools::{PentestTool, ToolContext, ToolResult};
use pentest_tools::external::TsharkTool;
use serde_json::{json, Value};
use std::path::Path;

/// Packets in the capture. The only DNS query is the last one, past the
/// default `count` of 100 (pick#691).
const PACKETS: u32 = 151;

fn udp_frame(dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len() as u16;
    let mut frame = vec![0; 12];
    frame.extend([0x08, 0x00, 0x45, 0x00]);
    frame.extend((20 + udp_len).to_be_bytes());
    frame.extend([0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    frame.extend(40000u16.to_be_bytes());
    frame.extend(dst_port.to_be_bytes());
    frame.extend(udp_len.to_be_bytes());
    frame.extend([0, 0]);
    frame.extend(payload);
    frame
}

fn write_pcap(path: &Path) {
    let mut dns = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    dns.extend(b"\x07example\x04test\x00\x00\x01\x00\x01");

    let mut pcap = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        pcap.extend(word.to_le_bytes());
    }
    for i in 1..=PACKETS {
        let frame = if i == PACKETS {
            udp_frame(53, &dns)
        } else {
            udp_frame(9999, &[b'x'; 20])
        };
        let len = frame.len() as u32;
        for word in [1_700_000_000 + i, 0, len, len] {
            pcap.extend(word.to_le_bytes());
        }
        pcap.extend(frame);
    }
    std::fs::write(path, pcap).expect("write the capture file");
}

async fn run(workspace: &Path, params: Value) -> ToolResult {
    let ctx = ToolContext::default().with_workspace(workspace.to_path_buf());
    TsharkTool
        .execute(params, &ctx)
        .await
        .expect("the tool returns a result")
}

#[tokio::test]
#[ignore = "Requires tshark"]
async fn tshark_reads_a_capture_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.pcap");
    write_pcap(&path);
    let file = "t.pcap";
    let run = |params| run(dir.path(), params);

    let late = run(json!({"capture_file": file, "filter": "dns"})).await;
    assert_eq!(late.data["packet_count"], 1, "{late:?}");
    assert_eq!(late.data["truncated"], false);

    // The host path of a file in the workspace works too.
    let first = run(json!({"capture_file": path.to_str().unwrap()})).await;
    assert_eq!(first.data["packet_count"], 100);
    assert_eq!(first.data["truncated"], true);

    let fields = ["frame.number", "dns.qry.name"];
    let rows = run(json!({"capture_file": file, "filter": "dns", "fields": fields})).await;
    assert_eq!(
        rows.data["packets"],
        json!([{"frame.number": "151", "dns.qry.name": "example.test"}])
    );

    for (statistics, expected) in [
        ("protocol_hierarchy", "frames:1 "),
        ("udp_conversations", "192.0.2.2:53"),
    ] {
        let stats =
            run(json!({"capture_file": file, "filter": "dns", "statistics": statistics})).await;
        let text = stats.data["statistics"].as_str().unwrap_or_default();
        assert!(text.contains(expected), "{stats:?}");
        assert!(!text.contains("9999") && !text.contains("frames:151"));
    }

    let bad = run(json!({"capture_file": file, "filter": "nosuch.field"})).await;
    assert!(!bad.success);
    assert!(bad.error.unwrap().contains("nosuch.field"));
    let missing = run(json!({"capture_file": "/nonexistent.pcap"})).await;
    assert!(missing.error.unwrap().contains("exist"));

    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 5]).unwrap();
    let damaged = run(json!({"capture_file": file, "count": 1000})).await;
    assert_eq!(damaged.data["packet_count"], PACKETS - 1, "{damaged:?}");
    assert!(!damaged.success);
    assert_eq!(damaged.data["truncated"], true);
}
