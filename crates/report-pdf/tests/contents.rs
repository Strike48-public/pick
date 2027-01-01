//! Whole PDFs from whole reports: they come out, they are self-contained, and
//! nothing in a report is acted on.

use pentest_report_pdf::{render, PdfError, Report};

fn pdf(content: &str) -> Vec<u8> {
    render(&Report {
        title: "Network Discovery Report",
        timestamp: "2027-01-01T12:00:00Z",
        content,
    })
    .unwrap_or_else(|e| panic!("{e}"))
}

fn has(pdf: &[u8], needle: &str) -> bool {
    pdf.windows(needle.len()).any(|w| w == needle.as_bytes())
}

fn samples() -> Vec<(String, String)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/reports");
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.display().to_string(),
                std::fs::read_to_string(path).unwrap(),
            )
        })
        .collect();
    out.sort();
    assert!(out.len() >= 8);
    out
}

#[test]
fn every_sample_becomes_a_self_contained_pdf() {
    for (name, content) in samples() {
        let pdf = pdf(&content);
        assert!(pdf.starts_with(b"%PDF-"), "{name}");
        assert!(has(&pdf, "FontFile2"), "{name}: fonts must be embedded");
        // Nothing to click, run or fetch, whatever the report says.
        for active in [
            "/URI",
            "/JavaScript",
            "/JS",
            "/Launch",
            "/EmbeddedFile",
            "/Annots",
        ] {
            assert!(!has(&pdf, active), "{name} contains {active}");
        }
    }
}

#[test]
fn the_same_report_gives_the_same_pdf() {
    let (_, content) = samples().remove(0);
    assert_eq!(pdf(&content), pdf(&content));
}

#[test]
fn odd_reports_still_become_a_pdf() {
    for content in [
        "just a line",
        "## 🟢 Looks safe",
        "### Details\n",
        "---\nbroken: [yaml\n---\n# Still here\n",
        "---\nnever closed\n# Still here\n",
        "### Your network at a glance\n\n### What we recommend\n",
        "| a |\n|---|\n",
        "| a | b |\n|---|---|\n",
        "```mermaid\n```\n\ntext",
        "```mermaid\ngraph TD\nA[never closed",
        "```\nnever closed",
        "- \n- \n",
        "1. one\n\n   ```\n   code\n   ```\n",
        "<div><p>\n\n</p></div>\n\ntext",
        "\u{0}\u{1}\u{7f}x",
        "\u{feff}# byte order mark",
        "a\r\nb\r\n\r\n| x |\r\n|---|\r\n| y |\r\n",
    ] {
        assert!(pdf(content).starts_with(b"%PDF-"), "{content:?}");
    }
}

#[test]
fn an_empty_report_is_refused() {
    for content in ["", "\n \n", "---\nhosts: 3\n---\n", "<!-- nothing -->"] {
        let result = render(&Report {
            title: "t",
            timestamp: "",
            content,
        });
        assert!(matches!(result, Err(PdfError::Empty)), "{content:?}");
    }
}

#[test]
fn a_runaway_report_is_refused_and_a_big_one_is_not() {
    let result = render(&Report {
        title: "t",
        timestamp: "",
        content: &"x ".repeat(3_000_000),
    });
    assert!(matches!(result, Err(PdfError::TooLong)));
    assert!(pdf(&"A line of a long report.\n\n".repeat(4000)).len() > 1000);
}

#[test]
fn titles_and_dates_from_the_server_cannot_break_it() {
    for (title, timestamp) in [
        ("", ""),
        ("x".repeat(10_000).as_str(), "not a date"),
        ("a\nb\u{202e}c 网络 (/JS) \\", "9999-12-31T23:59:59Z"),
        ("old", "0001-01-01T00:00:00Z"),
    ] {
        let pdf = render(&Report {
            title,
            timestamp,
            content: "# Hi",
        })
        .unwrap();
        assert!(pdf.starts_with(b"%PDF-"));
    }
}
