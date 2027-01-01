//! Writes a PDF for every report in `examples/reports`, to look at by hand:
//!
//! ```text
//! cargo run -p pentest-report-pdf --example render_samples -- /tmp/samples
//! ```

use std::path::PathBuf;

use pentest_report_pdf::{render, Report};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = PathBuf::from(
        std::env::args()
            .nth(1)
            .ok_or("usage: render_samples <folder>")?,
    );
    std::fs::create_dir_all(&out)?;
    let reports = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/reports");
    for entry in std::fs::read_dir(reports)? {
        let path = entry?.path();
        let content = std::fs::read_to_string(&path)?;
        let started = std::time::Instant::now();
        let pdf = render(&Report {
            title: "Network Discovery Report",
            timestamp: "2027-01-01T12:00:00Z",
            content: &content,
        })?;
        let name = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        println!("{name}: {} KB in {:?}", pdf.len() / 1024, started.elapsed());
        std::fs::write(out.join(name + ".pdf"), pdf)?;
    }
    Ok(())
}
