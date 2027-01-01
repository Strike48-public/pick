//! Turns a saved scan report (markdown) into a branded PDF, on the user's own
//! computer and without any network access.
//!
//! The report's text is untrusted: device names come off the scanned network,
//! and the prose is written by an agent. So nothing here interprets it beyond
//! markdown structure. Text only ever becomes glyphs, links and images are
//! written out as text, and nothing is fetched.
//!
//! - [`brand`]: logo, colours, names, fonts. The one place to restyle.
//! - `markdown`: report text to blocks.
//! - `mermaid`, `map`: the network map, drawn natively.
//! - `text`, `layout`: fonts, line breaking and pages.
//! - [`save`]: file name and Downloads folder.

pub mod brand;
mod layout;
mod logo;
mod map;
mod markdown;
mod mermaid;
pub mod save;
mod text;

use chrono::{DateTime, FixedOffset, Local, NaiveDateTime};

/// Longest report that is turned into a PDF. Real reports are a few dozen KB;
/// this only stops a runaway document from tying up the computer.
const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;

/// A report as the server returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report<'a> {
    pub title: &'a str,
    /// When the report was written (ISO 8601). Left off the page when it cannot
    /// be read, rather than guessed.
    pub timestamp: &'a str,
    /// The whole document, with or without its YAML block.
    pub content: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum PdfError {
    #[error("the report is empty")]
    Empty,
    #[error("the report is too long to turn into a PDF")]
    TooLong,
    #[error("the PDF could not be made ({0})")]
    Write(String),
}

/// Build the PDF.
pub fn render(report: &Report) -> Result<Vec<u8>, PdfError> {
    if report.content.len() > MAX_REPORT_BYTES {
        return Err(PdfError::TooLong);
    }
    let (_frontmatter, body) = pentest_core::rendering::split_frontmatter(report.content);
    let blocks = markdown::parse(body);
    if blocks.is_empty() {
        return Err(PdfError::Empty);
    }
    layout::render(report.title, written_at(report.timestamp), &blocks)
}

/// Read a timestamp with or without a time zone (the server sends both). One
/// without is UTC.
pub(crate) fn written_at(timestamp: &str) -> Option<DateTime<FixedOffset>> {
    let timestamp = timestamp.trim();
    DateTime::parse_from_rfc3339(timestamp)
        .ok()
        .or_else(|| {
            ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
                .iter()
                .find_map(|f| NaiveDateTime::parse_from_str(timestamp, f).ok())
                .map(|t| t.and_utc().fixed_offset())
        })
        .map(|t| t.with_timezone(&Local).fixed_offset())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_timestamps_with_and_without_a_zone() {
        for t in [
            "2027-01-01T12:00:00Z",
            "2027-01-01T12:00:00.123456",
            "2027-01-01 12:00:00",
        ] {
            let read = written_at(t).unwrap_or_else(|| panic!("{t}"));
            assert_eq!(read.timestamp(), 1_798_804_800, "{t}");
        }
        assert!(written_at("yesterday").is_none());
        assert!(written_at("").is_none());
    }
}
