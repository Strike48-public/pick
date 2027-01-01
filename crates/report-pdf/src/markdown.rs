//! Report markdown to a small block model the page layout understands.
//!
//! The server-side agent writes most reports, so the markdown varies. Anything
//! not recognised is kept and shown as plain text, in its original place;
//! nothing is dropped and nothing is made up.

use std::ops::Range;

use pulldown_cmark::{Alignment, CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};

/// Lists and quotes nested deeper than this are laid out at this depth. Keeps
/// hostile input (`>>>>>>…`) from exhausting the stack or the page width.
const MAX_DEPTH: usize = 6;

/// A stretch of text in one style.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Span {
    pub text: String,
    pub bold: bool,
    pub muted: bool,
    pub code: bool,
    pub strike: bool,
    /// A status mark such as a green tick; decides the colour.
    pub status: Option<Status>,
}

/// What a status emoji stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Red,
    Orange,
    Amber,
    Green,
    Blue,
    Grey,
}

pub(crate) type Text = Vec<Span>;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Block {
    Heading {
        level: u8,
        /// Set on a verdict heading ("🟡 Use with caution"): the dot to draw.
        verdict: Option<Status>,
        text: Text,
    },
    Paragraph(Text),
    List {
        /// First number, or `None` for bullets.
        start: Option<u64>,
        items: Vec<Vec<Block>>,
    },
    Table {
        align: Vec<Alignment>,
        header: Vec<Text>,
        rows: Vec<Vec<Text>>,
    },
    Code(String),
    /// A ```mermaid block's source.
    Diagram(String),
    Quote(Vec<Block>),
    Rule,
}

/// The plain characters of a text, for comparisons and fallbacks.
pub(crate) fn plain(text: &[Span]) -> String {
    text.iter().map(|s| s.text.as_str()).collect()
}

/// Something that is still being read.
enum Open {
    Quote(Vec<Block>),
    List {
        start: Option<u64>,
        items: Vec<Vec<Block>>,
    },
    Item(Vec<Block>),
    /// Nested too deeply: its blocks go to whatever surrounds it.
    Flattened,
}

#[derive(Default)]
struct Reader {
    root: Vec<Block>,
    open: Vec<Open>,
    text: Text,
    bold: u32,
    muted: u32,
    strike: u32,
    /// Keep line breaks of the source (a broken table shown as text).
    keep_lines: bool,
    /// Link and image targets, written out after their text.
    targets: Vec<(String, usize)>,
}

impl Reader {
    fn push_block(&mut self, block: Block) {
        for open in self.open.iter_mut().rev() {
            match open {
                Open::Quote(blocks) | Open::Item(blocks) => return blocks.push(block),
                Open::List { items, .. } => return items.push(vec![block]),
                Open::Flattened => {}
            }
        }
        self.root.push(block);
    }

    fn push_text(&mut self, text: &str, code: bool) {
        for (mut text, status) in split_status_marks(text) {
            // Keep a mark and its word on one line.
            if status.is_none() && self.text.last().is_some_and(|s| s.status.is_some()) {
                if let Some(rest) = text.strip_prefix(' ') {
                    text = format!("\u{a0}{rest}");
                }
            }
            let span = Span {
                text,
                bold: self.bold > 0 || status.is_some(),
                muted: self.muted > 0 && status.is_none(),
                code,
                strike: self.strike > 0,
                status,
            };
            match self.text.last_mut() {
                Some(last) if same_style(last, &span) => last.text.push_str(&span.text),
                _ => self.text.push(span),
            }
        }
    }

    /// End a paragraph that has no closing event of its own (text directly in
    /// a tight list item).
    fn flush_paragraph(&mut self) {
        let text = trim(std::mem::take(&mut self.text));
        if !text.is_empty() {
            self.push_block(Block::Paragraph(text));
        }
    }

    fn start(&mut self, open: Open) {
        self.flush_paragraph();
        let depth = self.open.len();
        self.open.push(if depth >= MAX_DEPTH * 2 {
            Open::Flattened
        } else {
            open
        });
    }

    fn end(&mut self) {
        self.flush_paragraph();
        match self.open.pop() {
            Some(Open::Quote(blocks)) if !blocks.is_empty() => {
                self.push_block(Block::Quote(blocks))
            }
            Some(Open::List { start, items }) if !items.is_empty() => {
                self.push_block(Block::List { start, items })
            }
            Some(Open::Item(blocks)) => {
                if let Some(Open::List { items, .. }) = self.open.last_mut() {
                    items.push(blocks);
                } else {
                    blocks.into_iter().for_each(|b| self.push_block(b));
                }
            }
            _ => {}
        }
    }
}

fn same_style(a: &Span, b: &Span) -> bool {
    (a.bold, a.muted, a.code, a.strike, a.status) == (b.bold, b.muted, b.code, b.strike, b.status)
}

/// Column alignments, header and rows of the table being read.
type OpenTable = (Vec<Alignment>, Vec<Text>, Vec<Vec<Text>>);

/// Read a report body.
pub(crate) fn parse(source: &str) -> Vec<Block> {
    let options =
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let mut r = Reader::default();
    let mut code: Option<(bool, String)> = None;
    let mut table: Option<OpenTable> = None;
    let mut row: Vec<Text> = Vec::new();
    let mut html = String::new();

    for (event, range) in Parser::new_ext(source, options).into_offset_iter() {
        if let Some((_, buffer)) = code.as_mut() {
            if let Event::Text(text) = &event {
                buffer.push_str(text);
                continue;
            }
        }
        match event {
            Event::Start(tag) => match tag {
                Tag::Paragraph => {
                    r.flush_paragraph();
                    r.keep_lines = source[range].trim_start().starts_with('|');
                }
                Tag::Heading { .. } => r.flush_paragraph(),
                Tag::BlockQuote(_) => r.start(Open::Quote(Vec::new())),
                Tag::List(start) => r.start(Open::List {
                    start,
                    items: Vec::new(),
                }),
                Tag::Item => r.start(Open::Item(Vec::new())),
                Tag::CodeBlock(kind) => {
                    r.flush_paragraph();
                    let diagram = matches!(&kind, CodeBlockKind::Fenced(lang)
                        if lang.split_whitespace().next().is_some_and(|l| l.eq_ignore_ascii_case("mermaid")));
                    code = Some((diagram, String::new()));
                }
                Tag::Table(align) => {
                    r.flush_paragraph();
                    table = Some((align, Vec::new(), Vec::new()));
                }
                Tag::Strong => r.bold += 1,
                Tag::Emphasis => r.muted += 1,
                Tag::Strikethrough => r.strike += 1,
                Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. } => {
                    let written = plain(&r.text).len();
                    r.targets.push((dest_url.to_string(), written));
                }
                _ => {}
            },
            Event::End(tag) => match tag {
                TagEnd::Paragraph => {
                    r.flush_paragraph();
                    r.keep_lines = false;
                }
                TagEnd::Heading(level) => {
                    let text = trim(std::mem::take(&mut r.text));
                    if !text.is_empty() {
                        r.push_block(heading(level, text));
                    }
                }
                TagEnd::BlockQuote(_) | TagEnd::List(_) | TagEnd::Item => r.end(),
                TagEnd::CodeBlock => {
                    if let Some((diagram, text)) = code.take() {
                        if !text.trim().is_empty() {
                            r.push_block(if diagram {
                                Block::Diagram(text)
                            } else {
                                Block::Code(text)
                            });
                        }
                    }
                }
                TagEnd::TableCell => row.push(trim(std::mem::take(&mut r.text))),
                TagEnd::TableHead => {
                    if let Some((_, header, _)) = table.as_mut() {
                        *header = std::mem::take(&mut row);
                    }
                }
                TagEnd::TableRow => {
                    if let Some((align, _, rows)) = table.as_mut() {
                        keep_extra_cells(&mut row, &source[range], align.len());
                        rows.push(std::mem::take(&mut row));
                    }
                }
                TagEnd::Table => {
                    if let Some((align, header, rows)) = table.take() {
                        r.push_block(Block::Table {
                            align,
                            header,
                            rows,
                        });
                    }
                }
                TagEnd::Strong => r.bold = r.bold.saturating_sub(1),
                TagEnd::Emphasis => r.muted = r.muted.saturating_sub(1),
                TagEnd::Strikethrough => r.strike = r.strike.saturating_sub(1),
                TagEnd::Link | TagEnd::Image => {
                    if let Some((target, from)) = r.targets.pop() {
                        // A printed page has no links: write the address out,
                        // unless the text already is the address.
                        let all = plain(&r.text);
                        let label = all.get(from..).unwrap_or_default().trim().to_string();
                        let address = target.trim_start_matches("mailto:");
                        if !address.is_empty() && label != address {
                            let sep = if label.is_empty() { "" } else { " " };
                            r.push_text(&format!("{sep}({address})"), false);
                        }
                    }
                }
                TagEnd::HtmlBlock => {
                    r.flush_paragraph();
                    let text = html_to_text(&std::mem::take(&mut html));
                    r.push_text(&html_escape::decode_html_entities(&text), false);
                    r.flush_paragraph();
                }
                _ => {}
            },
            Event::Text(text) => r.push_text(&text, false),
            Event::Code(text) => r.push_text(&text, true),
            Event::InlineHtml(tag) => r.push_text(&html_to_text(&tag), false),
            Event::Html(text) => html.push_str(&text),
            Event::SoftBreak => r.push_text(if r.keep_lines { "\n" } else { " " }, false),
            Event::HardBreak => r.push_text("\n", false),
            Event::Rule => {
                r.flush_paragraph();
                r.push_block(Block::Rule);
            }
            Event::TaskListMarker(done) => r.push_text(if done { "[x] " } else { "[ ] " }, false),
            Event::InlineMath(text) | Event::DisplayMath(text) => r.push_text(&text, true),
            Event::FootnoteReference(name) => r.push_text(&format!("[{name}]"), false),
        }
    }
    r.flush_paragraph();
    r.root
}

/// Table rows with more cells than the header lose the extra ones in the
/// markdown parser (a device name with a `|` in it does this). Put them back,
/// in the last cell.
fn keep_extra_cells(row: &mut [Text], source: &str, columns: usize) {
    let cells = split_cells(source);
    if columns == 0 || cells.len() <= columns {
        return;
    }
    if let Some(last) = row.last_mut() {
        let rest: Vec<&str> = cells[columns..]
            .iter()
            .map(|c| source[c.clone()].trim())
            .collect();
        last.push(Span {
            text: format!(
                " | {}",
                html_escape::decode_html_entities(&rest.join(" | "))
            ),
            ..Span::default()
        });
    }
}

fn split_cells(source: &str) -> Vec<Range<usize>> {
    let line = source.trim_end();
    let mut cells = Vec::new();
    let mut start = line.len() - line.trim_start().len();
    if line[start..].starts_with('|') {
        start += 1;
    }
    let mut escaped = false;
    let first = start;
    for (i, c) in line.char_indices().filter(|(i, _)| *i >= first) {
        if c == '|' && !escaped {
            cells.push(start..i);
            start = i + 1;
        }
        escaped = c == '\\' && !escaped;
    }
    if start < line.len() {
        cells.push(start..line.len());
    }
    cells
}

fn heading(level: HeadingLevel, mut text: Text) -> Block {
    let mut verdict = text.first().and_then(|s| s.status);
    if verdict.is_some() {
        text.remove(0);
    } else if let Some(first) = text.first_mut() {
        // Pick's own safety check writes its status without emoji.
        for (mark, status) in [
            ("[OK~]", Status::Green),
            ("[OK]", Status::Green),
            ("[!]", Status::Amber),
            ("[X]", Status::Red),
        ] {
            if let Some(rest) = first.text.strip_prefix(mark) {
                first.text = rest.to_string();
                verdict = Some(status);
                break;
            }
        }
    }
    let text = trim(text);
    Block::Heading {
        level: level as u8,
        verdict,
        text,
    }
}

fn trim(mut text: Text) -> Text {
    if let Some(first) = text.first_mut() {
        first.text = first.text.trim_start().to_string();
    }
    if let Some(last) = text.last_mut() {
        last.text.truncate(last.text.trim_end().len());
    }
    text.retain(|s| !s.text.is_empty());
    text
}

/// Status emoji become plain marks in a fixed colour, because the emoji
/// themselves look different (or are missing) depending on the computer.
fn status_mark(c: char) -> Option<(&'static str, Status)> {
    Some(match c {
        '🔴' | '🟥' => ("•", Status::Red),
        '🟠' | '🟧' => ("•", Status::Orange),
        '🟡' | '🟨' => ("•", Status::Amber),
        '🟢' | '🟩' => ("•", Status::Green),
        '🔵' | '🟦' => ("•", Status::Blue),
        '⚪' | '⚫' | '⬜' | '⬛' => ("•", Status::Grey),
        '✅' | '✔' | '☑' => ("✓", Status::Green),
        '❌' | '✖' | '✗' | '❎' => ("×", Status::Red),
        '⚠' | '❗' => ("!", Status::Amber),
        _ => return None,
    })
}

fn split_status_marks(text: &str) -> Vec<(String, Option<Status>)> {
    let mut out = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        if let Some((mark, status)) = status_mark(c) {
            if !current.is_empty() {
                out.push((std::mem::take(&mut current), None));
            }
            out.push((mark.to_string(), Some(status)));
        } else if c != '\u{fe0f}' {
            current.push(c);
        }
    }
    if !current.is_empty() {
        out.push((current, None));
    }
    out
}

/// Replace plain formatting tags by what they mean in text. Any other tag is
/// kept as written: on a hostile network it may be part of a device's name.
pub(crate) fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        if rest.starts_with("<!--") {
            // Comments are invisible wherever the report is shown.
            rest = rest.find("-->").map_or("", |end| &rest[end + 3..]);
            continue;
        }
        let Some(end) = rest.find('>') else { break };
        let name = rest[1..end]
            .trim_end_matches('/')
            .trim()
            .trim_start_matches('/');
        match name.to_ascii_lowercase().as_str() {
            "br" | "hr" | "p" | "div" | "summary" | "center" => out.push('\n'),
            "b" | "i" | "em" | "strong" | "u" | "s" | "sub" | "sup" | "small" | "span" | "kbd"
            | "code" | "details" | "details open" => {}
            _ => out.push_str(&rest[..=end]),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Split the report at its "Details" heading: the summary for page one, then
/// the technical part (heading included). Same rule as the app's viewer, which
/// folds that part away.
pub(crate) fn split_details(blocks: &[Block]) -> (&[Block], &[Block]) {
    let at = blocks
        .iter()
        .position(|b| {
            matches!(b, Block::Heading { level: 2..=3, text, .. }
                if plain(text).trim().eq_ignore_ascii_case("details"))
        })
        .unwrap_or(blocks.len());
    blocks.split_at(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(blocks: &[Block]) -> String {
        format!("{blocks:?}")
    }

    fn paragraph(source: &str) -> String {
        match parse(source).as_slice() {
            [Block::Paragraph(text)] => plain(text),
            other => panic!("expected one paragraph, got {other:?}"),
        }
    }

    #[test]
    fn verdict_heading_gives_up_its_emoji_for_a_dot() {
        for (source, status, label) in [
            ("## 🔴 Not safe", Status::Red, "Not safe"),
            ("## 🟡 Use with caution", Status::Amber, "Use with caution"),
            ("## 🟢 Looks safe", Status::Green, "Looks safe"),
            ("## ⚪️ Could not check", Status::Grey, "Could not check"),
            ("## [OK] Looks safe", Status::Green, "Looks safe"),
            ("## [OK~] Probably safe", Status::Green, "Probably safe"),
            ("## [!] Use with caution", Status::Amber, "Use with caution"),
            ("## [X] Not safe", Status::Red, "Not safe"),
        ] {
            let blocks = parse(source);
            let [Block::Heading { verdict, text, .. }] = blocks.as_slice() else {
                panic!("{source}: {blocks:?}");
            };
            assert_eq!(*verdict, Some(status), "{source}");
            assert_eq!(plain(text), label, "{source}");
        }
    }

    #[test]
    fn unknown_tags_stay_as_text_and_known_ones_do_their_job() {
        assert_eq!(
            paragraph("host <script>alert(1)</script> up"),
            "host <script>alert(1)</script> up"
        );
        assert_eq!(paragraph("a<br/>b"), "a\nb");
        assert_eq!(paragraph("<sub>Checked today</sub>"), "Checked today");
        assert!(text_of(&parse("<div>\nkept &lt;name&gt;\n</div>")).contains("kept <name>"));
        assert!(text_of(&parse("<iframe src=x>\nkept\n</iframe>")).contains("<iframe src=x>"));
    }

    #[test]
    fn links_and_images_are_written_out() {
        assert_eq!(
            paragraph("see [the advisory](https://example.test/a)"),
            "see the advisory (https://example.test/a)"
        );
        assert_eq!(
            paragraph("<https://example.test/a>"),
            "https://example.test/a"
        );
        assert_eq!(
            paragraph("![map](https://tracker.test/x.png)"),
            "map (https://tracker.test/x.png)"
        );
    }

    #[test]
    fn a_row_with_too_many_cells_keeps_them() {
        let blocks = parse("| Device | IP |\n|---|---|\n| a | 192.0.2.1 | extra | more |\n| b |\n");
        let [Block::Table { rows, .. }] = blocks.as_slice() else {
            panic!("{blocks:?}");
        };
        assert_eq!(plain(&rows[0][1]), "192.0.2.1 | extra | more");
        assert_eq!(plain(&rows[1][0]), "b");
        assert_eq!(rows[1].len(), 2);
    }

    #[test]
    fn a_table_without_its_divider_stays_readable_line_by_line() {
        assert_eq!(paragraph("| a | b |\n| c | d |"), "| a | b |\n| c | d |");
    }

    #[test]
    fn absurd_nesting_is_flattened_and_keeps_its_text() {
        let source = format!("{} deep", ">".repeat(5000));
        assert!(text_of(&parse(&source)).contains("deep"));
        let list: String = (0..300)
            .map(|i| format!("{}- item{i}\n", "  ".repeat(i)))
            .collect();
        let read = text_of(&parse(&list));
        assert!(read.contains("item0") && read.contains("item299"));
    }

    #[test]
    fn details_split_matches_the_viewer() {
        let blocks = parse("## 🟢 Looks safe\n\n### What we recommend\n\nx\n\n### Details\n\ny");
        let (summary, details) = split_details(&blocks);
        assert_eq!((summary.len(), details.len()), (3, 2));
        let blocks = parse("# Old report\n\ntext");
        assert!(split_details(&blocks).1.is_empty());
    }

    #[test]
    fn code_and_diagrams_are_told_apart() {
        let blocks = parse("```mermaid\ngraph TD\n```\n\n```\n<b>x</b>\n```\n");
        assert_eq!(
            blocks,
            vec![
                Block::Diagram("graph TD\n".into()),
                Block::Code("<b>x</b>\n".into())
            ]
        );
    }
}
