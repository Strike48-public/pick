//! Blocks to pages.
//!
//! Every block becomes one or more [`Chunk`]s: pieces that must not be split.
//! [`paginate`] then fills pages with them, keeps headings with what follows,
//! and repeats a table's header on each page it continues on.

use std::rc::Rc;

use chrono::{DateTime, Datelike, FixedOffset, Timelike};
use krilla::color::rgb;
use krilla::geom::{PathBuilder, Point, Transform};
use krilla::metadata::{DateTime as PdfDate, Metadata};
use krilla::num::NormalizedF32;
use krilla::page::PageSettings;
use krilla::paint::{Fill, LineCap, LineJoin, Stroke, StrokeDash};
use krilla::surface::Surface;
use krilla::Document;
use parley::Alignment;
use pulldown_cmark::Alignment as ColumnAlignment;

use crate::brand::{self, Rgb};
use crate::logo::{self, Logo, Step};
use crate::map::{self, ListLine, MapView};
use crate::markdown::{self, Block, Span, Text};
use crate::mermaid;
use crate::text::{status_color, TextBlock, TextEngine, TextStyle};
use crate::PdfError;

const WIDTH: f32 = brand::PAGE_WIDTH - 2.0 * brand::MARGIN;
/// Header band of the first page, and the slimmer one after it.
const FIRST_HEADER: f32 = 42.0;
const HEADER: f32 = 30.0;
const HEADER_GAP: f32 = 18.0;
const FOOTER: f32 = 42.0;
const BODY: f32 = 10.0;
/// Lines of one table row that stay together. A longer row may be split.
const ROW_LINES: usize = 24;
/// A map that is too big to draw: text size and columns of its list, and how
/// many problem devices the summary names.
const LIST_TEXT: f32 = 9.0;
const LIST_COLUMNS: usize = 3;
const MARKED_SHOWN: usize = 12;
/// Wider tables are written as "column: value" lines.
const MAX_COLUMNS: usize = 8;

/// One thing to paint, positioned from the top left of its chunk.
#[derive(Clone)]
pub(crate) enum Op {
    Text {
        block: Rc<TextBlock>,
        lines: std::ops::Range<usize>,
        x: f32,
        y: f32,
    },
    Box {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: Option<Rgb>,
        stroke: Option<(Rgb, f32)>,
    },
    Line {
        points: Vec<(f32, f32)>,
        color: Rgb,
        width: f32,
        dashed: bool,
    },
    Dot {
        x: f32,
        y: f32,
        radius: f32,
        color: Rgb,
    },
    Drawing {
        drawing: Rc<Drawing>,
        x: f32,
        y: f32,
    },
}

impl Op {
    pub(crate) fn text(block: TextBlock, x: f32, y: f32) -> Self {
        let lines = 0..block.lines();
        Op::Text {
            block: Rc::new(block),
            lines,
            x,
            y,
        }
    }

    pub(crate) fn line(points: Vec<(f32, f32)>) -> Self {
        Op::Line {
            points,
            color: brand::NODE_LINE,
            width: 0.9,
            dashed: false,
        }
    }

    fn rule(x: f32, y: f32, width: f32) -> Self {
        Op::Line {
            points: vec![(x, y), (x + width, y)],
            color: brand::RULE,
            width: 0.6,
            dashed: false,
        }
    }

    fn shift(&mut self, dx: f32, dy: f32) {
        match self {
            Op::Text { x, y, .. }
            | Op::Box { x, y, .. }
            | Op::Dot { x, y, .. }
            | Op::Drawing { x, y, .. } => {
                *x += dx;
                *y += dy;
            }
            Op::Line { points, .. } => points.iter_mut().for_each(|p| {
                p.0 += dx;
                p.1 += dy;
            }),
        }
    }
}

/// A picture made of [`Op`]s. `width` and `height` are before scaling.
pub(crate) struct Drawing {
    pub width: f32,
    pub height: f32,
    pub scale: f32,
    pub ops: Vec<Op>,
}

impl Drawing {
    pub(crate) fn new(width: f32, height: f32) -> Self {
        Self {
            width,
            height,
            scale: 1.0,
            ops: Vec::new(),
        }
    }

    pub(crate) fn add(&mut self, other: Drawing, x: f32, y: f32) {
        self.ops.extend(other.ops.into_iter().map(|mut op| {
            op.shift(x, y);
            op
        }));
    }

    /// Shrink to fit, or `None` when that would go below `smallest`.
    pub(crate) fn scaled_to(mut self, width: f32, height: f32, smallest: f32) -> Option<Self> {
        self.scale = (width / self.width).min(height / self.height).min(1.0);
        (self.scale >= smallest).then_some(self)
    }
}

/// A piece of a page that is never split.
#[derive(Default, Clone)]
struct Chunk {
    /// Space above, left out at the top of a page.
    before: f32,
    height: f32,
    /// Must be on the same page as the next chunk.
    keep: bool,
    /// The table header to repeat when a page starts with this chunk.
    header: Option<Rc<Chunk>>,
    ops: Vec<Op>,
}

struct Flow<'a> {
    engine: &'a mut TextEngine,
    chunks: Vec<Chunk>,
    /// Goes after everything else.
    appendix: Vec<Chunk>,
}

fn list_dot(line: &ListLine, x: f32) -> Op {
    Op::Dot {
        x: x + 4.0,
        y: 6.8,
        radius: if line.mark.is_some() { 3.0 } else { 1.6 },
        color: line.mark.unwrap_or(brand::NODE_LINE),
    }
}

/// Where a block goes: indent from the left margin.
#[derive(Clone, Copy)]
struct Place {
    x: f32,
    depth: usize,
    color: Rgb,
}

impl Place {
    fn width(self) -> f32 {
        WIDTH - self.x
    }

    fn indent(self, by: f32) -> Self {
        // Deep nesting stops moving right so the text keeps a usable width.
        let depth = self.depth + 1;
        Self {
            x: if depth > 8 { self.x } else { self.x + by },
            depth,
            ..self
        }
    }
}

impl Flow<'_> {
    fn blocks(&mut self, blocks: &[Block], place: Place) {
        for block in blocks {
            self.block(block, place);
        }
    }

    fn block(&mut self, block: &Block, place: Place) {
        match block {
            Block::Heading {
                level,
                verdict,
                text,
            } => self.heading(*level, verdict.map(status_color), text, place),
            Block::Paragraph(text) => {
                let style = TextStyle::body(BODY).color(place.color);
                let block = self.engine.layout(text, style, Some(place.width()));
                self.lines(block, place.x, 6.0);
            }
            Block::List { start, items } => self.list(*start, items, place),
            Block::Table {
                align,
                header,
                rows,
            } => self.table(align, header, rows, place),
            Block::Code(text) => self.code(text, place),
            Block::Diagram(source) => self.diagram(source, place),
            Block::Quote(blocks) => self.blocks(
                blocks,
                Place {
                    color: brand::INK_MUTED,
                    ..place.indent(16.0)
                },
            ),
            Block::Rule => self.chunks.push(Chunk {
                before: 8.0,
                height: 1.0,
                ops: vec![Op::rule(place.x, 0.0, place.width())],
                ..Chunk::default()
            }),
        }
    }

    /// One chunk per line, without leaving a single line behind on a page.
    fn lines(&mut self, block: TextBlock, x: f32, before: f32) {
        let (count, height) = (block.lines(), block.line_height());
        let block = Rc::new(block);
        for line in 0..count {
            self.chunks.push(Chunk {
                before: if line == 0 { before } else { 0.0 },
                height,
                keep: count > 1 && (line == 0 || line + 2 == count),
                ops: vec![Op::Text {
                    block: block.clone(),
                    lines: line..line + 1,
                    x,
                    y: 0.0,
                }],
                ..Chunk::default()
            });
        }
    }

    fn heading(&mut self, level: u8, dot: Option<Rgb>, text: &Text, place: Place) {
        let (size, before) = match (dot, level) {
            (Some(_), _) => (19.0, 4.0),
            (None, 1) => (19.0, 12.0),
            (None, 2) => (14.5, 14.0),
            (None, 3) => (11.5, 14.0),
            (None, _) => (10.5, 11.0),
        };
        let mut style = TextStyle::body(size).bold();
        style.line_height = (size * 1.3).round();
        let indent = if dot.is_some() { size } else { 0.0 };
        let block = self
            .engine
            .layout(text, style, Some(place.width() - indent));
        let mut ops = Vec::new();
        if let Some(color) = dot {
            ops.push(Op::Dot {
                x: place.x + size * 0.34,
                y: style.line_height * 0.52,
                radius: size * 0.33,
                color,
            });
        }
        let height = block.height();
        ops.push(Op::text(block, place.x + indent, 0.0));
        // A heading with an absurd amount of text still has to fit a page.
        if height > 300.0 {
            let block = self
                .engine
                .layout(text, TextStyle::body(BODY).bold(), Some(place.width()));
            return self.lines(block, place.x, before);
        }
        self.chunks.push(Chunk {
            before,
            height: height + 1.0,
            keep: true,
            ops,
            ..Chunk::default()
        });
    }

    fn list(&mut self, start: Option<u64>, items: &[Vec<Block>], place: Place) {
        for (n, item) in items.iter().enumerate() {
            let marker = match start {
                Some(first) => format!("{}.", first.saturating_add(n as u64)),
                None => "•".to_string(),
            };
            let style = TextStyle::body(BODY).color(place.color);
            let marker = self.engine.plain(&marker, style, None);
            let inner = place.indent((marker.width() + 6.0).max(14.0));
            let first = self.chunks.len();
            self.blocks(item, inner);
            if self.chunks.len() == first {
                // An empty item still has its bullet.
                self.chunks.push(Chunk {
                    height: marker.line_height(),
                    ..Chunk::default()
                });
            }
            let chunk = &mut self.chunks[first];
            chunk.before = if n == 0 { 5.0 } else { 3.0 };
            chunk.ops.push(Op::text(marker, place.x, 0.0));
        }
    }

    fn code(&mut self, text: &str, place: Place) {
        let mut style = TextStyle::body(8.0);
        style.mono = true;
        style.line_height = 11.0;
        let text = text.trim_end_matches('\n');
        let block = self.engine.plain(text, style, Some(place.width() - 16.0));
        let first = self.chunks.len();
        let count = block.lines();
        self.lines(block, place.x + 8.0, 8.0);
        for (n, chunk) in self.chunks[first..].iter_mut().enumerate() {
            let top = if n == 0 { 5.0 } else { 0.0 };
            let bottom = if n + 1 == count { 5.0 } else { 0.0 };
            chunk.ops.iter_mut().for_each(|op| op.shift(0.0, top));
            chunk.height += top + bottom;
            chunk.ops.insert(
                0,
                Op::Box {
                    x: place.x,
                    y: 0.0,
                    w: place.width(),
                    // Slight overlap, so no hairline shows between lines.
                    h: chunk.height + if n + 1 == count { 0.0 } else { 0.5 },
                    radius: 0.0,
                    fill: Some(brand::PANEL),
                    stroke: None,
                },
            );
        }
    }

    fn note(&mut self, text: &str, place: Place, before: f32) {
        let style = TextStyle::body(8.5).color(brand::INK_MUTED);
        let block = self.engine.plain(text, style, Some(place.width()));
        self.lines(block, place.x, before);
    }

    fn diagram(&mut self, source: &str, place: Place) {
        let Some(graph) = mermaid::parse(source) else {
            self.note("This diagram is shown as its source text.", place, 6.0);
            self.keep_last();
            return self.code(source, place);
        };
        let room = brand::PAGE_HEIGHT - HEADER - HEADER_GAP - FOOTER - 60.0;
        let map = map::build(&graph, self.engine, place.width(), room);
        match map.view {
            MapView::Drawn(drawing) => self.chunks.push(Chunk {
                before: 8.0,
                height: drawing.height * drawing.scale + 4.0,
                keep: !map.notes.is_empty(),
                ops: vec![Op::Drawing {
                    x: place.x + (place.width() - drawing.width * drawing.scale) / 2.0,
                    y: 0.0,
                    drawing,
                }],
                ..Chunk::default()
            }),
            MapView::List(count, lines) => {
                // The summary only names the problems; the whole list goes to
                // the end, so it does not push the verdict off page one.
                let marked: Vec<_> = lines.iter().filter(|l| l.mark.is_some()).collect();
                let mut text = format!(
                    "This map has {count} parts, too many to draw here. They are listed at the end of this report."
                );
                if !marked.is_empty() {
                    text.push_str(" Marked as a problem:");
                }
                self.note(&text, place, 6.0);
                for line in marked.iter().take(MARKED_SHOWN) {
                    self.keep_last();
                    self.map_line(line, place.x, place.width());
                }
                if let Some(more) = marked.len().checked_sub(MARKED_SHOWN).filter(|n| *n > 0) {
                    self.note(&format!("and {more} more in the list"), place, 2.0);
                }

                let summary = std::mem::take(&mut self.chunks);
                let title = vec![Span {
                    text: "Everything on the map".into(),
                    ..Span::default()
                }];
                self.heading(3, None, &title, place);
                self.map_list(&lines, place);
                self.map_notes(&map.notes, &graph.unread, place);
                self.appendix.append(&mut self.chunks);
                self.chunks = summary;
                return;
            }
        }
        self.map_notes(&map.notes, &graph.unread, place);
    }

    /// What the map itself could not show.
    fn map_notes(&mut self, notes: &[String], unread: &[String], place: Place) {
        if !notes.is_empty() {
            self.note("Also connected:", place, 6.0);
            self.keep_last();
            for note in notes {
                self.note(note, place.indent(12.0), 0.0);
            }
        }
        if !unread.is_empty() {
            self.note("Parts of the map that could not be drawn:", place, 6.0);
            self.keep_last();
            self.code(&unread.join("\n"), place);
        }
    }

    fn map_line(&mut self, line: &ListLine, x: f32, width: f32) {
        let block = self
            .engine
            .plain(&line.text, TextStyle::body(LIST_TEXT), Some(width - 12.0));
        let first = self.chunks.len();
        self.lines(block, x + 12.0, 1.0);
        if let Some(chunk) = self.chunks.get_mut(first) {
            chunk.ops.push(list_dot(line, x));
        }
    }

    /// Neighbours on the same level share a line when they are short.
    fn map_list(&mut self, lines: &[ListLine], place: Place) {
        let mut rest = lines;
        while let Some(line) = rest.first() {
            let x = place.x + 12.0 * line.depth.min(12) as f32;
            let width = WIDTH - x;
            let column = width / LIST_COLUMNS as f32;
            let mut ops = Vec::new();
            let mut height = 0.0;
            let mut count = 0;
            for line in rest
                .iter()
                .take(LIST_COLUMNS)
                .take_while(|l| l.depth == line.depth)
            {
                let block = self
                    .engine
                    .plain(&line.text, TextStyle::body(LIST_TEXT), None);
                if block.lines() > 1 || block.width() > column - 18.0 {
                    break;
                }
                let x = x + column * count as f32;
                height = block.height();
                ops.push(list_dot(line, x));
                ops.push(Op::text(block, x + 12.0, 0.0));
                count += 1;
            }
            if count == 0 {
                self.map_line(line, x, width);
                count = 1;
            } else {
                self.chunks.push(Chunk {
                    before: 1.0,
                    height,
                    ops,
                    ..Chunk::default()
                });
            }
            rest = &rest[count..];
        }
    }

    fn keep_last(&mut self) {
        if let Some(last) = self.chunks.last_mut() {
            last.keep = true;
        }
    }

    fn table(
        &mut self,
        align: &[ColumnAlignment],
        header: &[Text],
        rows: &[Vec<Text>],
        place: Place,
    ) {
        let columns = header.len();
        if columns == 0 {
            return;
        }
        if columns > MAX_COLUMNS {
            return self.wide_table(header, rows, place);
        }
        let size = match columns {
            0..=4 => 9.5,
            5..=6 => 8.5,
            _ => 7.5,
        };
        let style = TextStyle::body(size).color(place.color);
        let pad = 10.0;

        let empty: Text = Vec::new();
        let mut cells: Vec<Vec<TextBlock>> = Vec::with_capacity(rows.len() + 1);
        cells.push(
            header
                .iter()
                .map(|c| self.engine.layout(c, style.bold(), None))
                .collect(),
        );
        for row in rows {
            cells.push(
                (0..columns)
                    .map(|i| {
                        self.engine
                            .layout(row.get(i).unwrap_or(&empty), style, None)
                    })
                    .collect(),
            );
        }
        let widths = column_widths(&cells, place.width() - pad * (columns - 1) as f32);

        let mut head = None;
        let count = cells.len();
        let first = self.chunks.len();
        for (n, mut row) in cells.into_iter().enumerate() {
            for (i, cell) in row.iter_mut().enumerate() {
                let align = match align.get(i) {
                    Some(ColumnAlignment::Right) => Alignment::End,
                    Some(ColumnAlignment::Center) => Alignment::Center,
                    _ => Alignment::Start,
                };
                cell.fit(widths[i], align);
            }
            let row: Vec<Rc<TextBlock>> = row.into_iter().map(Rc::new).collect();
            let lines = row.iter().map(|c| c.lines()).max().unwrap_or(0).max(1);
            let pieces = lines.div_ceil(ROW_LINES);
            for piece in 0..pieces {
                let (from, to) = (piece * ROW_LINES, ((piece + 1) * ROW_LINES).min(lines));
                let top = if piece == 0 { 4.5 } else { 0.0 };
                let mut ops = Vec::new();
                let mut x = place.x;
                for (cell, width) in row.iter().zip(&widths) {
                    let end = to.min(cell.lines());
                    if from < end {
                        ops.push(Op::Text {
                            block: cell.clone(),
                            lines: from..end,
                            x,
                            y: top,
                        });
                    }
                    x += width + pad;
                }
                let mut height = top + (to - from) as f32 * style.line_height;
                if piece + 1 == pieces {
                    height += 4.5;
                    ops.push(Op::rule(place.x, height, place.width()));
                }
                let chunk = Chunk {
                    before: if n == 0 && piece == 0 { 4.0 } else { 0.0 },
                    height,
                    // Header with the first row, and no last row on its own.
                    keep: piece + 1 == pieces && (n == 0 || n + 2 == count) && n + 1 < count,
                    header: head.clone(),
                    ops,
                };
                self.chunks.push(chunk);
            }
            if n == 0 && pieces == 1 {
                head = self.chunks.last().cloned().map(Rc::new);
            }
        }
        // Air between the last rule and what follows.
        if let Some(last) = self.chunks[first..].last_mut() {
            last.height += 4.0;
        }
    }

    /// Too many columns to sit side by side: one paragraph per row.
    fn wide_table(&mut self, header: &[Text], rows: &[Vec<Text>], place: Place) {
        if rows.is_empty() {
            let names: Vec<String> = header.iter().map(|h| markdown::plain(h)).collect();
            return self.note(&names.join(", "), place, 6.0);
        }
        for row in rows {
            let mut text: Text = Vec::new();
            for (name, cell) in header.iter().zip(row) {
                if cell.is_empty() {
                    continue;
                }
                text.push(Span {
                    text: format!(
                        "{}{}: ",
                        if text.is_empty() { "" } else { "   " },
                        markdown::plain(name)
                    ),
                    bold: true,
                    ..Span::default()
                });
                text.extend(cell.iter().cloned());
            }
            let block = self
                .engine
                .layout(&text, TextStyle::body(9.0), Some(place.width()));
            self.lines(block, place.x, 6.0);
        }
    }
}

/// Share the width out: every column gets its longest word, the rest goes to
/// the columns with more text.
fn column_widths(rows: &[Vec<TextBlock>], room: f32) -> Vec<f32> {
    let columns = rows[0].len();
    let fair = room / columns as f32;
    let mut min = vec![0.0f32; columns];
    let mut max = vec![0.0f32; columns];
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            let (narrow, wide) = cell.content_widths();
            min[i] = min[i].max(narrow.ceil() + 1.0);
            max[i] = max[i].max(wide.ceil() + 1.0);
        }
    }
    let total: f32 = max.iter().sum();
    if total <= room {
        let extra = room - total;
        return max.iter().map(|w| w + extra * w / total.max(1.0)).collect();
    }
    if min.iter().sum::<f32>() > room {
        min.iter_mut().for_each(|w| *w = w.min(fair));
    }
    // One very long cell must not starve the others.
    let want: Vec<f32> = max
        .iter()
        .zip(&min)
        .map(|(w, m)| (w.min(room * 0.75) - m).max(0.0))
        .collect();
    let spare = (room - min.iter().sum::<f32>()).max(0.0);
    let wanted = want.iter().sum::<f32>();
    if wanted <= 0.0 {
        return min.iter().map(|m| m + spare / columns as f32).collect();
    }
    min.iter()
        .zip(&want)
        .map(|(m, w)| m + spare * w / wanted)
        .collect()
}

type Page = Vec<(f32, Vec<Op>)>;

fn top_of(page: usize) -> f32 {
    HEADER_GAP + if page == 0 { FIRST_HEADER } else { HEADER }
}

const BOTTOM: f32 = brand::PAGE_HEIGHT - FOOTER;

struct Pages {
    pages: Vec<Page>,
    y: f32,
    fresh: bool,
}

impl Pages {
    fn new() -> Self {
        Self {
            pages: vec![Vec::new()],
            y: top_of(0),
            fresh: true,
        }
    }

    fn break_page(&mut self) {
        self.pages.push(Vec::new());
        self.y = top_of(self.pages.len() - 1);
        self.fresh = true;
    }

    fn put(&mut self, chunk: &Chunk) {
        if !self.fresh {
            self.y += chunk.before;
        }
        if let Some(page) = self.pages.last_mut() {
            page.push((self.y, chunk.ops.clone()));
        }
        self.y += chunk.height;
        self.fresh = false;
    }

    fn flow(&mut self, chunks: &[Chunk]) {
        for (n, chunk) in chunks.iter().enumerate() {
            let mut needed = if self.fresh { 0.0 } else { chunk.before } + chunk.height;
            for pair in chunks[n..].windows(2) {
                if !pair[0].keep {
                    break;
                }
                needed += pair[1].before + pair[1].height;
            }
            // Together they may be more than a page; then only this one counts.
            if needed > BOTTOM - top_of(1) {
                needed = chunk.before + chunk.height;
            }
            if !self.fresh && self.y + needed > BOTTOM {
                self.break_page();
            }
            if self.fresh && self.pages.len() > 1 {
                if let Some(header) = &chunk.header {
                    self.put(header);
                }
            }
            self.put(chunk);
        }
    }
}

fn height_of(chunks: &[Chunk]) -> f32 {
    chunks.iter().map(|c| c.before + c.height).sum()
}

/// How much of the space between blocks may go to keep the summary on page one.
const TIGHTEN: f32 = 0.35;

/// Close the gaps and shrink the map a little when that keeps the summary on
/// one page.
fn fit_first_page(chunks: &mut [Chunk]) {
    let gaps: f32 = chunks.iter().skip(1).map(|c| c.before).sum();
    let heights: f32 = chunks.iter().map(|c| c.height).sum();
    let map = chunks.iter().find_map(|c| match c.ops.as_slice() {
        [Op::Drawing { drawing, .. }] => Some(drawing.height * (drawing.scale - map::MIN_SCALE)),
        _ => None,
    });
    let over = gaps + heights - (BOTTOM - top_of(0));
    // Leave it alone when it fits, or when nothing here would make it fit.
    if over <= 0.0 || over > gaps * TIGHTEN + map.unwrap_or(0.0) {
        return;
    }
    let tighter = (over / gaps.max(1.0)).min(TIGHTEN);
    chunks.iter_mut().for_each(|c| c.before *= 1.0 - tighter);
    let over = over - gaps * tighter;
    if over <= 0.5 {
        return;
    }
    for chunk in chunks {
        let [Op::Drawing { drawing, x, .. }] = chunk.ops.as_mut_slice() else {
            continue;
        };
        let now = drawing.height * drawing.scale;
        let scale = (drawing.scale * (now - over) / now - 0.001).max(map::MIN_SCALE);
        {
            *x += drawing.width * (drawing.scale - scale) / 2.0;
            chunk.height -= now - drawing.height * scale;
            *drawing = Rc::new(Drawing {
                scale,
                ops: drawing.ops.clone(),
                ..**drawing
            });
            return;
        }
    }
}

/// Lay the whole report out.
fn pages_of(engine: &mut TextEngine, blocks: &[Block]) -> Vec<Page> {
    let (summary, details) = markdown::split_details(blocks);
    let place = Place {
        x: 0.0,
        depth: 0,
        color: brand::INK,
    };
    let mut flow = Flow {
        engine,
        chunks: Vec::new(),
        appendix: Vec::new(),
    };
    flow.blocks(summary, place);
    let summary = std::mem::take(&mut flow.chunks);
    flow.blocks(details, place);
    let mut details = flow.chunks;
    details.append(&mut flow.appendix);
    paginate(summary, details)
}

fn paginate(mut summary: Vec<Chunk>, details: Vec<Chunk>) -> Vec<Page> {
    let mut pages = Pages::new();
    fit_first_page(&mut summary);
    pages.flow(&summary);
    // The details start on a page of their own, unless they fit below the
    // summary or the summary has already run on to a page with room left.
    let room = BOTTOM - pages.y;
    let fits = height_of(&details) <= room;
    let roomy = pages.pages.len() > 1 && room > 0.4 * (BOTTOM - top_of(1));
    if !details.is_empty() && !pages.fresh && !fits && !roomy {
        pages.break_page();
    }
    pages.flow(&details);
    pages.pages
}

pub(crate) fn render(
    title: &str,
    written: Option<DateTime<FixedOffset>>,
    blocks: &[Block],
) -> Result<Vec<u8>, PdfError> {
    let mut engine = TextEngine::new();
    let pages = pages_of(&mut engine, blocks);

    let title = title.trim();
    let date = written.map(|d| d.format("%-d %B %Y").to_string());
    let mut metadata = Metadata::new()
        .title(
            if title.is_empty() {
                brand::PRODUCT_NAME
            } else {
                title
            }
            .to_string(),
        )
        .creator(brand::SHORT_NAME.to_string())
        .language("en".to_string());
    if let Some(d) = written {
        let d = d.to_utc();
        metadata = metadata.creation_date(
            PdfDate::new(d.year().clamp(0, 9999) as u16)
                .month(d.month() as u8)
                .day(d.day() as u8)
                .hour(d.hour() as u8)
                .minute(d.minute() as u8)
                .second(d.second() as u8)
                .utc_offset_hour(0)
                .utc_offset_minute(0),
        );
    }

    let logo = logo::parse(brand::LOGO_SVG);
    let mut document = Document::new();
    document.set_metadata(metadata);
    let size = PageSettings::from_wh(brand::PAGE_WIDTH, brand::PAGE_HEIGHT)
        .ok_or_else(|| PdfError::Write("bad paper size".into()))?;
    let count = pages.len();
    for (n, content) in pages.into_iter().enumerate() {
        let mut page = document.start_page_with(size.clone());
        let mut surface = page.surface();
        let mut ops = page_frame(&mut engine, n, count, title, date.as_deref());
        ops.extend(content.into_iter().flat_map(|(y, ops)| {
            ops.into_iter().map(move |mut op| {
                op.shift(brand::MARGIN, y);
                op
            })
        }));
        paint(&mut surface, &engine, &ops);
        if let Some(logo) = &logo {
            let side = if n == 0 { 24.0 } else { 16.0 };
            let band = if n == 0 { FIRST_HEADER } else { HEADER };
            paint_logo(&mut surface, logo, brand::MARGIN, (band - side) / 2.0, side);
        }
        surface.finish();
        page.finish();
    }
    document
        .finish()
        .map_err(|e| PdfError::Write(format!("{e:?}")))
}

/// Header band and footer.
fn page_frame(
    engine: &mut TextEngine,
    n: usize,
    count: usize,
    title: &str,
    date: Option<&str>,
) -> Vec<Op> {
    let first = n == 0;
    let (band, text, indent) = if first {
        (FIRST_HEADER, 11.0, 33.0)
    } else {
        (HEADER, 9.0, 23.0)
    };
    let right_edge = brand::PAGE_WIDTH - brand::MARGIN;
    let mut ops = vec![Op::Box {
        x: 0.0,
        y: 0.0,
        w: brand::PAGE_WIDTH,
        h: band,
        radius: 0.0,
        fill: Some(brand::HEADER_BACKGROUND),
        stroke: None,
    }];
    let style = TextStyle::body(text).color(brand::HEADER_INK);
    let small = TextStyle::body(if first { 9.5 } else { 8.5 }).color(brand::HEADER_INK);
    let middle = |b: &TextBlock| (band - b.height()) / 2.0;

    let date = engine.plain(date.unwrap_or_default(), small, None);
    let date_x = right_edge - date.width();
    let name_x = brand::MARGIN + indent;
    // Later pages say which report they belong to.
    let name = if first || title.is_empty() {
        brand::PRODUCT_NAME
    } else {
        title
    };
    let name = one_line(engine, name, style.bold(), date_x - name_x - 16.0);
    let (name_y, date_y) = (middle(&name), middle(&date));
    ops.push(Op::text(name, name_x, name_y));
    ops.push(Op::text(date, date_x, date_y));

    let y = brand::PAGE_HEIGHT - 30.0;
    let style = TextStyle::body(8.0).color(brand::INK_MUTED);
    let made = engine.plain(brand::FOOTER_TEXT, style, None);
    let number = engine.plain(&format!("Page {} of {count}", n + 1), style, None);
    let number_x = right_edge - number.width();
    ops.push(Op::rule(brand::MARGIN, y - 5.0, WIDTH));
    ops.push(Op::text(made, brand::MARGIN, y));
    ops.push(Op::text(number, number_x, y));
    ops
}

/// Cut text to one line, with an ellipsis.
fn one_line(engine: &mut TextEngine, text: &str, style: TextStyle, width: f32) -> TextBlock {
    let text: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut keep = text.chars().count().min(200);
    loop {
        let mut short: String = text.chars().take(keep).collect();
        if short.len() < text.len() {
            short = format!("{}…", short.trim_end());
        }
        let block = engine.plain(&short, style, None);
        if block.width() <= width || keep <= 1 {
            return block;
        }
        keep = ((keep as f32 * width / block.width()) as usize).clamp(1, keep - 1);
    }
}

fn fill(color: Rgb) -> Fill {
    Fill {
        paint: rgb::Color::new(color[0], color[1], color[2]).into(),
        opacity: NormalizedF32::ONE,
        rule: Default::default(),
    }
}

fn stroke(color: Rgb, width: f32, dashed: bool) -> Stroke {
    Stroke {
        paint: rgb::Color::new(color[0], color[1], color[2]).into(),
        width,
        line_cap: if dashed {
            LineCap::Butt
        } else {
            LineCap::Round
        },
        line_join: LineJoin::Round,
        dash: dashed.then(|| StrokeDash {
            array: vec![3.0, 2.5],
            offset: 0.0,
        }),
        ..Stroke::default()
    }
}

/// How far a Bézier handle reaches to draw a quarter circle.
const ROUND: f32 = 0.552_284_8;

fn rounded(x: f32, y: f32, w: f32, h: f32, r: f32) -> PathBuilder {
    let r = r.min(w / 2.0).min(h / 2.0);
    let k = r * (1.0 - ROUND);
    let (right, bottom) = (x + w, y + h);
    let mut p = PathBuilder::new();
    p.move_to(x + r, y);
    p.line_to(right - r, y);
    if r > 0.0 {
        p.cubic_to(right - k, y, right, y + k, right, y + r);
    }
    p.line_to(right, bottom - r);
    if r > 0.0 {
        p.cubic_to(right, bottom - k, right - k, bottom, right - r, bottom);
    }
    p.line_to(x + r, bottom);
    if r > 0.0 {
        p.cubic_to(x + k, bottom, x, bottom - k, x, bottom - r);
    }
    p.line_to(x, y + r);
    if r > 0.0 {
        p.cubic_to(x, y + k, x + k, y, x + r, y);
    }
    p.close();
    p
}

fn draw(surface: &mut Surface, path: PathBuilder, fill: Option<Fill>, stroke: Option<Stroke>) {
    if let Some(path) = path.finish() {
        // With neither set the surface would paint black.
        if fill.is_some() || stroke.is_some() {
            surface.set_fill(fill);
            surface.set_stroke(stroke);
            surface.draw_path(&path);
        }
    }
}

fn paint(surface: &mut Surface, engine: &TextEngine, ops: &[Op]) {
    for op in ops {
        match op {
            Op::Text { block, lines, x, y } => {
                for run in engine.glyph_runs(block, lines.clone()) {
                    surface.set_stroke(None);
                    surface.set_fill(Some(fill(run.ink.color)));
                    surface.draw_glyphs(
                        Point::from_xy(x + run.x, y + run.y),
                        &run.glyphs,
                        run.font,
                        TextEngine::source(block),
                        run.size,
                        false,
                    );
                    if run.ink.strike {
                        let mut p = PathBuilder::new();
                        let at = y + run.y - run.size * 0.28;
                        p.move_to(x + run.x, at);
                        p.line_to(x + run.x + run.width, at);
                        draw(surface, p, None, Some(stroke(run.ink.color, 0.7, false)));
                    }
                }
            }
            Op::Box {
                x,
                y,
                w,
                h,
                radius,
                fill: inside,
                stroke: line,
            } => draw(
                surface,
                rounded(*x, *y, *w, *h, *radius),
                inside.map(fill),
                line.map(|(color, width)| stroke(color, width, false)),
            ),
            Op::Line {
                points,
                color,
                width,
                dashed,
            } => {
                let mut p = PathBuilder::new();
                for (n, (x, y)) in points.iter().enumerate() {
                    if n == 0 {
                        p.move_to(*x, *y);
                    } else {
                        p.line_to(*x, *y);
                    }
                }
                draw(surface, p, None, Some(stroke(*color, *width, *dashed)));
            }
            Op::Dot {
                x,
                y,
                radius,
                color,
            } => draw(
                surface,
                rounded(x - radius, y - radius, 2.0 * radius, 2.0 * radius, *radius),
                Some(fill(*color)),
                None,
            ),
            Op::Drawing { drawing, x, y } => {
                let s = drawing.scale;
                surface.push_transform(&Transform::from_row(s, 0.0, 0.0, s, *x, *y));
                paint(surface, engine, &drawing.ops);
                surface.pop();
            }
        }
    }
}

fn paint_logo(surface: &mut Surface, logo: &Logo, x: f32, y: f32, side: f32) {
    draw(
        surface,
        rounded(x, y, side, side, side * 0.24),
        Some(fill(brand::LOGO_BACKGROUND)),
        None,
    );
    // The mark fills most of its square, as in the app.
    let inner = side * 0.78;
    let scale = inner / logo.size;
    let at = (side - inner) / 2.0;
    let mut p = PathBuilder::new();
    for step in &logo.steps {
        match *step {
            Step::Move(a, b) => p.move_to(a, b),
            Step::Line(a, b) => p.line_to(a, b),
            Step::Curve([a, b, c, d, e, f]) => p.cubic_to(a, b, c, d, e, f),
            Step::Close => p.close(),
        }
    }
    surface.push_transform(&Transform::from_row(scale, 0.0, 0.0, scale, x + at, y + at));
    draw(
        surface,
        p,
        None,
        Some(stroke(brand::LOGO_INK, logo.stroke_width, false)),
    );
    surface.pop();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pages(source: &str) -> Vec<Page> {
        let mut engine = TextEngine::new();
        let blocks = markdown::parse(source);
        pages_of(&mut engine, &blocks)
    }

    fn text_on(page: &Page) -> Vec<&str> {
        page.iter()
            .flat_map(|(_, ops)| ops)
            .filter_map(|op| match op {
                Op::Text { block, .. } => Some(TextEngine::source(block)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn nothing_is_painted_below_the_footer_line() {
        let rows: String = (0..300)
            .map(|i| format!("| device-{i} | {} |\n", "word ".repeat(i % 60)))
            .collect();
        let long = "sentence after sentence. ".repeat(900);
        for page in pages(&format!("| a | b |\n|---|---|\n{rows}\n\n{long}\n")) {
            for (y, ops) in page {
                for op in ops {
                    if let Op::Text {
                        block,
                        lines,
                        y: dy,
                        ..
                    } = op
                    {
                        let end = y + dy + lines.len() as f32 * block.line_height();
                        assert!(end <= BOTTOM + 0.5, "{end}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_table_repeats_its_header_on_every_page() {
        let rows: String = (0..200)
            .map(|i| format!("| device-{i} | 192.0.2.1 |\n"))
            .collect();
        let pages = pages(&format!("| Name | Address |\n|---|---|\n{rows}"));
        assert!(pages.len() > 3);
        for page in &pages {
            assert_eq!(text_on(page)[0], "Name");
        }
        let all: Vec<&str> = pages.iter().flat_map(text_on).collect();
        for i in 0..200 {
            assert_eq!(
                all.iter().filter(|t| **t == format!("device-{i}")).count(),
                1
            );
        }
    }

    #[test]
    fn a_heading_is_never_the_last_thing_on_a_page() {
        for filler in 20..60 {
            let source = format!("{}### Heading\n\ntext below\n", "line\n\n".repeat(filler));
            for page in pages(&source) {
                assert_ne!(text_on(&page).last(), Some(&"Heading"), "{filler}");
            }
        }
    }

    #[test]
    fn details_start_a_new_page_unless_they_fit_below_the_summary() {
        let short = pages("## 🟢 Looks safe\n\nfine\n\n### Details\n\none line");
        assert_eq!(short.len(), 1);
        let long = format!(
            "## 🟢 Looks safe\n\nfine\n\n### Details\n\n{}",
            "line\n\n".repeat(60)
        );
        let long = pages(&long);
        assert_eq!(text_on(&long[0]), ["Looks safe", "fine"]);
        assert_eq!(text_on(&long[1])[0], "Details");
    }

    #[test]
    fn a_row_longer_than_a_page_is_split_and_complete() {
        let long = "word ".repeat(6000);
        let pages = pages(&format!("| a | b |\n|---|---|\n| x | {long} |\n"));
        assert!(pages.len() > 2);
        let lines: usize = pages
            .iter()
            .flatten()
            .flat_map(|(_, ops)| ops)
            .filter_map(|op| match op {
                Op::Text { block, lines, .. } if block.lines() > 100 => Some(lines.len()),
                _ => None,
            })
            .sum();
        let whole = pages
            .iter()
            .flatten()
            .flat_map(|(_, ops)| ops)
            .find_map(|op| match op {
                Op::Text { block, .. } if block.lines() > 100 => Some(block.lines()),
                _ => None,
            })
            .unwrap();
        assert_eq!(lines, whole);
    }

    #[test]
    fn a_huge_map_leaves_the_verdict_on_page_one() {
        let devices: String = (0..200)
            .map(|i| format!("D{i}[\"device-{i}\"]\nGW --- D{i}\n"))
            .collect();
        let pages = pages(&format!(
            "## 🟡 Use with caution\n\n```mermaid\ngraph TD\n{devices}class D7 medium\nclassDef medium fill:#f9ab00\n```\n\n### What we recommend\n\nAct.\n\n### Details\n\nx\n"
        ));
        let first = text_on(&pages[0]);
        assert!(first.contains(&"What we recommend") && first.contains(&"device-7"));
        assert!(!first.contains(&"device-8"));
        let all: Vec<&str> = pages.iter().flat_map(text_on).collect();
        for i in 0..200 {
            assert!(all.contains(&format!("device-{i}").as_str()), "{i}");
        }
    }
}
