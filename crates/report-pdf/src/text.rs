//! Fonts and lines of text.
//!
//! The built-in fonts cover Latin, Greek and Cyrillic. Other scripts use a font
//! of the user's computer. A character no font has is written as its code
//! (`[U+1F5A8]`), so it is never silently missing.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;

use fontique::{Blob, Collection, CollectionOptions, FontInfoOverride, SourceCache};
use krilla::text::{Font, GlyphId, KrillaGlyph, Tag};
use parley::layout::Run;
use parley::{
    Alignment, FontContext, FontFamily, FontFamilyName, FontWeight, Layout, LayoutContext,
    LineHeight, OverflowWrap, StyleProperty,
};

use crate::brand::{self, Rgb};
use crate::markdown::{Span, Status};

const SANS: &str = "Pick Report Sans";
const MONO: &str = "Pick Report Mono";

/// How a run of glyphs is painted.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct Ink {
    pub color: Rgb,
    pub strike: bool,
    /// A status dot: drawn larger than the text around it, in the same space.
    pub dot: bool,
}

/// How much larger.
const DOT: f32 = 1.7;
/// Height of a bullet's middle above the baseline, in ems.
const BULLET_MIDDLE: f32 = 0.35;

/// Base look of a block; spans only change weight, colour and family.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TextStyle {
    pub size: f32,
    pub line_height: f32,
    pub bold: bool,
    pub mono: bool,
    pub color: Rgb,
    pub align: Alignment,
}

impl TextStyle {
    pub(crate) fn body(size: f32) -> Self {
        Self {
            size,
            line_height: (size * 1.45).round(),
            bold: false,
            mono: false,
            color: brand::INK,
            align: Alignment::Start,
        }
    }

    pub(crate) fn bold(self) -> Self {
        Self { bold: true, ..self }
    }

    pub(crate) fn color(self, color: Rgb) -> Self {
        Self { color, ..self }
    }

    pub(crate) fn align(self, align: Alignment) -> Self {
        Self { align, ..self }
    }
}

/// Text broken into lines.
pub(crate) struct TextBlock {
    layout: Layout<Ink>,
    text: String,
    line_height: f32,
}

impl TextBlock {
    pub(crate) fn lines(&self) -> usize {
        self.layout.len()
    }

    pub(crate) fn line_height(&self) -> f32 {
        self.line_height
    }

    pub(crate) fn height(&self) -> f32 {
        self.lines() as f32 * self.line_height
    }

    pub(crate) fn width(&self) -> f32 {
        self.layout.width()
    }

    /// Narrowest width without cutting a word, and width on a single line.
    pub(crate) fn content_widths(&self) -> (f32, f32) {
        let w = self.layout.calculate_content_widths();
        (w.min, w.max)
    }

    /// Break the lines again for another width.
    pub(crate) fn fit(&mut self, width: f32, align: Alignment) {
        self.layout.set_alignment(align, Default::default());
        self.layout.break_all_lines(Some(width.max(1.0)));
    }
}

/// Font file, face in it, and variation axes.
type FontKey = (u64, u32, Vec<([u8; 4], u32)>);

pub(crate) struct TextEngine {
    fonts: FontContext,
    layouts: LayoutContext<Ink>,
    cache: RefCell<HashMap<FontKey, Option<Font>>>,
}

pub(crate) fn status_color(status: Status) -> Rgb {
    match status {
        Status::Red => brand::STATUS_RED,
        Status::Orange => brand::STATUS_ORANGE,
        Status::Amber => brand::STATUS_AMBER,
        Status::Green => brand::STATUS_GREEN,
        Status::Blue => brand::STATUS_BLUE,
        Status::Grey => brand::STATUS_GREY,
    }
}

/// Characters that would hide or reorder other text. On a hostile network a
/// device name can use them to look like something else, so they are shown.
fn is_deceptive(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}'
        | '\u{061c}' | '\u{200b}' | '\u{2060}'..='\u{2064}' | '\u{feff}' | '\u{00ad}'
        | '\u{e0000}'..='\u{e007f}')
        || (c.is_control() && c != '\n')
}

fn code_point(c: char) -> String {
    format!("[U+{:04X}]", c as u32)
}

fn readable(text: &str, missing: &BTreeSet<char>) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\t' => out.push_str("    "),
            '\r' => {}
            '\u{2028}' | '\u{2029}' | '\u{0085}' => out.push('\n'),
            c if is_deceptive(c) || missing.contains(&c) => out.push_str(&code_point(c)),
            c => out.push(c),
        }
    }
    out
}

impl TextEngine {
    pub(crate) fn new() -> Self {
        let mut collection = Collection::new(CollectionOptions {
            shared: false,
            system_fonts: true,
        });
        for (data, family, weight) in [
            (brand::FONT_REGULAR, SANS, 400.0),
            (brand::FONT_BOLD, SANS, 600.0),
            (brand::FONT_MONO, MONO, 400.0),
        ] {
            collection.register_fonts(
                Blob::new(Arc::new(data)),
                Some(FontInfoOverride {
                    family_name: Some(family),
                    weight: Some(FontWeight::new(weight)),
                    ..Default::default()
                }),
            );
        }
        Self {
            fonts: FontContext {
                collection,
                source_cache: SourceCache::default(),
            },
            layouts: LayoutContext::new(),
            cache: RefCell::default(),
        }
    }

    pub(crate) fn plain(&mut self, text: &str, style: TextStyle, width: Option<f32>) -> TextBlock {
        let span = Span {
            text: text.to_string(),
            ..Span::default()
        };
        self.layout(&[span], style, width)
    }

    pub(crate) fn layout(
        &mut self,
        spans: &[Span],
        style: TextStyle,
        width: Option<f32>,
    ) -> TextBlock {
        let mut missing = BTreeSet::new();
        let mut block = self.build(spans, style, width, &missing);
        // Writing out the codes needs only built-in characters, so one more
        // pass is enough.
        self.find_missing(&block, &mut missing);
        if !missing.is_empty() {
            block = self.build(spans, style, width, &missing);
        }
        block
    }

    fn build(
        &mut self,
        spans: &[Span],
        style: TextStyle,
        width: Option<f32>,
        missing: &BTreeSet<char>,
    ) -> TextBlock {
        let mut text = String::new();
        let mut ranges = Vec::with_capacity(spans.len());
        for span in spans {
            let start = text.len();
            text.push_str(&readable(&span.text, missing));
            ranges.push(start..text.len());
        }

        let family =
            |mono: bool| {
                StyleProperty::<Ink>::FontFamily(FontFamily::Single(FontFamilyName::named(
                    if mono { MONO } else { SANS },
                )))
            };
        let mut b = self
            .layouts
            .ranged_builder(&mut self.fonts, &text, 1.0, false);
        b.push_default(family(style.mono));
        b.push_default(StyleProperty::FontSize(style.size));
        b.push_default(StyleProperty::LineHeight(LineHeight::Absolute(
            style.line_height,
        )));
        b.push_default(StyleProperty::OverflowWrap(OverflowWrap::BreakWord));
        b.push_default(StyleProperty::FontWeight(FontWeight::new(if style.bold {
            600.0
        } else {
            400.0
        })));
        b.push_default(StyleProperty::Brush(Ink {
            color: style.color,
            ..Ink::default()
        }));
        for (span, range) in spans.iter().zip(ranges) {
            if range.is_empty() {
                continue;
            }
            if span.bold {
                b.push(
                    StyleProperty::FontWeight(FontWeight::new(600.0)),
                    range.clone(),
                );
            }
            if span.code && !style.mono {
                b.push(family(true), range.clone());
                b.push(StyleProperty::FontSize(style.size * 0.93), range.clone());
            }
            let color = match span.status {
                Some(status) => status_color(status),
                None if span.muted => brand::INK_MUTED,
                None => style.color,
            };
            b.push(
                StyleProperty::Brush(Ink {
                    color,
                    strike: span.strike,
                    dot: span.status.is_some() && span.text == "•",
                }),
                range,
            );
        }
        let mut layout = b.build(&text);
        layout.set_alignment(style.align, Default::default());
        layout.break_all_lines(width);
        TextBlock {
            layout,
            text,
            line_height: style.line_height,
        }
    }

    fn find_missing(&self, block: &TextBlock, missing: &mut BTreeSet<char>) {
        for line in block.layout.lines() {
            for run in line.runs() {
                let usable = self.font(&run).is_some();
                for cluster in run.clusters() {
                    if usable && cluster.glyphs().all(|g| g.id != 0) {
                        continue;
                    }
                    let text = block.text.get(cluster.text_range()).unwrap_or_default();
                    missing.extend(text.chars().filter(|c| !c.is_whitespace() && !c.is_ascii()));
                }
            }
        }
    }

    /// The font a run was shaped with. System fonts are often variable: one
    /// file for all weights, which draws its thinnest unless told otherwise.
    fn font(&self, run: &Run<Ink>) -> Option<Font> {
        let data = run.font();
        let synthesis = run.synthesis();
        let axes: Vec<([u8; 4], u32)> = synthesis
            .variation_settings()
            .iter()
            .map(|(tag, value)| (tag.to_be_bytes(), value.to_bits()))
            .collect();
        self.cache
            .borrow_mut()
            .entry((data.data.id(), data.index, axes))
            .or_insert_with_key(|(_, _, axes)| {
                let axes: Vec<(Tag, f32)> = axes
                    .iter()
                    .map(|(tag, value)| (Tag::new(tag), f32::from_bits(*value)))
                    .collect();
                let (bytes, _) = data.data.clone().into_raw_parts();
                Font::new_variable(bytes.into(), data.index, &axes)
            })
            .clone()
    }

    /// Glyph runs of some lines, with positions relative to the first of them.
    pub(crate) fn glyph_runs(&self, block: &TextBlock, lines: Range<usize>) -> Vec<GlyphRun> {
        let mut out: Vec<GlyphRun> = Vec::new();
        let first = lines.start;
        for index in lines {
            let Some(line) = block.layout.get(index) else {
                break;
            };
            let metrics = line.metrics();
            let y = metrics.baseline - first as f32 * block.line_height;
            let mut x = metrics.offset;
            for run in line.runs() {
                let Some(font) = self.font(&run) else {
                    continue;
                };
                let size = run.font_size();
                let mut style = None;
                for cluster in run.visual_clusters() {
                    let range = cluster.text_range();
                    if cluster.is_ligature_continuation() {
                        if let Some(glyph) = out.last_mut().and_then(|r| r.glyphs.last_mut()) {
                            glyph.text_range.end = glyph.text_range.end.max(range.end);
                        }
                        continue;
                    }
                    let index = cluster.style_index();
                    for glyph in cluster.glyphs() {
                        if style != Some(index) {
                            style = Some(index);
                            out.push(GlyphRun {
                                font: font.clone(),
                                size,
                                x,
                                y,
                                width: 0.0,
                                ink: block.layout.styles()[index as usize].brush,
                                glyphs: Vec::new(),
                            });
                        }
                        if let Some(run) = out.last_mut() {
                            run.glyphs.push(KrillaGlyph::new(
                                GlyphId::new(glyph.id),
                                glyph.advance / size,
                                glyph.x / size,
                                glyph.y / size,
                                0.0,
                                range.clone(),
                                None,
                            ));
                            run.width += glyph.advance;
                        }
                        x += glyph.advance;
                    }
                }
            }
        }
        for run in out.iter_mut().filter(|r| r.ink.dot) {
            run.x -= run.width * (DOT - 1.0) / 2.0;
            run.y += run.size * BULLET_MIDDLE * (DOT - 1.0);
            run.size *= DOT;
        }
        out
    }

    pub(crate) fn source(block: &TextBlock) -> &str {
        &block.text
    }
}

/// Glyphs of one font, size and ink on one line.
pub(crate) struct GlyphRun {
    pub font: Font,
    pub size: f32,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub ink: Ink,
    pub glyphs: Vec<KrillaGlyph>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_and_reordering_characters_are_shown() {
        let none = BTreeSet::new();
        assert_eq!(
            readable("a\u{202e}b\u{200b}c\u{7}", &none),
            "a[U+202E]b[U+200B]c[U+0007]"
        );
        assert_eq!(readable("a\tb\r\nc", &none), "a    b\nc");
    }

    #[test]
    fn a_character_no_font_has_is_written_as_its_code() {
        let mut engine = TextEngine::new();
        // A private-use character: no font is expected to have it.
        let block = engine.plain("x\u{10fffd}y", TextStyle::body(10.0), None);
        assert_eq!(block.text, "x[U+10FFFD]y");
    }

    #[test]
    fn a_long_word_is_broken_to_fit() {
        let mut engine = TextEngine::new();
        let block = engine.plain(&"x".repeat(400), TextStyle::body(10.0), Some(100.0));
        assert!(block.width() <= 100.0);
        assert!(block.lines() > 10);
    }
}
