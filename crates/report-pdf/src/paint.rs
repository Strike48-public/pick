//! The few shapes a page is made of, and how they are put into the PDF.

use std::rc::Rc;

use krilla::color::rgb;
use krilla::geom::{PathBuilder, Point, Transform};
use krilla::num::NormalizedF32;
use krilla::paint::{Fill, LineCap, LineJoin, Stroke, StrokeDash};
use krilla::surface::Surface;

use crate::brand::{self, Rgb};
use crate::logo::{Logo, Step};
use crate::text::{TextBlock, TextEngine};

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

    pub(crate) fn rule(x: f32, y: f32, width: f32) -> Self {
        Op::Line {
            points: vec![(x, y), (x + width, y)],
            color: brand::RULE,
            width: 0.6,
            dashed: false,
        }
    }

    pub(crate) fn shift(&mut self, dx: f32, dy: f32) {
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

pub(crate) fn paint(surface: &mut Surface, engine: &TextEngine, ops: &[Op]) {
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

pub(crate) fn paint_logo(surface: &mut Surface, logo: &Logo, x: f32, y: f32, side: f32) {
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
