//! Lays the network map out as a tree: a device on top, what hangs off it in
//! rows below, groups as frames around their members.
//!
//! Boxes have a fixed, readable text size and wrap into more rows when there
//! are many. Lines run only through the gaps between rows and down the left
//! edge, so they never cross a box. A map that would need print too small to
//! read comes back as [`MapView::List`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

use parley::Alignment;

use crate::brand::{self, Rgb};
use crate::layout::{Drawing, Op};
use crate::mermaid::{Edge, Graph};
use crate::text::{TextEngine, TextStyle};

/// More boxes than this never fit one page legibly.
const MAX_BOXES: usize = 60;
/// Most characters of one box; the full text is in the report's tables.
const MAX_LABEL: usize = 220;
/// Smallest the map may be drawn. Its text is 9 pt at full size.
pub(crate) const MIN_SCALE: f32 = 0.8;

const TEXT: f32 = 9.0;
const LINE: f32 = 11.5;
const BOX_PAD: f32 = 7.0;
const BOX_TEXT_MIN: f32 = 74.0;
const BOX_TEXT_MAX: f32 = 100.0;
const COLUMN_GAP: f32 = 14.0;
const ROW_GAP: f32 = 20.0;
const GUTTER: f32 = 14.0;
const FRAME_PAD: f32 = 12.0;

/// One line of the map written as a list.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ListLine {
    pub depth: usize,
    pub text: String,
    /// The colour a box would have had, when it marks a problem.
    pub mark: Option<Rgb>,
}

pub(crate) enum MapView {
    Drawn(Rc<Drawing>),
    /// Too big to draw; how many devices and groups, and the lines to write.
    List(usize, Vec<ListLine>),
}

pub(crate) struct Map {
    pub view: MapView,
    /// Connections the drawing does not show as a line.
    pub notes: Vec<String>,
}

/// The items directly inside one group (or the top level), as a forest.
struct Scope {
    roots: Vec<usize>,
    /// Per item: what hangs below it, and the line that leads there.
    below: HashMap<usize, Vec<(usize, Edge)>>,
}

struct Plan {
    scopes: HashMap<Option<usize>, Scope>,
    notes: Vec<String>,
}

fn one_line(label: &str) -> String {
    label.replace('\n', " · ")
}

/// Path from the top level down to the item, itself included.
fn path(graph: &Graph, item: usize) -> Vec<usize> {
    let mut path = vec![item];
    while let Some(parent) = graph.items[path[path.len() - 1]].parent {
        // Groups cannot loop (the reader refuses that), but a cap is cheap.
        if path.len() > graph.items.len() {
            break;
        }
        path.push(parent);
    }
    path.reverse();
    path
}

fn plan(graph: &Graph) -> Plan {
    let mut members: HashMap<Option<usize>, Vec<usize>> = HashMap::new();
    for (i, item) in graph.items.iter().enumerate() {
        members.entry(item.parent).or_default().push(i);
    }

    // Lift each line to the level where its two ends are neighbours.
    let mut lifted: HashMap<Option<usize>, Vec<(usize, usize, usize)>> = HashMap::new();
    for (n, edge) in graph.edges.iter().enumerate() {
        let (a, b) = (path(graph, edge.from), path(graph, edge.to));
        let shared = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
        // A line from a group to its own member is already shown by the frame.
        if let (Some(&from), Some(&to)) = (a.get(shared), b.get(shared)) {
            let scope = shared.checked_sub(1).map(|i| a[i]);
            lifted.entry(scope).or_default().push((from, to, n));
        }
    }

    let mut notes = Vec::new();
    let mut note = |edge: &Edge| {
        let label = if edge.label.is_empty() {
            String::new()
        } else {
            format!(" ({})", one_line(&edge.label))
        };
        let line = format!(
            "{} → {}{label}",
            one_line(&graph.items[edge.from].label),
            one_line(&graph.items[edge.to].label)
        );
        if !notes.contains(&line) {
            notes.push(line);
        }
    };

    let mut scopes = HashMap::new();
    for (scope, members) in &members {
        let edges = lifted.get(scope).map_or(&[][..], Vec::as_slice);
        let mut has_parent = HashSet::new();
        for (from, to, _) in edges {
            if from != to {
                has_parent.insert(*to);
            }
        }
        let mut out: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
        for (from, to, n) in edges {
            out.entry(*from).or_default().push((*to, *n));
        }

        let mut below: HashMap<usize, Vec<(usize, Edge)>> = HashMap::new();
        let mut roots = Vec::new();
        let mut placed = HashSet::new();
        let mut parent_of: HashMap<usize, usize> = HashMap::new();
        // Starting points first; then whatever is left, which is only part of
        // a loop.
        let starts = members.iter().filter(|m| !has_parent.contains(m));
        for &start in starts.chain(members.iter()) {
            if !placed.insert(start) {
                continue;
            }
            roots.push(start);
            let mut queue = VecDeque::from([start]);
            while let Some(from) = queue.pop_front() {
                for &(to, n) in out.get(&from).map_or(&[][..], Vec::as_slice) {
                    if placed.insert(to) {
                        parent_of.insert(to, from);
                        below
                            .entry(from)
                            .or_default()
                            .push((to, graph.edges[n].clone()));
                        queue.push_back(to);
                    }
                }
            }
        }

        // Which lines does that picture not show?
        for &(from, to, n) in edges {
            let edge = &graph.edges[n];
            let drawn = parent_of.get(&to) == Some(&from);
            let same_label = below
                .get(&from)
                .and_then(|b| b.iter().find(|(i, _)| *i == to))
                .is_some_and(|(_, e)| e.label == edge.label);
            if !drawn || (!same_label && !edge.label.is_empty()) {
                note(edge);
                continue;
            }
            // Drawn to or from a frame, but the source named one member of it.
            for (end, frame) in [(edge.to, to), (edge.from, from)] {
                if end == frame {
                    continue;
                }
                let inside: Vec<usize> = (0..graph.items.len())
                    .filter(|&i| graph.items[i].parent == Some(frame))
                    .collect();
                let named: HashSet<usize> = edges
                    .iter()
                    .filter(|(f, t, _)| (*f, *t) == (from, to))
                    .map(|(_, _, n)| {
                        if end == edge.to {
                            graph.edges[*n].to
                        } else {
                            graph.edges[*n].from
                        }
                    })
                    .collect();
                let all = inside.iter().all(|i| {
                    named.contains(i)
                        || graph
                            .edges
                            .iter()
                            .any(|e| e.to == *i && inside.contains(&e.from))
                });
                if inside.len() > 1 && !all {
                    note(edge);
                    break;
                }
            }
        }
        scopes.insert(*scope, Scope { roots, below });
    }
    Plan { scopes, notes }
}

/// Does this colour mark a problem? Red to yellow does.
fn is_warning(c: Rgb) -> bool {
    let [r, g, b] = c.map(f32::from);
    let (max, min) = (r.max(g).max(b), r.min(g).min(b));
    max - min > 0.25 * max && r >= g && g >= b - 30.0
}

fn luminance(c: Rgb) -> f32 {
    let f = c.map(|v| {
        let v = f32::from(v) / 255.0;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * f[0] + 0.7152 * f[1] + 0.0722 * f[2]
}

/// Ink that reads best on a fill.
fn ink_on(fill: Rgb) -> Rgb {
    let l = luminance(fill);
    let white = 1.05 / (l + 0.05);
    let dark = (l + 0.05) / (luminance(brand::INK) + 0.05);
    if white > 4.5 || white > dark {
        [255, 255, 255]
    } else {
        brand::INK
    }
}

/// Fill, outline and text colour for paper. Warning colours stay as they are;
/// the dark screen colours of everything else become the light default.
fn colors(fill: Option<Rgb>) -> (Rgb, Rgb, Rgb) {
    match fill.filter(|f| is_warning(*f)) {
        Some(fill) => (fill, fill, ink_on(fill)),
        None => (brand::NODE_FILL, brand::NODE_LINE, brand::INK),
    }
}

fn shorten(label: &str) -> String {
    if label.chars().count() <= MAX_LABEL {
        return label.to_string();
    }
    label.chars().take(MAX_LABEL - 1).chain(['…']).collect()
}

/// A drawing, and the x of its topmost box's middle.
struct Placed {
    drawing: Drawing,
    anchor: f32,
    /// One box, with nothing below it.
    single: bool,
}

struct Painter<'a> {
    graph: &'a Graph,
    plan: &'a Plan,
    engine: &'a mut TextEngine,
}

impl Painter<'_> {
    fn device(&mut self, item: usize, width: Option<f32>) -> Drawing {
        let item = &self.graph.items[item];
        let (fill, line, ink) = colors(item.fill);
        let label = shorten(&item.label);
        let (first, rest) = label.split_once('\n').unwrap_or((&label, ""));
        let mut style = TextStyle::body(TEXT).color(ink).align(Alignment::Center);
        style.line_height = LINE;
        let mut blocks = vec![self.engine.plain(first, style.bold(), None)];
        if !rest.is_empty() {
            blocks.push(self.engine.plain(rest, style, None));
        }
        let text = width.unwrap_or_else(|| {
            blocks
                .iter()
                .map(|b| b.width().ceil() + 1.0)
                .fold(BOX_TEXT_MIN, f32::max)
                .min(BOX_TEXT_MAX)
        });
        let mut drawing = Drawing::new(text + 2.0 * BOX_PAD, 0.0);
        let mut y = BOX_PAD;
        let mut ops = Vec::new();
        for mut block in blocks {
            block.fit(text, Alignment::Center);
            let height = block.height();
            ops.push(Op::text(block, BOX_PAD, y));
            y += height;
        }
        drawing.height = y + BOX_PAD;
        drawing.ops.push(Op::Box {
            x: 0.0,
            y: 0.0,
            w: drawing.width,
            h: drawing.height,
            radius: 4.0,
            fill: Some(fill),
            stroke: Some((line, 0.8)),
        });
        drawing.ops.extend(ops);
        drawing
    }

    fn frame(&mut self, group: usize, room: f32) -> Drawing {
        let item = &self.graph.items[group];
        let inner = self.scope(Some(group), room - 2.0 * FRAME_PAD);
        let style = TextStyle::body(TEXT).bold();
        let mut title = self.engine.plain(&shorten(&item.label), style, None);
        let wanted = inner
            .width
            .max(title.width().ceil() + 1.0)
            .min(room - 2.0 * FRAME_PAD);
        title.fit(wanted, Alignment::Start);
        let title_height = title.height() + 6.0;
        let mut drawing = Drawing::new(
            wanted.max(inner.width) + 2.0 * FRAME_PAD,
            title_height + inner.height + 2.0 * FRAME_PAD - 4.0,
        );
        let line = item.fill.filter(|f| is_warning(*f)).unwrap_or(brand::RULE);
        drawing.ops.push(Op::Box {
            x: 0.0,
            y: 0.0,
            w: drawing.width,
            h: drawing.height,
            radius: 6.0,
            fill: Some(brand::PANEL),
            stroke: Some((line, 0.8)),
        });
        drawing
            .ops
            .push(Op::text(title, FRAME_PAD, FRAME_PAD - 4.0));
        let x = (drawing.width - inner.width) / 2.0;
        drawing.add(inner, x, FRAME_PAD - 4.0 + title_height);
        drawing
    }

    fn scope(&mut self, scope: Option<usize>, room: f32) -> Drawing {
        let plan = self.plan;
        let Some(s) = plan.scopes.get(&scope) else {
            return Drawing::new(0.0, 0.0);
        };
        let trees: Vec<Placed> = self.siblings(&s.roots, s, room);
        let rows = pack(trees, room);
        let width = rows.iter().map(|r| r.width).fold(0.0, f32::max);
        let mut out = Drawing::new(width, 0.0);
        for (n, row) in rows.into_iter().enumerate() {
            if n > 0 {
                out.height += COLUMN_GAP;
            }
            let (mut x, y) = ((width - row.width) / 2.0, out.height);
            for placed in row.items {
                let w = placed.drawing.width;
                out.add(placed.drawing, x, y);
                x += w + COLUMN_GAP;
            }
            out.height += row.height;
        }
        out
    }

    /// Draw items next to each other; single devices get one common width.
    fn siblings(&mut self, items: &[usize], scope: &Scope, room: f32) -> Vec<Placed> {
        let single = |i: &usize| !self.graph.items[*i].group && !scope.below.contains_key(i);
        let singles: Vec<usize> = items.iter().copied().filter(single).collect();
        let others: Vec<usize> = items
            .iter()
            .copied()
            .filter(|i| !singles.contains(i))
            .collect();
        let mut width = BOX_TEXT_MIN;
        for &i in &singles {
            width = width.max(self.device(i, None).width - 2.0 * BOX_PAD);
        }
        // Keep the order of `items` within each kind; callers look items up by
        // position, so the order is singles first, then the rest.
        let mut placed: Vec<Placed> = Vec::new();
        for i in singles {
            let drawing = self.device(i, Some(width));
            placed.push(Placed {
                anchor: drawing.width / 2.0,
                drawing,
                single: true,
            });
        }
        for i in others {
            placed.push(self.tree(i, scope, room));
        }
        placed
    }

    /// An item with everything below it.
    fn tree(&mut self, item: usize, scope: &Scope, room: f32) -> Placed {
        let top = if self.graph.items[item].group {
            self.frame(item, room)
        } else {
            self.device(item, None)
        };
        let Some(below) = scope.below.get(&item) else {
            return Placed {
                anchor: top.width / 2.0,
                drawing: top,
                single: false,
            };
        };

        let order: Vec<usize> = below.iter().map(|(i, _)| *i).collect();
        let is_single = |i: &usize| !self.graph.items[*i].group && !scope.below.contains_key(i);
        // Same order as `siblings` returns.
        let (singles, others): (Vec<usize>, Vec<usize>) = order.iter().partition(|i| is_single(i));
        let edges: Vec<&Edge> = singles
            .iter()
            .chain(&others)
            .filter_map(|i| below.iter().find(|(b, _)| *b == *i).map(|(_, e)| e))
            .collect();
        let children = self.siblings(&order, scope, room - GUTTER);
        let rows = pack(children, room - GUTTER);
        let trunk = rows.len() > 1;
        let left = if trunk { GUTTER } else { 0.0 };
        let rows_width = rows.iter().map(|r| r.width).fold(0.0, f32::max);
        let width = top.width.max(rows_width + left);
        let mut middle = if top.width >= rows_width + left {
            width / 2.0
        } else {
            left + rows_width / 2.0
        };
        let mut single_x = middle - rows_width / 2.0;
        if let ([row], false) = (rows.as_slice(), trunk) {
            // Stand over the middle of what the lines lead to, so a single
            // line runs straight down.
            let first = row.items.first().map_or(0.0, |p| p.anchor);
            let last = row
                .items
                .last()
                .map_or(0.0, |p| row.width - p.drawing.width + p.anchor);
            let over = (first + last) / 2.0;
            single_x = (top.width / 2.0 - over).max(0.0);
            middle = single_x + over;
        }
        let width = width.max(middle + top.width / 2.0).max(if trunk {
            0.0
        } else {
            single_x + rows_width
        });

        let mut out = Drawing::new(width, top.height);
        let mut lines = Vec::new();
        let (top_x, top_height) = (middle - top.width / 2.0, top.height);
        out.add(top, top_x, 0.0);
        let mut edges = edges.into_iter();
        let mut trunk_from = None;
        for row in rows {
            // Labels sit on the line just above what it leads to.
            let edges: Vec<&Edge> = edges.by_ref().take(row.items.len()).collect();
            let mut labels = Vec::new();
            let mut label_height = 0.0f32;
            for (edge, placed) in edges.iter().zip(&row.items) {
                let label = (!edge.label.is_empty()).then(|| {
                    let mut style = TextStyle::body(7.5).color(brand::INK_MUTED);
                    style.line_height = 10.0;
                    let mut label = self.engine.plain(&shorten(&edge.label), style, None);
                    label.fit(
                        label.width().ceil().min(placed.drawing.width.max(40.0)) + 1.0,
                        Alignment::Center,
                    );
                    label_height = label_height.max(label.height());
                    label
                });
                labels.push(label);
            }
            let bus = out.height + ROW_GAP / 2.0;
            let gap = if label_height > 0.0 {
                ROW_GAP + label_height + 4.0
            } else {
                ROW_GAP
            };
            let y = out.height + gap;
            let mut x = left + (width - left - row.width) / 2.0;
            if !trunk {
                x = single_x;
            }

            let mut reach = match trunk_from {
                None => vec![middle],
                Some(_) => vec![GUTTER / 2.0],
            };
            if trunk {
                match trunk_from {
                    None => {
                        reach.push(GUTTER / 2.0);
                        trunk_from = Some(bus);
                    }
                    Some(from) => {
                        lines.push(Op::line(vec![(GUTTER / 2.0, from), (GUTTER / 2.0, bus)]));
                        trunk_from = Some(bus);
                    }
                }
            }
            if out.height == top_height {
                lines.push(Op::line(vec![(middle, top_height), (middle, bus)]));
            }
            for ((edge, label), placed) in edges.iter().zip(labels).zip(row.items) {
                let at = x + placed.anchor;
                reach.push(at);
                let mut drop_line = |from: f32, to: f32| {
                    lines.push(Op::Line {
                        points: vec![(at, from), (at, to)],
                        color: brand::NODE_LINE,
                        width: if edge.thick { 1.8 } else { 0.9 },
                        dashed: edge.dotted,
                    });
                };
                if let Some(label) = label {
                    // The words sit in a break in the line.
                    let (w, h) = (label.width(), label.height());
                    let top = y - 5.0 - h;
                    drop_line(bus, top - 1.0);
                    drop_line(top + h + 1.0, y);
                    lines.push(Op::text(label, at - w / 2.0, top));
                } else {
                    drop_line(bus, y);
                }
                let w = placed.drawing.width;
                out.add(placed.drawing, x, y);
                x += w + COLUMN_GAP;
            }
            let from = reach.iter().copied().fold(f32::MAX, f32::min);
            let to = reach.iter().copied().fold(f32::MIN, f32::max);
            if to > from {
                lines.push(Op::line(vec![(from, bus), (to, bus)]));
            }
            out.height = y + row.height;
        }
        out.ops.extend(lines);
        Placed {
            drawing: out,
            anchor: middle,
            single: false,
        }
    }
}

struct Row {
    items: Vec<Placed>,
    width: f32,
    height: f32,
}

/// Put drawings into rows no wider than `room`. Single boxes come before the
/// rest (see `siblings`) and get rows of their own, unless one row takes all.
fn pack(mut items: Vec<Placed>, room: f32) -> Vec<Row> {
    let all: f32 = items.iter().map(|i| i.drawing.width + COLUMN_GAP).sum();
    if all - COLUMN_GAP <= room {
        return fill_rows(items, room, usize::MAX);
    }
    let others = items.split_off(items.iter().take_while(|i| i.single).count());
    // Even rows look calmer than a full one followed by a single box.
    let width = items.first().map_or(1.0, |i| i.drawing.width);
    let fit = (((room + COLUMN_GAP) / (width + COLUMN_GAP)) as usize).max(1);
    let per_row = items
        .len()
        .div_ceil(items.len().div_ceil(fit).max(1))
        .max(1);
    let mut rows = fill_rows(items, room, per_row);
    rows.extend(fill_rows(others, room, usize::MAX));
    rows
}

fn fill_rows(items: Vec<Placed>, room: f32, per_row: usize) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    for item in items {
        let (w, h) = (item.drawing.width, item.drawing.height);
        match rows.last_mut() {
            Some(row) if row.items.len() < per_row && row.width + COLUMN_GAP + w <= room => {
                row.width += COLUMN_GAP + w;
                row.height = row.height.max(h);
                row.items.push(item);
            }
            _ => rows.push(Row {
                items: vec![item],
                width: w,
                height: h,
            }),
        }
    }
    rows
}

/// The same tree as indented lines. Walks with its own stack: a chain of
/// thousands of devices must not overflow the program's.
fn list(graph: &Graph, plan: &Plan) -> Vec<ListLine> {
    let mut out = Vec::new();
    let mut stack: Vec<(Option<usize>, usize, usize)> = Vec::new();
    let push_all = |stack: &mut Vec<_>, scope: Option<usize>, items: Vec<usize>, depth: usize| {
        stack.extend(items.into_iter().rev().map(|i| (scope, i, depth)));
    };
    if let Some(top) = plan.scopes.get(&None) {
        push_all(&mut stack, None, top.roots.clone(), 0);
    }
    while let Some((scope, item, depth)) = stack.pop() {
        let it = &graph.items[item];
        out.push(ListLine {
            depth,
            text: one_line(&it.label),
            mark: it.fill.filter(|f| is_warning(*f)),
        });
        if let Some(below) = plan.scopes.get(&scope).and_then(|s| s.below.get(&item)) {
            push_all(
                &mut stack,
                scope,
                below.iter().map(|(i, _)| *i).collect(),
                depth + 1,
            );
        }
        if let Some(inner) = plan.scopes.get(&Some(item)) {
            push_all(&mut stack, Some(item), inner.roots.clone(), depth + 1);
        }
    }
    out
}

pub(crate) fn build(graph: &Graph, engine: &mut TextEngine, width: f32, height: f32) -> Map {
    let plan = plan(graph);
    let mut drawn: Option<Drawing> = None;
    if graph.items.len() <= MAX_BOXES {
        // A wide map that is shrunk a little can be much less tall than one
        // that wraps at the page's width. Take the first that is small enough
        // to leave the rest of the summary its place, else the lowest.
        for scale in [1.0, 0.9, MIN_SCALE] {
            let drawing = Painter {
                graph,
                plan: &plan,
                engine,
            }
            .scope(None, width / scale);
            let Some(drawing) = drawing.scaled_to(width, height, MIN_SCALE) else {
                continue;
            };
            let tall = drawing.height * drawing.scale;
            // Smaller print has to buy a real gain.
            if drawn
                .as_ref()
                .is_none_or(|d| tall < 0.9 * d.height * d.scale)
            {
                drawn = Some(drawing);
            }
            if tall <= height * 0.45 {
                break;
            }
        }
    }
    Map {
        view: match drawn {
            Some(drawing) => MapView::Drawn(Rc::new(drawing)),
            None => MapView::List(graph.items.len(), list(graph, &plan)),
        },
        notes: plan.notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mermaid::parse;

    fn map(source: &str) -> Map {
        build(
            &parse(source).unwrap(),
            &mut TextEngine::new(),
            516.0,
            640.0,
        )
    }

    fn boxes(map: &Map) -> Vec<(f32, f32, f32, f32)> {
        let MapView::Drawn(d) = &map.view else {
            panic!("not drawn")
        };
        d.ops
            .iter()
            .filter_map(|op| match op {
                Op::Box {
                    x,
                    y,
                    w,
                    h,
                    stroke: Some(_),
                    ..
                } => Some((*x, *y, *w, *h)),
                _ => None,
            })
            .collect()
    }

    fn star(n: usize) -> String {
        let mut s = String::from("graph TD\nYOU[\"Your device<br/>192.0.2.2\"] --> GW[Router]\n");
        for i in 0..n {
            s.push_str(&format!(
                "D{i}[\"device-{i}<br/>192.0.2.{i}\"]\nGW --- D{i}\n"
            ));
        }
        s
    }

    #[test]
    fn boxes_never_overlap_and_lines_never_cross_one() {
        for n in [1, 3, 5, 12, 20] {
            let map = map(&star(n));
            let all = boxes(&map);
            assert_eq!(all.len(), n + 2);
            for (i, a) in all.iter().enumerate() {
                for b in &all[i + 1..] {
                    let apart = a.0 + a.2 <= b.0 + 0.1
                        || b.0 + b.2 <= a.0 + 0.1
                        || a.1 + a.3 <= b.1 + 0.1
                        || b.1 + b.3 <= a.1 + 0.1;
                    assert!(apart, "{n}: {a:?} {b:?}");
                }
            }
            let MapView::Drawn(d) = &map.view else {
                unreachable!()
            };
            assert!(d.width <= 516.0);
            for op in &d.ops {
                let Op::Line { points, .. } = op else {
                    continue;
                };
                let (lo, hi) = (
                    (points[0].0.min(points[1].0), points[0].1.min(points[1].1)),
                    (points[0].0.max(points[1].0), points[0].1.max(points[1].1)),
                );
                for b in &all {
                    let inside = hi.0 > b.0 + 0.2
                        && lo.0 < b.0 + b.2 - 0.2
                        && hi.1 > b.1 + 0.2
                        && lo.1 < b.1 + b.3 - 0.2;
                    assert!(!inside, "{n}: line {points:?} crosses {b:?}");
                }
            }
        }
    }

    #[test]
    fn two_hundred_devices_become_a_list_with_every_one_of_them() {
        let map = map(&star(200));
        let MapView::List(count, lines) = map.view else {
            panic!("drawn")
        };
        assert_eq!(count, 202);
        assert_eq!(lines.len(), 202);
        assert_eq!(lines[1].depth, 1);
        assert!(lines.iter().any(|l| l.text == "device-199 · 192.0.2.199"));
    }

    #[test]
    fn a_very_long_chain_does_not_overflow() {
        let chain: String = (0..3000)
            .map(|i| format!("N{i} --> N{}\n", i + 1))
            .collect();
        let MapView::List(count, lines) = map(&format!("graph TD\n{chain}")).view else {
            panic!("drawn")
        };
        assert_eq!((count, lines.len()), (3001, 3001));
    }

    #[test]
    fn lines_the_tree_cannot_show_are_written_down() {
        let m = map("graph TD\nA --> B\nA --> C\nB -->|reuses password| C\nC --> A");
        assert_eq!(m.notes, ["B → C (reuses password)", "C → A"]);
        // One member of a group is named: the frame alone would not say which.
        let m = map("graph TD\nA[me] --> H1\nsubgraph LAN\nH1[\"first\"]\nH2[\"second\"]\nend");
        assert_eq!(m.notes, ["me → first"]);
        // The device everything else in the group hangs off needs no note.
        let m = map("graph TD\nA --> H1\nsubgraph LAN\nH1 --> H2\nH1 --> H3\nend");
        assert!(m.notes.is_empty(), "{:?}", m.notes);
    }

    #[test]
    fn screen_colours_turn_light_and_warnings_stay() {
        assert_eq!(colors(Some([0x1e, 0x40, 0xaf])).0, brand::NODE_FILL);
        assert_eq!(colors(Some([0x37, 0x41, 0x51])).0, brand::NODE_FILL);
        assert_eq!(colors(None).2, brand::INK);
        for (fill, ink) in [
            ([0xd9, 0x30, 0x25], [255, 255, 255]),
            ([0xf9, 0xab, 0x00], brand::INK),
            ([0xfd, 0xe2, 0x93], brand::INK),
            ([0xe8, 0x71, 0x0a], brand::INK),
        ] {
            assert_eq!(colors(Some(fill)), (fill, fill, ink));
        }
    }

    #[test]
    fn a_huge_name_is_shortened_on_the_map() {
        let m = map(&format!("graph TD\nA[\"{}\"] --> B", "x".repeat(20_000)));
        assert!(matches!(m.view, MapView::Drawn(_)));
    }
}
