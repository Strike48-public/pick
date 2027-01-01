//! Reads the part of mermaid's flowchart language that scan reports use.
//!
//! The app draws the map with mermaid's own script inside a browser view, in
//! dark colours and with HTML labels. None of that carries over to a PDF, and
//! it is not there at all when the script could not be loaded. So the PDF draws
//! the map itself, from the same source text. A line this reader does not
//! understand is reported in [`Graph::unread`] and shown as text.

use std::collections::HashMap;

use crate::brand::Rgb;
use crate::markdown::html_to_text;

/// Statements read from one diagram; anything after that is left as text.
const MAX_STATEMENTS: usize = 4000;

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Item {
    pub id: String,
    /// What the box says. Lines are separated by `\n`.
    pub label: String,
    /// The group it sits in, as an index into [`Graph::items`].
    pub parent: Option<usize>,
    /// True for a `subgraph`: a frame around other items.
    pub group: bool,
    /// Fill colour asked for by the source, if any.
    pub fill: Option<Rgb>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Edge {
    pub from: usize,
    pub to: usize,
    pub label: String,
    pub dotted: bool,
    pub thick: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Graph {
    pub items: Vec<Item>,
    pub edges: Vec<Edge>,
    /// Source lines that could not be read.
    pub unread: Vec<String>,
}

#[derive(Default)]
struct Reader {
    graph: Graph,
    by_id: HashMap<String, usize>,
    groups: Vec<usize>,
    class_fill: HashMap<String, Rgb>,
    /// `class` lines may come before or after the `classDef` they use.
    class_of: Vec<(String, String)>,
    style_fill: Vec<(String, Rgb)>,
}

/// One box as written in a statement.
struct Mention {
    id: String,
    label: Option<String>,
    class: Option<String>,
}

struct Link {
    label: String,
    dotted: bool,
    thick: bool,
    hidden: bool,
}

/// `None` when this is not a flowchart (for example a sequence diagram) or has
/// nothing to draw.
pub(crate) fn parse(source: &str) -> Option<Graph> {
    let mut statements = split_statements(source).into_iter();
    let first = statements.find(|s| !s.starts_with("%%"))?;
    let mut words = first.split_whitespace();
    if !matches!(words.next(), Some("graph" | "flowchart" | "flowchart-elk")) {
        return None;
    }

    let mut r = Reader::default();
    for (n, statement) in statements.enumerate() {
        if n >= MAX_STATEMENTS || !r.statement(&statement) {
            r.graph.unread.push(statement);
        }
    }
    r.finish()
}

/// Lines, and `;`-separated statements within a line. A `;` inside quotes or
/// brackets belongs to a label.
fn split_statements(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut depth = 0i32;
    for c in source.chars() {
        match c {
            '"' => quoted = !quoted,
            '[' | '(' | '{' if !quoted => depth += 1,
            ']' | ')' | '}' if !quoted => depth -= 1,
            _ => {}
        }
        if c == '\n' || (c == ';' && !quoted && depth <= 0) {
            out.push(std::mem::take(&mut current));
            quoted = false;
            depth = 0;
        } else {
            current.push(c);
        }
    }
    out.push(current);
    out.iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

impl Reader {
    /// False when the statement was not understood; nothing is kept of it then.
    fn statement(&mut self, statement: &str) -> bool {
        let (word, rest) = statement
            .split_once(char::is_whitespace)
            .map_or((statement, ""), |(w, r)| (w, r.trim()));
        match word {
            _ if statement.starts_with("%%") => true,
            // Presentation only; says nothing about the network.
            "direction" | "linkStyle" | "click" | "accTitle:" | "accDescr:" => true,
            "subgraph" => self.open_group(rest),
            "end" if rest.is_empty() => self.groups.pop().is_some(),
            "classDef" => {
                let (names, props) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
                if let Some(fill) = fill_of(props) {
                    for name in names.split(',') {
                        self.class_fill.insert(name.trim().to_string(), fill);
                    }
                }
                true
            }
            "class" => {
                let (ids, class) = rest.rsplit_once(char::is_whitespace).unwrap_or((rest, ""));
                for id in ids.split(',') {
                    self.class_of
                        .push((id.trim().to_string(), class.trim().to_string()));
                }
                true
            }
            "style" => {
                let (ids, props) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
                if let Some(fill) = fill_of(props) {
                    for id in ids.split(',') {
                        self.style_fill.push((id.trim().to_string(), fill));
                    }
                }
                true
            }
            _ => self.chain(statement),
        }
    }

    fn open_group(&mut self, rest: &str) -> bool {
        let mut cursor = Cursor(rest);
        let (id, label) = match cursor.mention() {
            Some(m) if cursor.0.trim().is_empty() => {
                (m.id.clone(), m.label.unwrap_or_else(|| m.id.clone()))
            }
            // `subgraph Office network` and `subgraph "Office network"`.
            _ => {
                let label = clean_label(rest);
                (label.clone(), label)
            }
        };
        let index = self.item(&id);
        let item = &mut self.graph.items[index];
        item.group = true;
        item.label = label;
        // A group that is named inside itself would make a loop.
        if self.groups.contains(&index) {
            return false;
        }
        if item.parent.is_none() {
            item.parent = self.groups.last().copied();
        }
        self.groups.push(index);
        true
    }

    fn item(&mut self, id: &str) -> usize {
        if let Some(&index) = self.by_id.get(id) {
            return index;
        }
        let index = self.graph.items.len();
        self.graph.items.push(Item {
            id: id.to_string(),
            label: id.to_string(),
            ..Item::default()
        });
        self.by_id.insert(id.to_string(), index);
        index
    }

    /// `A["x"] --> B & C -->|label| D`
    fn chain(&mut self, statement: &str) -> bool {
        let mut cursor = Cursor(statement);
        let mut steps: Vec<(Option<Link>, Vec<Mention>)> = Vec::new();
        let mut link = None;
        loop {
            let mut mentions = Vec::new();
            loop {
                let Some(mention) = cursor.mention() else {
                    return false;
                };
                mentions.push(mention);
                cursor.skip_space();
                match cursor.0.strip_prefix('&') {
                    Some(rest) => cursor.0 = rest,
                    None => break,
                }
            }
            steps.push((link.take(), mentions));
            if cursor.0.is_empty() {
                break;
            }
            link = cursor.link();
            if link.is_none() {
                return false;
            }
        }

        let mut previous: Vec<usize> = Vec::new();
        for (link, mentions) in steps {
            let current: Vec<usize> = mentions.into_iter().map(|m| self.mention(m)).collect();
            if let Some(link) = link.filter(|l| !l.hidden) {
                for &from in &previous {
                    for &to in &current {
                        self.graph.edges.push(Edge {
                            from,
                            to,
                            label: link.label.clone(),
                            dotted: link.dotted,
                            thick: link.thick,
                        });
                    }
                }
            }
            previous = current;
        }
        true
    }

    fn mention(&mut self, mention: Mention) -> usize {
        let index = self.item(&mention.id);
        let group = self.groups.last().copied();
        let item = &mut self.graph.items[index];
        if let Some(label) = mention.label {
            item.label = label;
        }
        if item.parent.is_none() && !item.group && group != Some(index) {
            item.parent = group;
        }
        if let Some(class) = mention.class {
            self.class_of.push((mention.id, class));
        }
        index
    }

    fn finish(mut self) -> Option<Graph> {
        if let Some(fill) = self.class_fill.get("default") {
            for item in self.graph.items.iter_mut().filter(|i| !i.group) {
                item.fill = Some(*fill);
            }
        }
        for (id, class) in &self.class_of {
            if let (Some(&i), Some(&fill)) = (self.by_id.get(id), self.class_fill.get(class)) {
                self.graph.items[i].fill = Some(fill);
            }
        }
        for (id, fill) in &self.style_fill {
            if let Some(&i) = self.by_id.get(id) {
                self.graph.items[i].fill = Some(*fill);
            }
        }
        (!self.graph.items.is_empty()).then_some(self.graph)
    }
}

/// What is left of a statement.
struct Cursor<'a>(&'a str);

/// Opening and closing marks of a box. Longer ones first.
const SHAPES: [(&str, &str); 14] = [
    ("(((", ")))"),
    ("([", "])"),
    ("((", "))"),
    ("[[", "]]"),
    ("[(", ")]"),
    ("[/", "/]"),
    ("[\\", "\\]"),
    ("[/", "\\]"),
    ("[\\", "/]"),
    ("{{", "}}"),
    ("[", "]"),
    ("(", ")"),
    ("{", "}"),
    (">", "]"),
];

impl Cursor<'_> {
    fn skip_space(&mut self) {
        self.0 = self.0.trim_start();
    }

    /// `id`, `id["label"]`, `id:::class`
    fn mention(&mut self) -> Option<Mention> {
        self.skip_space();
        let text = self.0;
        let mut end = 0;
        for (i, c) in text.char_indices() {
            let after = &text[i..];
            let starts_link = ["--", "-.", "=="].iter().any(|l| after.starts_with(l));
            if starts_link || !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '#')) {
                break;
            }
            end = i + c.len_utf8();
        }
        if end == 0 {
            return None;
        }
        let id = text[..end].to_string();
        self.0 = &text[end..];
        let label = self.shape()?;
        let mut class = None;
        if let Some(rest) = self.0.strip_prefix(":::") {
            let end = rest
                .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-')))
                .unwrap_or(rest.len());
            class = Some(rest[..end].to_string());
            self.0 = &rest[end..];
        }
        Some(Mention { id, label, class })
    }

    /// `Some(None)` when there is no label, `None` when it is malformed.
    fn shape(&mut self) -> Option<Option<String>> {
        // `subgraph id [label]` has a space there; boxes do not.
        let text = self.0;
        let spaced = text.trim_start();
        let text = if spaced.starts_with('[') {
            spaced
        } else {
            text
        };
        if !text.starts_with(['[', '(', '{', '>']) {
            return Some(None);
        }
        for (open, close) in SHAPES {
            let Some(inner) = text.strip_prefix(open) else {
                continue;
            };
            let (label, after) = if let Some(quoted) = inner.trim_start().strip_prefix('"') {
                let Some(end) = quoted.find('"') else {
                    continue;
                };
                (&quoted[..end], quoted[end + 1..].trim_start())
            } else {
                let Some(end) = inner.find(close) else {
                    continue;
                };
                (&inner[..end], &inner[end..])
            };
            if let Some(rest) = after.strip_prefix(close) {
                self.0 = rest;
                return Some(Some(clean_label(label)));
            }
        }
        None
    }

    /// `-->`, `---`, `-.->`, `==>`, `-->|text|`, `-- text -->`
    fn link(&mut self) -> Option<Link> {
        self.skip_space();
        let text = self.0.strip_prefix('<').unwrap_or(self.0);
        if let Some(rest) = text.strip_prefix("~~~") {
            self.0 = rest.trim_start_matches('~');
            return Some(Link {
                label: String::new(),
                dotted: false,
                thick: false,
                hidden: true,
            });
        }
        let line = |s: &str| s.len() - s.trim_start_matches(['-', '=', '.']).len();
        let length = line(text);
        if length < 2 {
            return None;
        }
        let (mark, rest) = text.split_at(length);
        let dotted = mark.contains('.');
        let thick = mark.starts_with('=');
        let mut label = String::new();
        if let Some(after) = head(rest) {
            self.0 = after;
        } else if length == 2 {
            // `-- text -->`: the text runs up to the second half of the line.
            let close = [" --", " ==", " .-", " -.", "--", "==", ".-"]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()?;
            label = clean_label(&rest[..close]);
            let second = rest[close..].trim_start();
            let length = line(second);
            self.0 = head(&second[length..]).unwrap_or(&second[length..]);
        } else {
            self.0 = rest;
        }
        if let Some(rest) = self.0.trim_start().strip_prefix('|') {
            let end = rest.find('|')?;
            label = clean_label(&rest[..end]);
            self.0 = &rest[end + 1..];
        }
        Some(Link {
            label,
            dotted,
            thick,
            hidden: false,
        })
    }
}

/// Skip an arrow head. `o` and `x` only count when they stand alone, so
/// `A --offline` keeps its letters.
fn head(rest: &str) -> Option<&str> {
    if let Some(after) = rest.strip_prefix('>') {
        return Some(after);
    }
    let after = rest.strip_prefix(['o', 'x'])?;
    after.starts_with([' ', '|']).then_some(after)
}

fn clean_label(raw: &str) -> String {
    let raw = raw.trim().trim_matches('"').trim_matches('`');
    let raw = html_to_text(raw).replace("\\n", "\n");
    // Mermaid writes entities as `#quot;` and `#35;`.
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw.as_str();
    while let Some(at) = rest.find('#') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        match rest.find(';') {
            Some(end) if end > 0 && rest[..end].chars().all(|c| c.is_ascii_alphanumeric()) => {
                let name = &rest[..end];
                let numeric = name.chars().all(|c| c.is_ascii_digit());
                out.push_str(&format!("&{}{name};", if numeric { "#" } else { "" }));
                rest = &rest[end + 1..];
            }
            _ => out.push('#'),
        }
    }
    out.push_str(rest);
    html_escape::decode_html_entities(&out)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn fill_of(props: &str) -> Option<Rgb> {
    let value = props
        .split([',', ';'])
        .find_map(|p| p.trim().strip_prefix("fill:"))?
        .trim();
    let hex = match value {
        "red" => "ff0000",
        "orange" => "ffa500",
        "yellow" => "ffff00",
        "green" => "008000",
        "blue" => "0000ff",
        "grey" | "gray" => "808080",
        _ => value.strip_prefix('#')?,
    };
    let digits: Vec<u8> = hex
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect::<Option<_>>()?;
    match *digits.as_slice() {
        [r, g, b] => Some([r * 17, g * 17, b * 17]),
        [a, b, c, d, e, f, ..] => Some([a * 16 + b, c * 16 + d, e * 16 + f]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(g: &Graph) -> Vec<&str> {
        g.items.iter().map(|i| i.label.as_str()).collect()
    }

    fn links(g: &Graph) -> Vec<String> {
        g.edges
            .iter()
            .map(|e| format!("{}>{}:{}", g.items[e.from].id, g.items[e.to].id, e.label))
            .collect()
    }

    #[test]
    fn reads_the_safety_check_map() {
        let g = parse(
            "graph TD\n    YOU[\"Your device<br/>192.0.2.10\"]\n    GW[\"Gateway / Router<br/>192.0.2.1\"]\n    YOU --> GW\n    D0[\"printer<br/>192.0.2.7<br/>SUSPICIOUS\"]\n    GW --- D0\n    class D0 suspicious\n    classDef suspicious fill:#e8710a,stroke:#b45309,color:#fff\n",
        )
        .unwrap();
        assert_eq!(
            labels(&g),
            [
                "Your device\n192.0.2.10",
                "Gateway / Router\n192.0.2.1",
                "printer\n192.0.2.7\nSUSPICIOUS"
            ]
        );
        assert_eq!(links(&g), ["YOU>GW:", "GW>D0:"]);
        assert_eq!(g.items[2].fill, Some([0xe8, 0x71, 0x0a]));
        assert!(g.unread.is_empty());
    }

    #[test]
    fn reads_nested_groups() {
        let g = parse(
            "flowchart TD\nME([\"laptop\"]) -->|scanned| LAN\nsubgraph LAN[\"192.0.2.0/24\"]\n  direction LR\n  H1[\"192.0.2.5\"] --> S1\n  subgraph S1[\"Services on 192.0.2.5\"]\n    F[\"FTP :21\"]:::high\n  end\nend\nclassDef high fill:#e8710a",
        )
        .unwrap();
        let by = |id: &str| g.items.iter().position(|i| i.id == id).unwrap();
        assert!(g.items[by("LAN")].group && g.items[by("S1")].group);
        assert_eq!(g.items[by("S1")].parent, Some(by("LAN")));
        assert_eq!(g.items[by("F")].parent, Some(by("S1")));
        assert_eq!(g.items[by("F")].fill, Some([0xe8, 0x71, 0x0a]));
        assert_eq!(links(&g), ["ME>LAN:scanned", "H1>S1:"]);
        assert!(g.unread.is_empty());
    }

    #[test]
    fn reads_the_ways_to_write_a_line() {
        let g = parse("graph LR\nA-->B;B -.-> C\nC ==>|very| D\nD -- over Wi-Fi --> E & F\nE --- F --> A\nA ~~~ D\nA --x B").unwrap();
        assert_eq!(
            links(&g),
            [
                "A>B:",
                "B>C:",
                "C>D:very",
                "D>E:over Wi-Fi",
                "D>F:over Wi-Fi",
                "E>F:",
                "F>A:",
                "A>B:"
            ]
        );
        assert!(g.edges[1].dotted && g.edges[2].thick);
        assert!(g.unread.is_empty(), "{:?}", g.unread);
    }

    #[test]
    fn a_line_it_cannot_read_is_reported_and_leaves_no_trace() {
        let g = parse("graph TD\nA[\"ok\"]\nB@{ shape: cyl } --> Z[\n???\nA --> C").unwrap();
        assert_eq!(g.unread, ["B@{ shape: cyl } --> Z[", "???"]);
        assert_eq!(links(&g), ["A>C:"]);
    }

    #[test]
    fn labels_stay_text() {
        let g = parse("graph TD\nA[\"<img src=x> #quot;hi#quot; #35;1 #tag\"]\nB[\"a [b] (c); d\"]\nC[plain text]").unwrap();
        assert_eq!(
            labels(&g),
            ["<img src=x> \"hi\" #1 #tag", "a [b] (c); d", "plain text"]
        );
    }

    #[test]
    fn other_diagrams_are_not_guessed_at() {
        assert_eq!(parse("sequenceDiagram\nA->>B: hi"), None);
        assert_eq!(parse("graph TD\n"), None);
        assert_eq!(parse(""), None);
    }

    #[test]
    fn groups_cannot_contain_themselves() {
        let g = parse("graph TD\nsubgraph A\nsubgraph A\nA --> A\nend\nend").unwrap();
        assert_eq!(g.items.iter().filter(|i| i.group).count(), 1);
        assert_eq!(g.items[0].parent, None);
    }
}
