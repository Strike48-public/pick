//! Reads the one-line logo in [`brand::LOGO_SVG`](crate::brand::LOGO_SVG).
//!
//! A full SVG library would add more to the download than the rest of this
//! crate, for a single stroked path.

/// One drawing step, in the SVG's own units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Step {
    Move(f32, f32),
    Line(f32, f32),
    Curve([f32; 6]),
    Close,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Logo {
    /// Side length of the square `viewBox`.
    pub size: f32,
    pub stroke_width: f32,
    pub steps: Vec<Step>,
}

fn attribute<'a>(svg: &'a str, name: &str) -> Option<&'a str> {
    let start = svg.find(&format!(" {name}=\""))? + name.len() + 3;
    let rest = &svg[start..];
    Some(&rest[..rest.find('"')?])
}

/// `None` when the file is not the simple kind of logo described above.
pub(crate) fn parse(svg: &str) -> Option<Logo> {
    let size = attribute(svg, "viewBox")?
        .split_whitespace()
        .last()?
        .parse()
        .ok()?;
    let stroke_width = attribute(svg, "stroke-width")?.parse().ok()?;
    let path = attribute(svg, "d")?;

    let mut steps = Vec::new();
    let mut command = ' ';
    let mut numbers: Vec<f32> = Vec::new();
    let mut spaced = String::with_capacity(path.len() * 2);
    for c in path.chars() {
        if c.is_ascii_alphabetic() {
            spaced.extend([' ', c, ' ']);
        } else {
            spaced.push(if c == ',' { ' ' } else { c });
        }
    }
    for token in spaced.split_whitespace() {
        if token.starts_with(|c: char| c.is_ascii_alphabetic()) {
            if !numbers.is_empty() {
                return None;
            }
            command = token.chars().next()?;
            if command == 'Z' {
                steps.push(Step::Close);
            }
            continue;
        }
        numbers.push(token.parse().ok()?);
        match (command, numbers.as_slice()) {
            ('M', &[x, y]) => steps.push(Step::Move(x, y)),
            ('L', &[x, y]) => steps.push(Step::Line(x, y)),
            ('C', &[a, b, c, d, e, f]) => steps.push(Step::Curve([a, b, c, d, e, f])),
            ('M' | 'L', n) if n.len() < 2 => continue,
            ('C', n) if n.len() < 6 => continue,
            _ => return None,
        }
        numbers.clear();
    }
    (numbers.is_empty() && !steps.is_empty()).then_some(Logo {
        size,
        stroke_width,
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_logo_can_be_drawn() {
        let logo = parse(crate::brand::LOGO_SVG)
            .expect("brand::LOGO_SVG must be one stroked path with absolute M, L, C, Z");
        assert_eq!(logo.size, 32.0);
        assert!(matches!(logo.steps[0], Step::Move(..)));
        assert!(logo.steps.len() > 2);
    }

    #[test]
    fn a_logo_this_reader_cannot_draw_is_refused_not_mangled() {
        let arc =
            r#"<svg viewBox="0 0 32 32" stroke-width="2"><path d="M1 1 A5 5 0 0 1 9 9"/></svg>"#;
        assert_eq!(parse(arc), None);
        assert_eq!(parse("<svg/>"), None);
    }
}
