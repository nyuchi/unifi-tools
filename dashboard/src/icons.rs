//! Round icons: every icon sits in a circle and every stroke has round caps
//! and joins. No square corners, no external icon set, no image request.

use mzizi_roots::Node;

fn el(tag: &'static str, attrs: &[(&str, &str)]) -> Node {
    Node::element(tag, attrs, vec![])
}

fn path(d: &str) -> Node {
    el("path", &[("d", d)])
}

fn dot(cx: &str, cy: &str) -> Node {
    el(
        "circle",
        &[
            ("cx", cx),
            ("cy", cy),
            ("r", "1.2"),
            ("fill", "currentColor"),
            ("stroke", "none"),
        ],
    )
}

/// The glyph (inside a 24 by 24 box) for an icon name. Unknown names get a plain dot.
fn glyph(name: &str) -> Vec<Node> {
    match name {
        "overview" => vec![path("M7 14.5l3-3.5 2.5 2.5L17 9")],
        "devices" => vec![
            path("M7.5 14h9"),
            path("M9.5 14v-1.5a2.5 2.5 0 0 1 5 0V14"),
            dot("9.5", "16.5"),
            dot("14.5", "16.5"),
        ],
        "clients" => vec![
            el("circle", &[("cx", "12"), ("cy", "10"), ("r", "2.5")]),
            path("M7.5 17c.8-2.2 2.6-3.2 4.5-3.2s3.7 1 4.5 3.2"),
        ],
        "threats" => vec![path("M12 7.5v5"), dot("12", "16")],
        "history" => vec![path("M12 7.5V12l3 1.8")],
        "firewall" => vec![path("M7.5 9h9"), path("M7.5 12h9"), path("M7.5 15h9")],
        "wifi" => vec![
            path("M7 11.5a7 7 0 0 1 10 0"),
            path("M9.2 13.8a4 4 0 0 1 5.6 0"),
            dot("12", "16.2"),
        ],
        "wired" => vec![path("M7.5 12h9"), dot("7.5", "12"), dot("16.5", "12")],
        "ok" => vec![path("M8 12.3l2.7 2.7L16 9.5")],
        "warn" => vec![path("M12 8v4.5"), dot("12", "15.8")],
        "down" => vec![path("M9 9l6 6"), path("M15 9l-6 6")],
        "site" => vec![el("circle", &[("cx", "12"), ("cy", "12"), ("r", "4")]), dot("12", "12")],
        "lock" => vec![path("M9.5 11V9.5a2.5 2.5 0 0 1 5 0V11"), path("M9 11h6v4.5H9z")],
        _ => vec![dot("12", "12")],
    }
}

/// A round icon. Decorative: the text next to it carries the meaning.
pub fn icon(name: &str) -> Node {
    let mut kids = vec![el(
        "circle",
        &[
            ("cx", "12"),
            ("cy", "12"),
            ("r", "11"),
            ("fill", "currentColor"),
            ("fill-opacity", "0.14"),
            ("stroke", "none"),
        ],
    )];
    kids.extend(glyph(name));
    Node::element(
        "svg",
        &[
            ("class", "icon"),
            ("viewBox", "0 0 24 24"),
            ("width", "24"),
            ("height", "24"),
            ("aria-hidden", "true"),
            ("focusable", "false"),
            ("fill", "none"),
            ("stroke", "currentColor"),
            ("stroke-width", "1.7"),
            ("stroke-linecap", "round"),
            ("stroke-linejoin", "round"),
        ],
        kids,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_is_round() {
        for n in [
            "overview", "devices", "clients", "threats", "history", "firewall", "wifi", "wired", "ok", "warn", "down",
            "site", "lock", "x",
        ] {
            let html = mzizi_roots::render_to_string(&[icon(n)]);
            assert!(
                html.contains("stroke-linecap=\"round\"") && html.contains("stroke-linejoin=\"round\""),
                "{n}"
            );
            assert!(html.contains("<circle cx=\"12\" cy=\"12\" r=\"11\""), "{n}");
            assert!(!html.contains("<rect"), "{n}: no square shapes");
        }
    }
}
