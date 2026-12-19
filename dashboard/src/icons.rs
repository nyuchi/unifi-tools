//! Icons from the Mzizi icon set: plain strokes on a 24px grid at 1.75 weight, drawn in
//! `currentColor`, with round caps and joins and no plate behind them. The paths are the
//! registry's `site-icons` glyphs (`mzizi get_component site-icons`); `wifi`, `network` and
//! `lock` are not in that set and are drawn in the same style from Lucide, Mzizi's icon
//! library. The size comes from the stylesheet (17px in rows and buttons, 21px in card
//! titles, the nearest Mzizi numbers above the library's 16 and 20). No external icon font, no image request.

use mzizi_roots::Node;

fn path(d: &str) -> Node {
    Node::element("path", &[("d", d)], vec![])
}

/// The stroke paths (a 24 by 24 box) for an icon, chosen by what the icon means here.
/// Unknown names get the plain `info` glyph.
fn glyph(name: &str) -> &'static [&'static str] {
    match name {
        // pages and cards
        "overview" => &["M3 12h4l3-8 4 16 3-8h4"],
        "devices" => &["M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01"],
        "clients" => &["M9 11a4 4 0 100-8 4 4 0 000 8zM2 20a7 7 0 0114 0M16 3.5a4 4 0 010 7.5M18 13.5a7 7 0 014 6.5"],
        "threats" => &["M12 3.5l9.5 16.5h-19L12 3.5zM12 10v4M12 17h.01"],
        "history" => &["M3 12a9 9 0 103-6.7M3 4v4h4M12 7v5l3 2"],
        "firewall" => &["M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"],
        // connection kinds
        "wifi" => &[
            "M12 20h.01",
            "M2 8.82a15 15 0 0 1 20 0",
            "M5 12.859a10 10 0 0 1 14 0",
            "M8.5 16.429a5 5 0 0 1 7 0",
        ],
        "wired" => &["M9 3h6v5H9zM2 16h6v5H2zM16 16h6v5h-6zM5 16v-3h14v3M12 13V8"],
        // status
        "ok" => &["M5 13l4 4L19 7"],
        "warn" => &["M12 3.5l9.5 16.5h-19L12 3.5zM12 10v4M12 17h.01"],
        "down" => &["M6 18L18 6M6 6l12 12"],
        "info" => &["M12 21a9 9 0 100-18 9 9 0 000 18zM12 11v5M12 8h.01"],
        // places and account
        "site" => &["M12 21a9 9 0 100-18 9 9 0 000 18zM3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18"],
        "zones" => &["M12 3l9 5-9 5-9-5 9-5zM3 13l9 5 9-5"],
        "lock" => &["M5 13a2 2 0 012-2h10a2 2 0 012 2v6a2 2 0 01-2 2H7a2 2 0 01-2-2v-6zM7 11V7a5 5 0 0110 0v4"],
        "key" => &["M8 15a4 4 0 100-8 4 4 0 000 8zM12 11h9M18 11v3M15 11v2"],
        "sign-out" => &["M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10"],
        _ => &["M12 21a9 9 0 100-18 9 9 0 000 18zM12 11v5M12 8h.01"],
    }
}

/// An icon. Decorative: the text next to it carries the meaning, so it is hidden from
/// assistive technology.
pub fn icon(name: &str) -> Node {
    Node::element(
        "svg",
        &[
            ("class", "icon"),
            ("viewBox", "0 0 24 24"),
            ("width", "17"),
            ("height", "17"),
            ("aria-hidden", "true"),
            ("focusable", "false"),
            ("fill", "none"),
            ("stroke", "currentColor"),
            ("stroke-width", "1.75"),
            ("stroke-linecap", "round"),
            ("stroke-linejoin", "round"),
        ],
        glyph(name).iter().map(|d| path(d)).collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_is_a_plain_mzizi_stroke() {
        for n in [
            "overview", "devices", "clients", "threats", "history", "firewall", "wifi", "wired", "ok", "warn", "down",
            "info", "site", "zones", "lock", "key", "sign-out", "unknown",
        ] {
            let html = mzizi_roots::render_to_string(&[icon(n)]);
            assert!(html.contains("stroke=\"currentColor\""), "{n}");
            assert!(html.contains("stroke-width=\"1.75\""), "{n}");
            assert!(
                html.contains("stroke-linecap=\"round\"") && html.contains("stroke-linejoin=\"round\""),
                "{n}"
            );
            assert!(html.contains("aria-hidden=\"true\""), "{n}");
            assert!(
                !html.contains("<circle") && !html.contains("<rect"),
                "{n}: no plate, no shapes"
            );
            assert!(html.contains("<path"), "{n}");
        }
    }
}
