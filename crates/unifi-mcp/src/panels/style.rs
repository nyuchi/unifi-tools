//! The panel stylesheet, from the Mzizi tokens, as the dashboard's is: every colour a role (light
//! and dark), every size a token. The host says which theme it is in; without that the device does.
//!
//! The page itself stays transparent, so the conversation shows around the card. The card paints
//! its own surface, so its contrast never depends on the host's.

use mzizi_tokens::{Fonts, Radius, RoleColors, Roles};

fn vars(c: &RoleColors) -> String {
    [
        ("surface", c.surface),
        ("container", c.container),
        ("text", c.text_primary),
        ("text-2", c.text_secondary),
        ("border", c.border),
        ("border-control", c.border_control),
        ("ring", c.ring),
        ("ok-bg", c.status_success_container),
        ("ok-fg", c.status_success_text),
        ("warn-bg", c.status_warning_container),
        ("warn-fg", c.status_warning_text),
        ("bad-bg", c.status_danger_container),
        ("bad-fg", c.status_danger_text),
        ("info-bg", c.status_info_container),
        ("info-fg", c.status_info_text),
        ("neutral-bg", c.status_neutral_container),
        ("neutral-fg", c.status_neutral_text),
    ]
    .iter()
    .map(|(k, v)| format!("--{k}:{v};"))
    .collect()
}

pub fn css() -> String {
    let roles = Roles::mzizi();
    let (light, dark) = (vars(&roles.light), vars(&roles.dark));
    format!(
        r#":root{{color-scheme:light dark;{light}--safe-top:0px;--safe-right:0px;--safe-bottom:0px;--safe-left:0px}}
@media (prefers-color-scheme:dark){{:root{{{dark}}}}}
:root[data-theme=light]{{color-scheme:light;{light}}}
:root[data-theme=dark]{{color-scheme:dark;{dark}}}
*{{box-sizing:border-box}}
[hidden]{{display:none!important}}
html{{-webkit-text-size-adjust:100%;background:transparent}}
body{{margin:0;padding:var(--safe-top) var(--safe-right) var(--safe-bottom) var(--safe-left);background:transparent;color:var(--text);font:400 17px/1.5 "{sans}",system-ui,-apple-system,"Segoe UI",sans-serif;overflow-wrap:anywhere}}
:focus-visible{{outline:2px solid var(--ring);outline-offset:2px}}
p,ul{{margin:0;padding:0}}
[data-slot=card],.loading,.plain{{background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:{radius}px;padding:{card}px;display:flex;flex-direction:column;gap:{gap}px}}
.plain{{display:block;white-space:pre-wrap}}
[data-slot=card-content]{{display:flex;flex-direction:column;gap:{gap}px}}
[data-slot=card-title]{{display:flex;align-items:center;gap:{control_gap}px;font-size:17px;font-weight:600;color:var(--text-2)}}
[data-slot=card-title] .icon{{width:21px;height:21px}}
.icon{{width:17px;height:17px;flex:none}}
.lead{{font-size:18px;font-weight:600}}
.chips,.state{{display:flex;flex-wrap:wrap;gap:{label_gap}px}}
[data-slot=badge]{{flex:none;max-width:100%;overflow-wrap:break-word;display:inline-flex;align-items:center;gap:{pill_gap}px;padding:3px {pill_x}px;border-radius:9999px;font-size:14px;font-weight:500;background:var(--neutral-bg);color:var(--neutral-fg)}}
.st-ok{{background:var(--ok-bg)!important;color:var(--ok-fg)!important}}
.st-warn{{background:var(--warn-bg)!important;color:var(--warn-fg)!important}}
.st-bad{{background:var(--bad-bg)!important;color:var(--bad-fg)!important}}
.st-info{{background:var(--info-bg)!important;color:var(--info-fg)!important}}
.rows{{list-style:none}}
.row{{padding:{gap}px 0;border-top:1px solid var(--border)}}
.head{{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:{label_gap}px {gap}px}}
.name{{font-weight:600;min-width:0}}
.meta{{color:var(--text-2);font-size:14px}}
.row .meta{{margin-top:{stack}px}}
details{{border-top:1px solid var(--border)}}
summary{{display:flex;align-items:center;justify-content:space-between;gap:{gap}px;min-height:{touch}px;padding:{label_gap}px 0;cursor:pointer;list-style:none}}
summary::-webkit-details-marker{{display:none}}
summary::after{{content:"";flex:none;width:9px;height:9px;margin-right:3px;border-right:2px solid var(--text-2);border-bottom:2px solid var(--text-2);transform:rotate(45deg)}}
details[open]>summary::after{{transform:rotate(225deg)}}
.count{{margin-left:auto;color:var(--text-2);font-variant-numeric:tabular-nums}}
button{{display:block;width:100%;min-height:{touch}px;margin-top:{between}px;border-radius:9999px;border:1px solid var(--border-control);background:var(--surface);color:var(--text);font:inherit;font-weight:500;cursor:pointer}}
.bone{{height:{touch}px;border-radius:{small}px;background:var(--container)}}
"#,
        sans = Fonts::SANS,
        radius = Radius::MD,
        small = Radius::SM,
        card = Roles::SPACING_CARD,
        gap = Roles::SPACING_CARD_GAP,
        stack = Roles::SPACING_CARD_STACK,
        control_gap = Roles::SPACING_CONTROL_GAP,
        between = Roles::SPACING_CONTROL_BETWEEN,
        label_gap = Roles::SPACING_LABEL_GAP,
        pill_x = Roles::SPACING_PILL_X,
        pill_gap = Roles::SPACING_PILL_GAP,
        touch = Roles::SPACING_TOUCH,
    )
}
