//! The stylesheet, generated from the Mzizi tokens: every colour is a token
//! role (light and dark), every size is a Bundu floor or a token. Served at
//! `/assets/dashboard.css` so the page needs no inline style and no script.
//!
//! Floors held here: hit region 45px on touch (a coarse pointer, or any window
//! narrower than 64rem) and 24px on a desktop (fine pointer, 64rem and up), 14px inset, 9px between controls, 7px between a label and
//! its field, 14px between items, 1.5 body leading, text roles at APCA Lc 60 or
//! better on their surface (tested in `tests/ui.rs`).

use mzizi_tokens::{Fonts, Radius, RoleColors, Roles};

fn vars(c: &RoleColors) -> String {
    let pairs: [(&str, &str); 36] = [
        ("base", c.base),
        ("surface", c.surface),
        ("container", c.container),
        ("text", c.text_primary),
        ("text-2", c.text_secondary),
        ("text-3", c.text_tertiary),
        ("border", c.border),
        ("border-control", c.border_control),
        ("primary", c.primary),
        ("primary-fg", c.primary_foreground),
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
        ("chart-pos", c.chart_positive),
        ("chart-neg", c.chart_negative),
        ("chart-neutral", c.chart_neutral),
        ("chart-info", c.info),
        ("error", c.error),
        ("success", c.success),
        ("warning", c.warning),
        ("accent", c.accent),
        ("accent-fg", c.accent_foreground),
        ("input", c.input),
        ("wash", c.wash),
        ("muted", c.muted),
        ("destructive-bg", c.destructive_container),
        ("card", c.card),
        ("card-fg", c.card_foreground),
    ];
    pairs.iter().map(|(k, v)| format!("--{k}:{v};")).collect()
}

/// The full stylesheet.
pub fn css() -> String {
    let roles = Roles::mzizi();
    format!(
        r#":root{{color-scheme:light dark;{light}--hit:{touch}px;--row:{touch}px;--body:1rem;--inset:{inset}px;--gap:9px;--stack:14px;--field:7px;--card-pad:{card}px;--radius:{radius}px;--radius-sm:{rsm}px;--font:"{sans}",system-ui,-apple-system,"Segoe UI",sans-serif;--mono:"{mono}",ui-monospace,monospace}}
@media (prefers-color-scheme:dark){{:root{{{dark}}}}}
@media (min-width:64rem) and (pointer:fine) and (hover:hover) and (not (any-pointer:coarse)){{:root{{--hit:{fine}px;--row:32px;--body:0.9375rem}}}}
*{{box-sizing:border-box}}
html{{-webkit-text-size-adjust:100%}}
body{{margin:0;background:var(--base);color:var(--text);font:400 var(--body)/1.5 var(--font)}}
a{{color:var(--info-fg);text-underline-offset:3px}}
:focus-visible{{outline:2px solid var(--ring);outline-offset:2px}}
.skip{{position:absolute;left:-999px;top:0;display:inline-flex;align-items:center;min-height:var(--hit)}}
.skip:focus{{left:var(--inset);top:var(--inset);background:var(--surface);padding:var(--field) var(--inset);border-radius:var(--radius);z-index:3}}
.shell{{display:grid;grid-template-columns:16.25rem minmax(0,1fr);min-height:100vh}}
.side{{background:var(--surface);border-right:1px solid var(--border);padding:var(--inset);display:flex;flex-direction:column;gap:var(--card-pad);position:sticky;top:0;height:100vh;overflow-y:auto}}
.brand{{font-weight:600;display:inline-flex;align-items:center;gap:var(--gap);min-height:var(--row)}}
.brand .icon{{width:20px;height:20px}}
.nav{{display:flex;flex-direction:column;gap:var(--stack)}}
.group{{display:flex;flex-direction:column;gap:4px}}
.group-label{{margin:0;padding:0 var(--gap);color:var(--text-3);font-size:.875rem;line-height:1.5}}
.rows{{display:flex;flex-direction:column;gap:2px}}
.nav a{{display:flex;align-items:center;gap:var(--gap);min-height:var(--row);padding:0 var(--gap);border-radius:var(--radius-sm);text-decoration:none;color:var(--text-2);font-weight:500}}
.nav a:hover{{background:var(--container);color:var(--text)}}
.nav a[aria-current=page]{{background:var(--primary);color:var(--primary-fg)}}
.col{{min-width:0;display:flex;flex-direction:column}}
.top{{display:flex;align-items:center;justify-content:flex-end;min-height:48px;padding:0 var(--inset);background:var(--surface);border-bottom:1px solid var(--border)}}
.tools{{display:flex;flex-wrap:wrap;align-items:center;gap:var(--gap)}}
.page-head{{margin-bottom:var(--stack)}}
.btn,select,.pill{{display:inline-flex;align-items:center;gap:var(--gap);min-height:var(--hit);min-width:var(--hit);padding:var(--field) var(--inset);border-radius:9999px;text-decoration:none;color:var(--text);background:var(--container);border:1px solid var(--border);font:inherit}}
.pill[aria-current=true]{{background:var(--primary);color:var(--primary-fg);border-color:var(--primary)}}
.btn:hover,.pill:hover{{border-color:var(--border-control)}}
.btn{{cursor:pointer}}
.btn.primary{{background:var(--primary);color:var(--primary-fg);border-color:var(--primary)}}
select,input[type=password]{{border-color:var(--border-control);background:var(--input);color:var(--text)}}
input[type=password]{{width:100%;min-height:var(--hit);padding:var(--field) var(--inset);border:1px solid var(--border-control);border-radius:var(--radius);font:inherit}}
label{{display:block;margin-bottom:var(--field);color:var(--text-2)}}
.icon{{width:16px;height:16px;flex:none}}
[data-slot=card-title] .icon{{width:20px;height:20px}}
main{{padding:var(--card-pad) var(--inset) 49px}}
h1{{font-size:1.25rem;line-height:1.4;margin:0;font-weight:600}}
h2{{font-size:1.125rem;line-height:1.4;margin:0;font-weight:600}}
.lead{{color:var(--text-2);margin:0 0 var(--card-pad)}}
.grid{{display:grid;gap:var(--stack);grid-template-columns:repeat(auto-fit,minmax(13rem,1fr));margin-bottom:var(--stack)}}
.wide{{grid-template-columns:repeat(auto-fit,minmax(20rem,1fr))}}
[data-slot=card]{{background:var(--surface);color:var(--card-fg);border:1px solid var(--border);border-radius:var(--radius);padding:var(--card-pad);display:flex;flex-direction:column;gap:var(--stack);min-width:0}}
[data-slot=card-header]{{display:flex;flex-direction:column;gap:var(--field)}}
[data-slot=card-title]{{font-size:1rem;font-weight:600;color:var(--text-2);display:flex;align-items:center;gap:var(--gap)}}
[data-slot=card-content]{{display:flex;flex-direction:column;gap:var(--stack);min-width:0}}
.stat{{font-size:2rem;line-height:1.2;font-weight:600;font-variant-numeric:tabular-nums}}
.sub{{color:var(--text-2);font-size:.9375rem}}
.meta{{color:var(--text-3);font-size:.875rem}}
[data-slot=badge]{{display:inline-flex;align-items:center;gap:7px;padding:2px 12px;border-radius:9999px;font-size:.875rem;font-weight:500;background:var(--neutral-bg);color:var(--neutral-fg)}}
.st-ok{{background:var(--ok-bg)!important;color:var(--ok-fg)!important}}
.st-warn{{background:var(--warn-bg)!important;color:var(--warn-fg)!important}}
.st-bad{{background:var(--bad-bg)!important;color:var(--bad-fg)!important}}
.st-info{{background:var(--info-bg)!important;color:var(--info-fg)!important}}
[data-slot=alert]{{display:flex;flex-direction:column;gap:var(--field);padding:var(--inset);border-radius:var(--radius);border:1px solid var(--border-control);background:var(--surface);margin-bottom:var(--stack)}}
[data-slot=alert][data-variant=destructive]{{background:var(--bad-bg);color:var(--bad-fg);border-color:var(--bad-fg)}}
[data-slot=alert-title]{{font-weight:600}}
[data-slot=progress]{{display:block;height:9px;border-radius:9999px;background:var(--container);overflow:hidden;border:1px solid var(--border)}}
[data-slot=progress-indicator]{{display:block;height:100%;background:var(--primary);border-radius:9999px}}
[data-slot=separator]{{border:0;border-top:1px solid var(--border);margin:0;width:100%}}
.meter{{display:flex;flex-direction:column;gap:var(--field)}}
.meter .row{{display:flex;justify-content:space-between;gap:var(--gap);color:var(--text-2);font-size:.9375rem}}
.tablewrap{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse}}
th{{text-align:left;font-weight:600;color:var(--text-2);font-size:.875rem;padding:var(--field) var(--inset);border-bottom:1px solid var(--border)}}
td{{padding:var(--gap) var(--inset);border-bottom:1px solid var(--border);vertical-align:middle}}
td.num,th.num{{text-align:right;font-variant-numeric:tabular-nums}}
td.mono,.mono{{font-family:var(--mono);font-size:.875rem}}
.cell{{display:inline-flex;align-items:center;gap:var(--gap)}}
.chips{{display:flex;flex-wrap:wrap;gap:var(--gap)}}
.chart{{width:100%}}
.chart svg{{display:block;width:100%;height:auto}}
.chart .grid-line{{stroke:var(--border);stroke-width:1}}
.chart .ln{{fill:none;stroke-width:2;vector-effect:non-scaling-stroke;stroke-linejoin:round;stroke-linecap:round}}
.chart .ar{{stroke:none;opacity:.18}}
.chart .bar-fill{{stroke:none}}
.c-pos{{stroke:var(--chart-pos);fill:var(--chart-pos)}}
.c-info{{stroke:var(--chart-info);fill:var(--chart-info)}}
.c-neg{{stroke:var(--chart-neg);fill:var(--chart-neg)}}
.c-neutral{{stroke:var(--chart-neutral);fill:var(--chart-neutral)}}
.legend{{display:flex;flex-wrap:wrap;gap:var(--gap) var(--stack);color:var(--text-2);font-size:.875rem}}
.key{{display:inline-flex;align-items:center;gap:7px}}
.key i{{width:12px;height:12px;border-radius:9999px;display:inline-block}}
.k-pos{{background:var(--chart-pos)}}.k-info{{background:var(--chart-info)}}.k-neg{{background:var(--chart-neg)}}.k-neutral{{background:var(--chart-neutral)}}
.empty{{color:var(--text-2);padding:var(--inset) 0}}
.login{{max-width:26rem;margin:49px auto}}
.form{{display:flex;flex-direction:column;gap:var(--stack)}}
.inline{{display:inline}}
@media (max-width:63.99rem){{
 .shell{{display:block}}
 .side{{position:static;height:auto;border-right:0;border-bottom:1px solid var(--border)}}
 .nav{{flex-direction:row;flex-wrap:wrap}}
 .group{{flex-direction:row;flex-wrap:wrap;align-items:center;gap:var(--gap)}}
 .group-label{{display:none}}
 .rows{{flex-direction:row;flex-wrap:wrap;gap:var(--gap)}}
 .top{{justify-content:flex-start;padding:var(--field) var(--inset)}}
}}
@media (max-width:640px){{
 .stat{{font-size:1.75rem}}
 table.stack thead{{position:absolute;left:-999px}}
 table.stack tr{{display:block;padding:var(--gap) 0;border-bottom:1px solid var(--border)}}
 table.stack td{{display:flex;justify-content:space-between;gap:var(--stack);border:0;padding:4px 0;text-align:right}}
 table.stack td::before{{content:attr(data-label);color:var(--text-2);text-align:left;flex:none}}
 table.stack td.num{{text-align:right}}
}}
"#,
        light = vars(&roles.light),
        dark = vars(&roles.dark),
        inset = Roles::SPACING_INSET_FLOOR,
        card = Roles::SPACING_CARD,
        touch = Roles::SPACING_TOUCH,
        fine = 24,
        radius = Radius::MD,
        rsm = Radius::SM,
        sans = Fonts::SANS,
        mono = Fonts::MONO,
    )
}

/// The stylesheet address with a content hash, so a changed stylesheet is never served from a browser cache.
pub fn href() -> String {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| {
        // FNV-1a: a cache key, not a security hash.
        let h = css().bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        format!("/assets/dashboard.css?v={h:016x}")
    })
    .clone()
}
