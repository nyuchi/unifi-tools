//! The pages, server-rendered from the JSON the loaders produce. Components are
//! Mzizi Roots (card, badge, alert, progress, chart, separator); colours and
//! sizes come from the Mzizi tokens through `style.rs`. There is no script on
//! any page: filters, ranges and the site switcher are plain links and GET forms.
//! Titles are `Page — qualifier` and repeat no word.

use mzizi_roots::components::{alert, badge, card, chart, progress, separator};
use mzizi_roots::{Node, escape, render_to_string};
use serde_json::Value;

use crate::icons::icon;

// ---- tiny element helpers ---------------------------------------------------------

pub fn el(tag: &'static str, attrs: &[(&str, &str)], kids: Vec<Node>) -> Node {
    Node::element(tag, attrs, kids)
}

pub fn t(s: impl Into<String>) -> Node {
    Node::text(s)
}

fn cls(tag: &'static str, class: &str, kids: Vec<Node>) -> Node {
    el(tag, &[("class", class)], kids)
}

// ---- reading the JSON tolerantly (a missing or odd field never panics) -----------------

pub fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

pub fn n(v: &Value, k: &str) -> Option<f64> {
    v.get(k).and_then(Value::as_f64)
}

pub fn arr<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v.get(k).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

// ---- formatting -------------------------------------------------------------------

/// Bytes per second as bits per second, scaled.
pub fn rate(bytes_per_s: Option<f64>) -> String {
    let Some(b) = bytes_per_s else {
        return "—".into();
    };
    let bits = b * 8.0;
    if bits >= 1e9 {
        format!("{:.2} Gbit/s", bits / 1e9)
    } else if bits >= 1e6 {
        format!("{:.1} Mbit/s", bits / 1e6)
    } else if bits >= 1e3 {
        format!("{:.0} kbit/s", bits / 1e3)
    } else {
        format!("{bits:.0} bit/s")
    }
}

pub fn uptime(sec: f64) -> String {
    if !sec.is_finite() || sec <= 0.0 {
        return "—".into();
    }
    let s = sec as u64;
    let (d, h, m) = (s / 86_400, s % 86_400 / 3600, s % 3600 / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

pub fn pct(v: Option<f64>) -> String {
    v.map_or("—".into(), |x| format!("{x:.0}%"))
}

/// Epoch milliseconds in Singapore time, the home network's clock.
pub fn sgt(ms: i64) -> String {
    let fmt = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]");
    time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000))
        .ok()
        .map(|d| d.to_offset(time::macros::offset!(+8)))
        .and_then(|d| d.format(&fmt).ok())
        .map_or("—".into(), |t| format!("{t} SGT"))
}

// ---- components -------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Ok,
    Warn,
    Bad,
    Info,
    Neutral,
}

pub fn status(tone: Tone, label: &str) -> Node {
    let (class, glyph) = match tone {
        Tone::Ok => ("st-ok", "ok"),
        Tone::Warn => ("st-warn", "warn"),
        Tone::Bad => ("st-bad", "down"),
        Tone::Info => ("st-info", "info"),
        Tone::Neutral => ("", "info"),
    };
    let b = badge::node(&badge::RenderProps {
        variant: badge::BadgeVariant::Secondary,
        class: class.into(),
        text: label.into(),
    });
    match b {
        Node::Element {
            tag,
            attrs,
            mut children,
        } => {
            children.insert(0, icon(glyph));
            Node::Element { tag, attrs, children }
        }
        other => other,
    }
}

pub fn panel(icon_name: &str, title: &str, body: Vec<Node>) -> Node {
    card::node(&card::RenderProps {
        children: vec![
            card::render_header(&card::SlotProps {
                class: String::new(),
                children: vec![card::render_title(&card::SlotProps {
                    class: String::new(),
                    children: vec![icon(icon_name), t(title)],
                })],
            }),
            card::render_content(&card::SlotProps {
                class: String::new(),
                children: body,
            }),
        ],
        ..card::RenderProps::default()
    })
}

pub fn notice(destructive: bool, title: &str, text: &str) -> Node {
    alert::node(&alert::RenderProps {
        variant: if destructive {
            alert::AlertVariant::Destructive
        } else {
            alert::AlertVariant::Default
        },
        class: String::new(),
        children: vec![
            alert::render_title(&alert::PartProps {
                class: String::new(),
                children: vec![t(title)],
            }),
            alert::render_description(&alert::PartProps {
                class: String::new(),
                children: vec![t(text)],
            }),
        ],
    })
}

fn meter(label: &str, value: Option<f64>) -> Node {
    let v = value.map(|x| x.clamp(0.0, 100.0).round() as u8);
    cls(
        "div",
        "meter",
        vec![
            cls(
                "div",
                "row",
                vec![el("span", &[], vec![t(label)]), el("span", &[], vec![t(pct(value))])],
            ),
            progress::node(&progress::RenderProps {
                value: v,
                max: 100,
                class: String::new(),
            }),
        ],
    )
}

fn stat(value: impl Into<String>, sub: &str) -> Vec<Node> {
    vec![cls("div", "stat", vec![t(value)]), cls("div", "sub", vec![t(sub)])]
}

fn empty(text: &str) -> Node {
    cls("p", "empty", vec![t(text)])
}

fn th(label: &str, num: bool) -> Node {
    el(
        "th",
        &[("scope", "col"), ("class", if num { "num" } else { "" })],
        vec![t(label)],
    )
}

fn td(label: &str, class: &str, kids: Vec<Node>) -> Node {
    el("td", &[("data-label", label), ("class", class)], kids)
}

fn table(head: Vec<Node>, rows: Vec<Node>) -> Node {
    cls(
        "div",
        "tablewrap",
        vec![el(
            "table",
            &[("class", "stack")],
            vec![el("thead", &[], vec![el("tr", &[], head)]), el("tbody", &[], rows)],
        )],
    )
}

// ---- charts -----------------------------------------------------------------------

const W: f64 = 600.0;
const H: f64 = 150.0;
const PAD: f64 = 6.0;

pub struct Series<'a> {
    pub class: &'a str,
    pub key_class: &'a str,
    pub label: &'a str,
    pub values: Vec<Option<f64>>,
}

fn f1(x: f64) -> String {
    format!("{x:.1}")
}

/// A line chart as inline SVG with round joins, plus a legend and a text summary
/// (so the numbers are readable without the picture).
pub fn line_chart(id: &str, title: &str, unit: &str, ymax: Option<f64>, series: &[Series<'_>]) -> Node {
    let count = series.iter().map(|s| s.values.len()).max().unwrap_or(0);
    let top = ymax.unwrap_or_else(|| {
        series
            .iter()
            .flat_map(|s| s.values.iter().flatten().copied())
            .fold(0.0_f64, f64::max)
            .max(1.0)
    });
    let x = |i: usize| PAD + (W - 2.0 * PAD) * if count > 1 { i as f64 / (count - 1) as f64 } else { 0.5 };
    let y = |v: f64| H - PAD - (H - 2.0 * PAD) * (v / top).clamp(0.0, 1.0);
    let mut kids = vec![];
    for g in [0.0, 0.5, 1.0] {
        let gy = f1(H - PAD - (H - 2.0 * PAD) * g);
        kids.push(el(
            "line",
            &[
                ("class", "grid-line"),
                ("x1", "0"),
                ("x2", "600"),
                ("y1", &gy),
                ("y2", &gy),
            ],
            vec![],
        ));
    }
    for (si, sr) in series.iter().enumerate() {
        let mut run: Vec<String> = vec![];
        let flush = |run: &mut Vec<String>, kids: &mut Vec<Node>| {
            if run.len() >= 2 {
                let pts = run.join(" ");
                if si == 0 {
                    let first = run.first().and_then(|p| p.split(',').next()).unwrap_or("0");
                    let last = run.last().and_then(|p| p.split(',').next()).unwrap_or("0");
                    let area = format!("{pts} {last},{} {first},{}", f1(H - PAD), f1(H - PAD));
                    kids.push(el(
                        "polygon",
                        &[("class", &format!("ar {}", sr.class)), ("points", &area)],
                        vec![],
                    ));
                }
                kids.push(el(
                    "polyline",
                    &[("class", &format!("ln {}", sr.class)), ("points", &pts)],
                    vec![],
                ));
            } else if let Some(p) = run.first() {
                let (cx, cy) = p.split_once(',').unwrap_or(("0", "0"));
                kids.push(el(
                    "circle",
                    &[("class", sr.class), ("cx", cx), ("cy", cy), ("r", "2.5")],
                    vec![],
                ));
            }
            run.clear();
        };
        for (i, v) in sr.values.iter().enumerate() {
            match v {
                Some(v) if v.is_finite() => run.push(format!("{},{}", f1(x(i)), f1(y(*v)))),
                _ => flush(&mut run, &mut kids),
            }
        }
        flush(&mut run, &mut kids);
    }
    let summary: Vec<String> = series
        .iter()
        .map(|sr| {
            let vals: Vec<f64> = sr.values.iter().flatten().copied().collect();
            match (
                vals.last(),
                vals.iter().copied().reduce(f64::min),
                vals.iter().copied().reduce(f64::max),
            ) {
                (Some(l), Some(lo), Some(hi)) => {
                    format!("{}: latest {l:.1}{unit}, low {lo:.1}, high {hi:.1}", sr.label)
                }
                _ => format!("{}: no data", sr.label),
            }
        })
        .collect();
    let aria = format!("{title}. {}", summary.join(". "));
    let svg = el(
        "svg",
        &[
            ("viewBox", "0 0 600 150"),
            ("role", "img"),
            ("aria-label", &aria),
            ("preserveAspectRatio", "none"),
            ("stroke-linecap", "round"),
            ("stroke-linejoin", "round"),
        ],
        kids,
    );
    let legend = cls(
        "div",
        "legend",
        series
            .iter()
            .map(|sr| cls("span", "key", vec![cls("i", sr.key_class, vec![]), t(sr.label)]))
            .collect(),
    );
    let note = cls(
        "div",
        "meta",
        summary.into_iter().map(|l| el("div", &[], vec![t(l)])).collect(),
    );
    chart::node(&chart::RenderProps {
        loading: false,
        id: id.into(),
        class: "chart".into(),
        children: vec![svg, legend, note],
    })
}

/// Bars, one per entry, rounded, with a text list underneath.
pub fn bar_chart(id: &str, title: &str, bars: &[(String, u32)]) -> Node {
    let top = bars.iter().map(|b| b.1).max().unwrap_or(0).max(1) as f64;
    let count = bars.len().max(1) as f64;
    let slot = (W - 2.0 * PAD) / count;
    let mut kids = vec![];
    for (i, (_, v)) in bars.iter().enumerate() {
        let h = ((H - 2.0 * PAD) * (*v as f64 / top)).max(if *v > 0 { 3.0 } else { 0.0 });
        let bw = (slot * 0.6).max(2.0);
        let (bx, by) = (PAD + slot * i as f64 + (slot - bw) / 2.0, H - PAD - h);
        kids.push(el(
            "rect",
            &[
                ("class", "bar-fill c-info"),
                ("x", &f1(bx)),
                ("y", &f1(by)),
                ("width", &f1(bw)),
                ("height", &f1(h)),
                ("rx", "4"),
            ],
            vec![],
        ));
    }
    let list: Vec<String> = bars.iter().map(|(d, v)| format!("{d}: {v}")).collect();
    let aria = format!("{title}. {}", list.join(", "));
    chart::node(&chart::RenderProps {
        loading: false,
        id: id.into(),
        class: "chart".into(),
        children: vec![
            el(
                "svg",
                &[
                    ("viewBox", "0 0 600 150"),
                    ("role", "img"),
                    ("aria-label", &aria),
                    ("preserveAspectRatio", "none"),
                ],
                kids,
            ),
            cls("div", "meta", vec![t(format!("Peak day: {} events.", top as u32))]),
        ],
    })
}

// ---- layout -----------------------------------------------------------------------

pub struct Ctx {
    pub active: &'static str,
    pub title: &'static str,
    /// (site id, label) for the switcher.
    pub sites: Vec<(String, String)>,
    pub site: Option<String>,
    /// The CSRF token of a cookie session; `None` for header-authenticated requests.
    pub csrf: Option<String>,
}

pub const NAV: [(&str, &str, &str, &str); 6] = [
    ("overview", "/", "overview", "Overview"),
    ("devices", "/devices", "devices", "Devices"),
    ("clients", "/clients", "clients", "Clients"),
    ("threats", "/threats", "threats", "Threats"),
    ("history", "/history", "history", "History"),
    ("firewall", "/firewall", "firewall", "Firewall"),
];

/// A link to `path` that keeps the chosen site.
pub fn href(path: &str, site: Option<&str>, extra: &[(&str, &str)]) -> String {
    let mut q: Vec<String> = vec![];
    if let Some(sid) = site {
        q.push(format!("site={}", urlenc(sid)));
    }
    for (k, v) in extra {
        q.push(format!("{k}={}", urlenc(v)));
    }
    if q.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", q.join("&"))
    }
}

fn urlenc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn switcher(c: &Ctx, path: &str) -> Node {
    if c.sites.len() < 2 {
        let label = c.sites.first().map_or("Site", |s| s.1.as_str());
        return cls("span", "pill", vec![icon("site"), t(label)]);
    }
    let opts = c
        .sites
        .iter()
        .map(|(id, label)| {
            let sel = c.site.as_deref() == Some(id.as_str());
            if sel {
                el(
                    "option",
                    &[("value", id), ("selected", "selected")],
                    vec![t(label.clone())],
                )
            } else {
                el("option", &[("value", id)], vec![t(label.clone())])
            }
        })
        .collect();
    el(
        "form",
        &[
            ("method", "get"),
            ("action", path),
            ("class", "tools"),
            ("aria-label", "Site switcher"),
        ],
        vec![
            el("label", &[("for", "site"), ("class", "meta")], vec![t("Site")]),
            el("select", &[("id", "site"), ("name", "site")], opts),
            cls("button", "btn", vec![t("Switch")]),
        ],
    )
}

/// The sidebar groups: (label, the `NAV` keys in it).
const GROUPS: [(&str, &[&str]); 3] = [
    ("Monitor", &["overview", "history"]),
    ("Network", &["devices", "clients"]),
    ("Security", &["threats", "firewall"]),
];

fn side_nav(c: &Ctx) -> Node {
    let site = c.site.as_deref();
    let groups = GROUPS
        .iter()
        .map(|(label, keys)| {
            let links = keys
                .iter()
                .filter_map(|k| NAV.iter().find(|n| n.0 == *k))
                .map(|(key, p, ic, text)| {
                    let h = href(p, site, &[]);
                    let mut attrs = vec![("href", h.as_str())];
                    if *key == c.active {
                        attrs.push(("aria-current", "page"));
                    }
                    el("a", &attrs, vec![icon(ic), t(*text)])
                })
                .collect();
            cls(
                "div",
                "group",
                vec![cls("p", "group-label", vec![t(*label)]), cls("div", "rows", links)],
            )
        })
        .collect();
    el("nav", &[("class", "nav"), ("aria-label", "Pages")], groups)
}

pub fn document(c: &Ctx, path: &str, body: Vec<Node>) -> String {
    let mut tools = vec![switcher(c, path)];
    if let Some(csrf) = &c.csrf {
        tools.push(el(
            "form",
            &[("method", "post"), ("action", "/logout"), ("class", "inline")],
            vec![
                el(
                    "input",
                    &[("type", "hidden"), ("name", "csrf"), ("value", csrf)],
                    vec![],
                ),
                cls("button", "btn", vec![icon("sign-out"), t("Sign out")]),
            ],
        ));
    }
    let page = vec![
        el("a", &[("class", "skip"), ("href", "#main")], vec![t("Skip to content")]),
        cls(
            "div",
            "shell",
            vec![
                el(
                    "aside",
                    &[("class", "side"), ("aria-label", "Sidebar")],
                    vec![
                        cls("span", "brand", vec![icon("overview"), t("UniFi home network")]),
                        side_nav(c),
                    ],
                ),
                cls(
                    "div",
                    "col",
                    vec![
                        cls("header", "top", vec![cls("div", "tools", tools)]),
                        el(
                            "main",
                            &[("id", "main")],
                            std::iter::once(cls("header", "page-head", vec![el("h1", &[], vec![t(c.title)])]))
                                .chain(body)
                                .collect(),
                        ),
                    ],
                ),
            ],
        ),
    ];
    shell(c.title, &page)
}

fn shell(title: &str, body: &[Node]) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"color-scheme\" content=\"light dark\">\n<title>{}</title>\n<link rel=\"stylesheet\" href=\"{}\">\n</head>\n<body>\n{}\n</body>\n</html>\n",
        escape(title),
        crate::style::href(),
        render_to_string(body)
    )
}

// ---- sign-in ----------------------------------------------------------------------

pub const LOGIN_TITLE: &str = "Sign in — dashboard access";

pub fn login(csrf: &str, error: Option<&str>) -> String {
    let mut inner = vec![el("h1", &[], vec![t(LOGIN_TITLE)])];
    if let Some(e) = error {
        inner.push(notice(true, "Not signed in", e));
    }
    inner.push(el(
        "form",
        &[
            ("method", "post"),
            ("action", "/login"),
            ("class", "form"),
            ("autocomplete", "off"),
        ],
        vec![
            el(
                "input",
                &[("type", "hidden"), ("name", "csrf"), ("value", csrf)],
                vec![],
            ),
            el(
                "div",
                &[],
                vec![
                    el("label", &[("for", "token")], vec![t("Access token")]),
                    el(
                        "input",
                        &[
                            ("id", "token"),
                            ("name", "token"),
                            ("type", "password"),
                            ("required", "required"),
                            ("autocomplete", "off"),
                            ("autocapitalize", "off"),
                            ("spellcheck", "false"),
                        ],
                        vec![],
                    ),
                ],
            ),
            el(
                "button",
                &[("type", "submit"), ("class", "btn primary")],
                vec![icon("key"), t("Sign in")],
            ),
            cls(
                "p",
                "meta",
                vec![t(
                    "The token is sent once in the request body and never stored in the page address.",
                )],
            ),
        ],
    ));
    shell(LOGIN_TITLE, &[el("main", &[("id", "main"), ("class", "login")], inner)])
}

// ---- overview ---------------------------------------------------------------------

fn device_tone(state: &str, ignored: bool) -> (Tone, String) {
    match state {
        "online" | "ONLINE" => (Tone::Ok, "Online".into()),
        "offline" | "OFFLINE" if ignored => (Tone::Neutral, "Offline, accepted".into()),
        "offline" | "OFFLINE" => (Tone::Bad, "Offline".into()),
        "" => (Tone::Neutral, "Unknown".into()),
        other => (Tone::Warn, other.to_string()),
    }
}

fn is_ignored(ov: &Value, mac: &str) -> bool {
    let norm: String = mac
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    arr(ov, "ignoredMacs")
        .iter()
        .filter_map(Value::as_str)
        .any(|m| m == norm)
}

/// Devices of the selected console only.
fn site_devices(ov: &Value) -> Vec<&Value> {
    let host = ov.pointer("/selected/hostId").and_then(Value::as_str).unwrap_or("");
    arr(ov, "devices")
        .iter()
        .filter(|d| host.is_empty() || s(d, "host_id") == host)
        .collect()
}

fn norm_mac(m: &str) -> String {
    m.chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn failure(ov: &Value) -> Option<Node> {
    (ov.get("ok").and_then(Value::as_bool) != Some(true)).then(|| {
        notice(
            true,
            "UniFi is not reachable",
            ov.get("error")
                .and_then(Value::as_str)
                .unwrap_or("The upstream returned nothing."),
        )
    })
}

pub fn overview(ov: &Value, thr: &Value) -> Vec<Node> {
    if let Some(f) = failure(ov) {
        return vec![f, empty("History pages still show what the poller recorded.")];
    }
    let devices = site_devices(ov);
    let online = devices
        .iter()
        .filter(|d| s(d, "state").eq_ignore_ascii_case("online"))
        .count();
    let offline: Vec<&&Value> = devices
        .iter()
        .filter(|d| s(d, "state").eq_ignore_ascii_case("offline") && !is_ignored(ov, s(d, "mac")))
        .collect();
    let clients = arr(ov, "clients");
    let wifi = clients
        .iter()
        .filter(|c| s(c, "type").eq_ignore_ascii_case("wireless"))
        .count();
    let wired = clients
        .iter()
        .filter(|c| s(c, "type").eq_ignore_ascii_case("wired"))
        .count();

    let sel = |k: &str| {
        ov.pointer(&format!("/selected/{k}"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let conn = panel(
        "overview",
        "Connection",
        vec![
            status(Tone::Ok, "UniFi reachable"),
            cls(
                "div",
                "stat",
                vec![t(format!(
                    "{} ms",
                    ov.get("latencyMs").and_then(Value::as_u64).unwrap_or(0)
                ))],
            ),
            cls(
                "div",
                "sub",
                vec![t(format!("{} on {}", sel("siteName"), sel("hostName")))],
            ),
        ],
    );
    let mut dev_body = stat(format!("{online} of {}", devices.len()), "devices online");
    if offline.is_empty() {
        dev_body.push(status(Tone::Ok, "Nothing unexpectedly offline"));
    } else {
        dev_body.push(cls(
            "div",
            "chips",
            offline
                .iter()
                .map(|d| status(Tone::Bad, &format!("{} offline", s(d, "name"))))
                .collect(),
        ));
    }
    let dev = panel("devices", "Devices", dev_body);
    let cli = panel("clients", "Clients", {
        let mut b = stat(clients.len().to_string(), "connected right now");
        b.push(cls(
            "div",
            "chips",
            vec![
                status(Tone::Info, &format!("{wifi} wireless")),
                status(Tone::Neutral, &format!("{wired} wired")),
            ],
        ));
        b
    });
    let threat = panel("threats", "Threats", {
        if thr.get("ok").and_then(Value::as_bool) == Some(true) {
            let w = |k: &str| {
                thr.pointer(&format!("/windows/{k}"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
            };
            let mut b = stat(w("h24").to_string(), "security events in 24 hours");
            if thr.get("unsupported").and_then(Value::as_bool) == Some(true) {
                b.push(status(Tone::Neutral, "Not supported by this firmware"));
            } else {
                b.push(cls(
                    "div",
                    "meta",
                    vec![t(format!("{} in 7 days, {} in 14 days", w("d7"), w("d14")))],
                ));
            }
            b
        } else {
            vec![empty("Security events are not available right now.")]
        }
    });

    let stats = arr(ov, "stats");
    let gw = stats
        .iter()
        .find(|d| d.get("wan").is_some_and(|w| !w.is_null()))
        .or_else(|| stats.first());
    let gateway = match gw {
        Some(g) => {
            let mut b = vec![cls(
                "div",
                "sub",
                vec![t(format!("{} — {}", s(g, "name"), s(g, "model")))],
            )];
            b.push(meter("Processor", n(g, "cpu")));
            b.push(meter("Memory", n(g, "mem")));
            if let Some(w) = g.get("wan").filter(|w| !w.is_null()) {
                b.push(separator::node(&separator::RenderProps::default()));
                b.push(cls(
                    "div",
                    "chips",
                    vec![
                        status(
                            if w.get("up").and_then(Value::as_bool) == Some(true) {
                                Tone::Ok
                            } else {
                                Tone::Bad
                            },
                            "Internet link",
                        ),
                        status(Tone::Info, &format!("Down {}", rate(n(w, "rxBps")))),
                        status(Tone::Info, &format!("Up {}", rate(n(w, "txBps")))),
                    ],
                ));
            }
            b
        }
        None => vec![empty("No live gateway statistics yet.")],
    };
    let gateway = panel("devices", "Gateway", gateway);

    let nets = arr(ov, "networks");
    let net_rows = nets
        .iter()
        .map(|nw| {
            el(
                "tr",
                &[],
                vec![
                    td("Network", "", vec![t(s(nw, "name"))]),
                    td(
                        "VLAN",
                        "num",
                        vec![t(nw
                            .get("vlan")
                            .and_then(Value::as_i64)
                            .map_or("—".into(), |v| v.to_string()))],
                    ),
                    td("Subnet", "mono", vec![t(s(nw, "subnet"))]),
                    td(
                        "Clients",
                        "num",
                        vec![t(nw
                            .get("client_count")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            .to_string())],
                    ),
                ],
            )
        })
        .collect::<Vec<_>>();
    let networks = panel(
        "site",
        "Networks",
        if net_rows.is_empty() {
            vec![empty("No networks reported.")]
        } else {
            vec![table(
                vec![
                    th("Network", false),
                    th("VLAN", true),
                    th("Subnet", false),
                    th("Clients", true),
                ],
                net_rows,
            )]
        },
    );
    let probes = arr(ov, "probes");
    let probe_card = panel(
        "wired",
        "Watched hosts",
        if probes.is_empty() {
            vec![empty("No hosts are watched. Set PROBES to add some.")]
        } else {
            probes
                .iter()
                .map(|p| {
                    cls(
                        "div",
                        "chips",
                        std::iter::once(el("strong", &[], vec![t(s(p, "name"))]))
                            .chain(arr(p, "ports").iter().map(|pp| {
                                let up = pp.get("ok").and_then(Value::as_bool) == Some(true);
                                status(
                                    if up { Tone::Ok } else { Tone::Bad },
                                    &format!(
                                        "Port {} {}",
                                        pp.get("port").and_then(Value::as_u64).unwrap_or(0),
                                        if up { "open" } else { "closed" }
                                    ),
                                )
                            }))
                            .collect(),
                    )
                })
                .collect()
        },
    );
    vec![
        cls("div", "grid", vec![conn, dev, cli, threat]),
        cls("div", "grid wide", vec![gateway, networks]),
        cls("div", "grid wide", vec![probe_card]),
    ]
}

// ---- devices ----------------------------------------------------------------------

pub fn devices(ov: &Value) -> Vec<Node> {
    if let Some(f) = failure(ov) {
        return vec![f];
    }
    let devices = site_devices(ov);
    let stats = arr(ov, "stats");
    let stat_of = |mac: &str| stats.iter().find(|s_| norm_mac(s(s_, "mac")) == norm_mac(mac));
    let rows: Vec<Node> = devices
        .iter()
        .map(|d| {
            let (tone, label) = device_tone(s(d, "state"), is_ignored(ov, s(d, "mac")));
            let st = stat_of(s(d, "mac"));
            let load = st.map_or("—".into(), |x| format!("{} / {}", pct(n(x, "cpu")), pct(n(x, "mem"))));
            el(
                "tr",
                &[],
                vec![
                    td("Name", "", vec![t(s(d, "name"))]),
                    td("Status", "", vec![status(tone, &label)]),
                    td("Model", "", vec![t(s(d, "model"))]),
                    td("Address", "mono", vec![t(s(d, "ip"))]),
                    td("Firmware", "mono", vec![t(s(d, "version"))]),
                    td(
                        "Uptime",
                        "num",
                        vec![t(st.map_or("—".into(), |x| uptime(n(x, "uptimeSec").unwrap_or(0.0))))],
                    ),
                    td("Processor and memory", "num", vec![t(load)]),
                    td(
                        "Clients",
                        "num",
                        vec![t(st
                            .and_then(|x| x.get("stations"))
                            .and_then(Value::as_i64)
                            .map_or("—".into(), |v| v.to_string()))],
                    ),
                ],
            )
        })
        .collect();
    if rows.is_empty() {
        return vec![empty("No devices reported for this site.")];
    }
    vec![panel(
        "devices",
        "Network devices",
        vec![table(
            vec![
                th("Name", false),
                th("Status", false),
                th("Model", false),
                th("Address", false),
                th("Firmware", false),
                th("Uptime", true),
                th("Processor and memory", true),
                th("Clients", true),
            ],
            rows,
        )],
    )]
}

// ---- clients ----------------------------------------------------------------------

pub fn clients(ov: &Value, site: Option<&str>, kind: &str) -> Vec<Node> {
    if let Some(f) = failure(ov) {
        return vec![f];
    }
    let all = arr(ov, "clients");
    let keep: Vec<&Value> = all
        .iter()
        .filter(|c| match kind {
            "wireless" | "wired" => s(c, "type").eq_ignore_ascii_case(kind),
            _ => true,
        })
        .collect();
    let pill = |label: &str, key: &str| {
        let extra = [("type", key)];
        let h = href("/clients", site, if key.is_empty() { &[] } else { &extra });
        let mut attrs = vec![("href", h.as_str()), ("class", "pill")];
        if key == kind || (key.is_empty() && kind.is_empty()) {
            attrs.push(("aria-current", "true"));
        }
        el("a", &attrs, vec![t(label)])
    };
    let filters = cls(
        "div",
        "chips",
        vec![pill("All", ""), pill("Wireless", "wireless"), pill("Wired", "wired")],
    );
    let rows: Vec<Node> = keep
        .iter()
        .take(500)
        .map(|c| {
            let wireless = s(c, "type").eq_ignore_ascii_case("wireless");
            el(
                "tr",
                &[],
                vec![
                    td(
                        "Name",
                        "",
                        vec![cls(
                            "span",
                            "cell",
                            vec![icon(if wireless { "wifi" } else { "wired" }), t(s(c, "name"))],
                        )],
                    ),
                    td("Address", "mono", vec![t(s(c, "ip"))]),
                    td("Hardware address", "mono", vec![t(s(c, "mac"))]),
                    td("Network", "", vec![t(s(c, "network"))]),
                    td(
                        "VLAN",
                        "num",
                        vec![t(c
                            .get("vlan")
                            .and_then(Value::as_i64)
                            .map_or("—".into(), |v| v.to_string()))],
                    ),
                    td("Access", "", vec![t(s(c, "access"))]),
                ],
            )
        })
        .collect();
    let body = if rows.is_empty() {
        vec![empty("No clients match.")]
    } else {
        vec![table(
            vec![
                th("Name", false),
                th("Address", false),
                th("Hardware address", false),
                th("Network", false),
                th("VLAN", true),
                th("Access", false),
            ],
            rows,
        )]
    };
    let mut body = body;
    if keep.len() > 500 {
        body.push(cls("p", "meta", vec![t(format!("Showing 500 of {}.", keep.len()))]));
    }
    body.insert(0, filters);
    vec![panel("clients", &format!("{} clients", keep.len()), body)]
}

// ---- threats ----------------------------------------------------------------------

fn sev_tone(sev: &str) -> Tone {
    match sev {
        "VERY_HIGH" | "HIGH" => Tone::Bad,
        "MEDIUM" => Tone::Warn,
        "LOW" => Tone::Info,
        _ => Tone::Neutral,
    }
}

pub fn threats(thr: &Value) -> Vec<Node> {
    if thr.get("ok").and_then(Value::as_bool) != Some(true) {
        return vec![notice(
            true,
            "Security events unavailable",
            thr.get("error")
                .and_then(Value::as_str)
                .unwrap_or("No answer from UniFi."),
        )];
    }
    if thr.get("unsupported").and_then(Value::as_bool) == Some(true) {
        return vec![notice(
            false,
            "Not supported",
            "This console firmware has no security event log, so there is nothing to show.",
        )];
    }
    let w = |k: &str| {
        thr.pointer(&format!("/windows/{k}"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let summary = cls(
        "div",
        "grid",
        vec![
            panel("threats", "Last 24 hours", stat(w("h24").to_string(), "events")),
            panel("threats", "Last 7 days", stat(w("d7").to_string(), "events")),
            panel("threats", "Last 14 days", stat(w("d14").to_string(), "events")),
        ],
    );
    let sev = thr.get("bySeverity").and_then(Value::as_object);
    let sev_chips: Vec<Node> = sev
        .into_iter()
        .flatten()
        .map(|(k, v)| {
            status(
                sev_tone(k),
                &format!("{} {}", k.replace('_', " ").to_lowercase(), v.as_u64().unwrap_or(0)),
            )
        })
        .collect();
    let bars: Vec<(String, u32)> = arr(thr, "daily")
        .iter()
        .map(|d| {
            (
                s(d, "day").to_string(),
                d.get("total").and_then(Value::as_u64).unwrap_or(0) as u32,
            )
        })
        .collect();
    let daily = panel(
        "history",
        "Events per day",
        vec![
            bar_chart("threats-daily", "Security events per day", &bars),
            cls("div", "chips", sev_chips),
        ],
    );
    let group_rows: Vec<Node> = arr(thr, "groups")
        .iter()
        .take(25)
        .map(|g| {
            el(
                "tr",
                &[],
                vec![
                    td(
                        "Severity",
                        "",
                        vec![status(
                            sev_tone(s(g, "severity")),
                            &s(g, "severity").replace('_', " ").to_lowercase(),
                        )],
                    ),
                    td("Event", "", vec![t(s(g, "event"))]),
                    td("Direction", "", vec![t(s(g, "scope"))]),
                    td("From", "mono", vec![t(s(g, "src"))]),
                    td("To", "mono", vec![t(s(g, "dst"))]),
                    td(
                        "Count",
                        "num",
                        vec![t(g.get("count").and_then(Value::as_u64).unwrap_or(0).to_string())],
                    ),
                    td(
                        "Last seen",
                        "",
                        vec![t(sgt(g.get("last").and_then(Value::as_i64).unwrap_or(0)))],
                    ),
                ],
            )
        })
        .collect();
    let groups = panel(
        "threats",
        "Grouped events",
        if group_rows.is_empty() {
            vec![empty("No events in this window.")]
        } else {
            vec![table(
                vec![
                    th("Severity", false),
                    th("Event", false),
                    th("Direction", false),
                    th("From", false),
                    th("To", false),
                    th("Count", true),
                    th("Last seen", false),
                ],
                group_rows,
            )]
        },
    );
    vec![summary, daily, groups]
}

// ---- history ----------------------------------------------------------------------

pub fn history(h: &Value, site: Option<&str>, range: &str) -> Vec<Node> {
    let pill = |key: &'static str, label: &'static str| {
        let hr = href("/history", site, &[("range", key)]);
        let mut attrs = vec![("href", hr.as_str()), ("class", "pill")];
        if key == range {
            attrs.push(("aria-current", "true"));
        }
        el("a", &attrs, vec![t(label)])
    };
    let ranges = cls(
        "div",
        "chips",
        vec![pill("6h", "6 hours"), pill("24h", "24 hours"), pill("7d", "7 days")],
    );
    let buckets = arr(h, "buckets");
    let col = |k: &str| -> Vec<Option<f64>> { buckets.iter().map(|b| n(b, k)).collect() };
    let scaled = |k: &str, f: f64| -> Vec<Option<f64>> { col(k).into_iter().map(|v| v.map(|x| x * f)).collect() };
    let have = buckets.iter().any(|b| n(b, "n").unwrap_or(0.0) > 0.0);
    let mut out = vec![ranges];
    if !have {
        out.push(empty("The poller has recorded nothing in this range yet."));
        return out;
    }
    let sr = |class: &'static str, key_class: &'static str, label: &'static str, values| Series {
        class,
        key_class,
        label,
        values,
    };
    out.push(cls(
        "div",
        "grid wide",
        vec![
            panel(
                "overview",
                "Internet availability",
                vec![line_chart(
                    "h-wan",
                    "Internet availability",
                    "%",
                    Some(100.0),
                    &[sr("c-pos", "k-pos", "Available", scaled("wan", 100.0))],
                )],
            ),
            panel(
                "history",
                "UniFi response time",
                vec![line_chart(
                    "h-lat",
                    "UniFi response time",
                    " ms",
                    None,
                    &[
                        sr("c-info", "k-info", "Average", col("lat")),
                        sr("c-neg", "k-neg", "Slowest", col("latMax")),
                    ],
                )],
            ),
            panel(
                "devices",
                "Devices online",
                vec![line_chart(
                    "h-dev",
                    "Devices online",
                    "",
                    None,
                    &[
                        sr("c-pos", "k-pos", "Online", col("on")),
                        sr("c-neutral", "k-neutral", "Known", col("tot")),
                    ],
                )],
            ),
            panel(
                "clients",
                "Clients",
                vec![line_chart(
                    "h-cli",
                    "Clients",
                    "",
                    None,
                    &[
                        sr("c-info", "k-info", "Wireless", col("wifi")),
                        sr("c-pos", "k-pos", "Wired", col("wired")),
                    ],
                )],
            ),
            panel(
                "overview",
                "Internet traffic",
                vec![line_chart(
                    "h-bw",
                    "Internet traffic",
                    " Mbit/s",
                    None,
                    &[
                        sr("c-info", "k-info", "Download", scaled("rx", 8e-6)),
                        sr("c-neg", "k-neg", "Upload", scaled("tx", 8e-6)),
                    ],
                )],
            ),
            panel(
                "devices",
                "Gateway load",
                vec![line_chart(
                    "h-cpu",
                    "Gateway load",
                    "%",
                    Some(100.0),
                    &[sr("c-neutral", "k-neutral", "Processor", col("cpu"))],
                )],
            ),
        ],
    ));
    let svc: Vec<Node> = arr(h, "services")
        .iter()
        .map(|x| {
            let ok = x.get("ok").and_then(Value::as_bool) == Some(true);
            el(
                "tr",
                &[],
                vec![
                    td("Service", "", vec![t(s(x, "name"))]),
                    td(
                        "State",
                        "",
                        vec![status(
                            if ok { Tone::Ok } else { Tone::Bad },
                            if ok { "Up" } else { "Down" },
                        )],
                    ),
                    td(
                        "Time",
                        "num",
                        vec![t(format!("{} ms", x.get("ms").and_then(Value::as_u64).unwrap_or(0)))],
                    ),
                    td("Seen", "", vec![t(s(x, "seenAt"))]),
                ],
            )
        })
        .collect();
    if !svc.is_empty() {
        out.push(panel(
            "wired",
            "Watched services",
            vec![table(
                vec![
                    th("Service", false),
                    th("State", false),
                    th("Time", true),
                    th("Seen", false),
                ],
                svc,
            )],
        ));
    }
    out
}

// ---- firewall ---------------------------------------------------------------------

fn policy_rows(list: &[&Value]) -> Vec<Node> {
    list.iter()
        .map(|p| {
            let on = p.get("enabled").and_then(Value::as_bool) == Some(true);
            let action = s(p, "action").to_lowercase();
            el(
                "tr",
                &[],
                vec![
                    td("Name", "", vec![t(s(p, "name"))]),
                    td("From", "", vec![t(s(p, "from"))]),
                    td("To", "", vec![t(s(p, "to"))]),
                    td(
                        "Action",
                        "",
                        vec![status(if action == "allow" { Tone::Ok } else { Tone::Warn }, &action)],
                    ),
                    td(
                        "State",
                        "",
                        vec![status(
                            if on { Tone::Ok } else { Tone::Neutral },
                            if on { "On" } else { "Off" },
                        )],
                    ),
                ],
            )
        })
        .collect()
}

pub fn firewall(ov: &Value) -> Vec<Node> {
    if let Some(f) = failure(ov) {
        return vec![f];
    }
    let Some(fw) = ov.get("firewall").filter(|f| !f.is_null()) else {
        return vec![notice(
            false,
            "Firewall details unavailable",
            "The console bridge did not answer, so zones and policies are not shown.",
        )];
    };
    let pols: Vec<&Value> = arr(fw, "policies").iter().collect();
    let is_binding = |p: &&Value| s(p, "name").starts_with("bind: ") || s(p, "name").starts_with("mon: ");
    let bindings: Vec<&Value> = pols.iter().copied().filter(|p| is_binding(p)).collect();
    let others: Vec<&Value> = pols.iter().copied().filter(|p| !is_binding(p)).collect();
    let head = || {
        vec![
            th("Name", false),
            th("From", false),
            th("To", false),
            th("Action", false),
            th("State", false),
        ]
    };
    let bind_card = panel(
        "firewall",
        "Bindings",
        if bindings.is_empty() {
            vec![empty("No binding policies exist.")]
        } else {
            vec![table(head(), policy_rows(&bindings))]
        },
    );
    let zone_rows: Vec<Node> = arr(fw, "zones")
        .iter()
        .map(|z| {
            el(
                "tr",
                &[],
                vec![
                    td("Zone", "", vec![t(s(z, "name"))]),
                    td(
                        "Networks",
                        "",
                        vec![t(arr(z, "networks")
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", "))],
                    ),
                    td(
                        "Kind",
                        "",
                        vec![status(
                            Tone::Neutral,
                            if z.get("system").and_then(Value::as_bool) == Some(true) {
                                "Built in"
                            } else {
                                "Custom"
                            },
                        )],
                    ),
                ],
            )
        })
        .collect();
    let zones = panel(
        "zones",
        "Zones",
        vec![table(
            vec![th("Zone", false), th("Networks", false), th("Kind", false)],
            zone_rows,
        )],
    );
    let other_card = panel(
        "firewall",
        "Other policies",
        if others.is_empty() {
            vec![empty("No other custom policies.")]
        } else {
            vec![
                table(head(), policy_rows(&others)),
                cls(
                    "p",
                    "meta",
                    vec![t(format!(
                        "{} built-in policies are hidden.",
                        fw.get("systemCount").and_then(Value::as_u64).unwrap_or(0)
                    ))],
                ),
            ]
        },
    );
    vec![
        notice(
            false,
            "Read-only",
            "This page only shows policies. Changing them is done through the MCP server, with a dry run and a confirmation.",
        ),
        bind_card,
        cls("div", "grid wide", vec![zones, other_card]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_helpers() {
        assert_eq!(rate(Some(125_000.0)), "1.0 Mbit/s");
        assert_eq!(rate(None), "—");
        assert_eq!(uptime(90_000.0), "1d 1h");
        assert_eq!(uptime(f64::NAN), "—");
        assert!(sgt(0).ends_with("SGT") && sgt(0).starts_with("1970-01-01 08:00"));
        assert_eq!(
            href("/clients", Some("a b"), &[("type", "wired")]),
            "/clients?site=a%20b&type=wired"
        );
    }

    #[test]
    fn odd_json_never_panics() {
        for v in [
            Value::Null,
            serde_json::json!({"ok": true}),
            serde_json::json!({"ok": true, "devices": 5, "clients": [1, null, "x"], "stats": [[]]}),
            serde_json::json!([]),
        ] {
            let _ = overview(&v, &v);
            let _ = devices(&v);
            let _ = clients(&v, None, "wired");
            let _ = threats(&v);
            let _ = history(&v, None, "6h");
            let _ = firewall(&v);
        }
    }
}
