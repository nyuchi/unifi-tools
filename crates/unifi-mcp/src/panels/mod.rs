//! Visual panels (MCP Apps): what `unifi_show_panel` draws inside a conversation.
//!
//! Every panel is rendered here, in Rust, from Mzizi components and tokens, and travels in the
//! tool result's `_meta`, which hosts hand to the panel and keep out of the model's context. One
//! page, [`page`], serves all of them: the stylesheet, a loading state and the short handshake
//! script in `bridge.js`, the one thing a sandboxed panel cannot do without a script.
//!
//! Names on a network are chosen by whoever owns the device, so all of them are hostile input:
//! they only ever become Mzizi text nodes, which the serialiser escapes.
//!
//! A client that draws nothing gets the same facts as text: [`Panel::text`].

mod style;

use std::collections::BTreeMap;

use mzizi_roots::components::{badge, card};
use mzizi_roots::{Node, render_to_string};
use rmcp::model::{JsonObject, MetaObject, Resource, ResourceContents};
use serde_json::{Value, json};

use crate::unifi::{ClientOut, DeviceOut};

/// The page the panel tool points at. All panels share it.
pub const URI: &str = "ui://unifi/panel.html";
/// The MIME type that marks an MCP Apps page.
pub const MIME: &str = "text/html;profile=mcp-app";
/// The extension id, as declared in the server's capabilities.
pub const EXTENSION: &str = "io.modelcontextprotocol/ui";
/// Where a tool result carries its rendered panel. `bridge.js` reads the same key.
pub const META_KEY: &str = "unifi-mcp/panel";
/// Rows drawn in one panel; the rest are counted, and the list tools have them all.
pub const MAX_ROWS: usize = 100;

const BRIDGE: &str = include_str!("bridge.js");

/// A rendered panel and the same facts in words.
pub struct Panel {
    pub title: String,
    /// One sentence: what the panel says at a glance.
    pub summary: String,
    /// What needs a look, most urgent first.
    pub attention: Vec<String>,
    /// The markup for `_meta`.
    pub html: String,
}

impl Panel {
    /// The answer for a client that draws no panel, and for the model.
    pub fn text(&self, operation: &str) -> String {
        let mut out = vec![self.summary.clone()];
        out.extend(self.attention.iter().map(|a| format!("- {a}")));
        out.push(format!("Every row: unifi_execute, operation {operation}."));
        out.join("\n")
    }
}

// ---- the page --------------------------------------------------------------------

/// The page every panel is shown in. Self-contained: it loads nothing.
pub fn page() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\
             <meta name=\"color-scheme\" content=\"light dark\"><title>UniFi</title><style>{css}</style></head>\
             <body><main id=\"panel\" aria-live=\"polite\">{loading}</main>\
             <div class=\"foot\"><button id=\"full\" type=\"button\" hidden>Full screen</button></div>\
             <script>{BRIDGE}</script></body></html>",
            css = style::css(),
            loading = render_to_string(&[loading()]),
        )
    })
}

fn object(v: Value) -> JsonObject {
    match v {
        Value::Object(m) => m,
        _ => JsonObject::new(),
    }
}

/// `_meta` of the tool: which page draws its results. The flat key is the older spelling, which
/// the official SDK still writes beside the current one.
pub fn tool_meta() -> MetaObject {
    MetaObject(object(
        json!({"ui": {"resourceUri": URI, "visibility": ["model", "app"]}, "ui/resourceUri": URI}),
    ))
}

/// `_meta` of the page: no outside origin of any kind, no host frame (the panel draws its own card).
fn page_meta() -> MetaObject {
    MetaObject(object(json!({"ui": {
        "csp": {"connectDomains": [], "resourceDomains": []},
        "prefersBorder": false,
        "availableDisplayModes": ["inline", "fullscreen"],
    }})))
}

pub fn resource() -> Resource {
    Resource::new(URI, "unifi_panel")
        .with_title("UniFi panel")
        .with_description("The page that draws what unifi_show_panel returns: threats, devices or connected clients.")
        .with_mime_type(MIME)
        .with_meta(page_meta())
}

pub fn contents() -> ResourceContents {
    ResourceContents::text(page(), URI)
        .with_mime_type(MIME)
        .with_meta(page_meta())
}

pub fn result_meta(p: &Panel) -> MetaObject {
    MetaObject(object(json!({META_KEY: p.html})))
}

// ---- pieces ----------------------------------------------------------------------

fn t(s: impl Into<String>) -> Node {
    Node::text(s)
}

fn el(tag: &'static str, class: &str, kids: Vec<Node>) -> Node {
    Node::element(tag, &[("class", class)], kids)
}

fn icon(name: &str) -> Node {
    // The dashboard's Mzizi glyphs (24px grid, 1.75 stroke, no plate).
    let paths: &[&str] = match name {
        "devices" => &["M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01"],
        "clients" => &["M9 11a4 4 0 100-8 4 4 0 000 8zM2 20a7 7 0 0114 0M16 3.5a4 4 0 010 7.5M18 13.5a7 7 0 014 6.5"],
        "threats" => &["M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"],
        "ok" => &["M5 13l4 4L19 7"],
        "warn" => &["M12 3.5l9.5 16.5h-19L12 3.5zM12 10v4M12 17h.01"],
        "bad" => &["M6 18L18 6M6 6l12 12"],
        _ => &["M12 21a9 9 0 100-18 9 9 0 000 18zM12 11v5M12 8h.01"],
    };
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
        paths
            .iter()
            .map(|d| Node::element("path", &[("d", d)], vec![]))
            .collect(),
    )
}

#[derive(Clone, Copy, PartialEq)]
enum Tone {
    Ok,
    Warn,
    Bad,
    Info,
    Plain,
}

/// A badge. The words carry the state; the colour and the glyph only repeat it.
fn chip(tone: Tone, label: &str) -> Node {
    let (class, glyph) = match tone {
        Tone::Ok => ("st-ok", Some("ok")),
        Tone::Warn => ("st-warn", Some("warn")),
        Tone::Bad => ("st-bad", Some("bad")),
        Tone::Info => ("st-info", None),
        Tone::Plain => ("", None),
    };
    let mut b = badge::node(&badge::RenderProps {
        variant: badge::BadgeVariant::Secondary,
        class: class.into(),
        text: label.into(),
    });
    if let (Node::Element { children, .. }, Some(g)) = (&mut b, glyph) {
        children.insert(0, icon(g));
    }
    b
}

fn chips(kids: Vec<Node>) -> Node {
    el("div", "chips", kids)
}

/// A time the bridge rewrites in the reader's zone; readable in UTC without it.
fn when(rfc3339: &str) -> Node {
    let shown = rfc3339
        .get(..16)
        .map_or(rfc3339.to_string(), |s| format!("{} UTC", s.replace('T', " ")));
    Node::element("time", &[("datetime", rfc3339)], vec![t(shown)])
}

/// One row: a name with its state beside it, and the details under both.
fn row(name: &str, state: Vec<Node>, details: Vec<Vec<Node>>) -> Node {
    let mut kids = vec![el(
        "div",
        "head",
        vec![el("span", "name", vec![t(name)]), el("span", "state", state)],
    )];
    kids.extend(
        details
            .into_iter()
            .filter(|d| !d.is_empty())
            .map(|d| el("div", "meta", d)),
    );
    el("li", "row", kids)
}

fn list(rows: Vec<Node>) -> Node {
    el("ul", "rows", rows)
}

/// A section that opens on a tap, with no script.
fn fold(label: &str, count: usize, open: bool, body: Node) -> Node {
    let summary = el(
        "summary",
        "fold",
        vec![
            el("span", "name", vec![t(label)]),
            el("span", "count", vec![t(count.to_string())]),
        ],
    );
    let attrs: &[(&str, &str)] = if open { &[("open", "")] } else { &[] };
    Node::element("details", attrs, vec![summary, body])
}

/// The first rows in view, the rest behind one tap.
fn first_then_more(mut rows: Vec<Node>, first: usize) -> Vec<Node> {
    if rows.len() <= first + 1 {
        return vec![list(rows)];
    }
    let rest = rows.split_off(first);
    vec![list(rows), fold("Show the rest", rest.len(), false, list(rest))]
}

fn not_drawn(total: usize, drawn: usize) -> Option<Node> {
    (total > drawn).then(|| {
        el(
            "p",
            "meta",
            vec![t(format!("Showing {drawn} of {total}. Ask Claude for the rest."))],
        )
    })
}

fn frame(icon_name: &str, title: &str, lead: &str, body: Vec<Node>, read_at: &str) -> String {
    let mut content = vec![el("p", "lead", vec![t(lead)])];
    content.extend(body);
    content.push(el("p", "meta", vec![t("Read from UniFi: "), when(read_at)]));
    render_to_string(&[card::node(&card::RenderProps {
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
                children: content,
            }),
        ],
        ..card::RenderProps::default()
    })])
}

fn loading() -> Node {
    el(
        "div",
        "loading",
        vec![
            el("p", "lead", vec![t("Reading your UniFi network…")]),
            Node::element("div", &[("class", "bone"), ("aria-hidden", "true")], vec![]),
            Node::element("div", &[("class", "bone"), ("aria-hidden", "true")], vec![]),
        ],
    )
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// `VERY_HIGH` and `THREAT_BLOCKED` as people write them.
fn words(code: &str) -> String {
    let s = code.trim().replace('_', " ").to_lowercase();
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_lowercase().chain(c).collect())
}

fn joined(parts: &[&str]) -> String {
    let kept: Vec<&str> = parts.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).collect();
    kept.join(" · ")
}

fn line(parts: &[&str]) -> Vec<Node> {
    let s = joined(parts);
    if s.is_empty() { vec![] } else { vec![t(s)] }
}

// ---- devices ---------------------------------------------------------------------

fn device_state(state: &str) -> (Tone, String) {
    match state.to_lowercase().as_str() {
        "online" => (Tone::Ok, "Online".into()),
        "offline" => (Tone::Bad, "Offline".into()),
        "" | "unknown" => (Tone::Plain, "Unknown".into()),
        _ => (Tone::Warn, words(state)),
    }
}

/// UniFi writes `updateAvailable` for a device with newer firmware waiting.
fn update_waiting(d: &DeviceOut) -> bool {
    d.firmware.eq_ignore_ascii_case("updateAvailable")
}

pub fn devices(all: &[DeviceOut], read_at: &str) -> Panel {
    let is = |d: &DeviceOut, tone: Tone| device_state(&d.state).0 == tone;
    let online = all.iter().filter(|d| is(d, Tone::Ok)).count();
    let updates = all.iter().filter(|d| update_waiting(d)).count();
    let mut hosts: Vec<&str> = all.iter().map(|d| d.host.as_str()).collect();
    hosts.sort_unstable();
    hosts.dedup();

    // Whatever is not online comes first, then the console's own order.
    let mut rows: Vec<&DeviceOut> = all.iter().collect();
    rows.sort_by_key(|d| match device_state(&d.state).0 {
        Tone::Bad => 0,
        Tone::Warn => 1,
        Tone::Plain => 2,
        _ => 3,
    });
    let attention: Vec<String> = rows
        .iter()
        .filter(|d| !is(d, Tone::Ok))
        .take(10)
        .map(|d| format!("{}: {}", d.name, device_state(&d.state).1.to_lowercase()))
        .collect();
    let summary = match all.len() {
        0 => "UniFi reports no devices.".to_string(),
        n if online == n => format!("All {} online.", plural(n, "device is", "devices are")),
        n => format!("{online} of {} online.", plural(n, "device is", "devices are")),
    };
    let mut badges = vec![];
    if updates > 0 {
        badges.push(chip(Tone::Info, &plural(updates, "update waiting", "updates waiting")));
    }
    let nodes: Vec<Node> = rows
        .iter()
        .take(MAX_ROWS)
        .map(|d| {
            let (tone, label) = device_state(&d.state);
            let mut state = vec![];
            if update_waiting(d) {
                state.push(chip(Tone::Info, "Update waiting"));
            }
            state.push(chip(tone, &label));
            let version = if d.version.is_empty() {
                String::new()
            } else {
                format!("Firmware {}", d.version)
            };
            let host = if hosts.len() > 1 { d.host.as_str() } else { "" };
            row(&d.name, state, vec![line(&[&d.model, &d.ip, &version, host])])
        })
        .collect();
    let drawn = nodes.len();
    let mut body = vec![];
    if !badges.is_empty() {
        body.push(chips(badges));
    }
    if drawn > 0 {
        body.extend(first_then_more(nodes, 8));
    }
    body.extend(not_drawn(all.len(), drawn));
    Panel {
        html: frame("devices", "Network devices", &summary, body, read_at),
        title: "Network devices".into(),
        summary,
        attention,
    }
}

// ---- clients ---------------------------------------------------------------------

fn link(kind: &str) -> String {
    match kind.to_uppercase().as_str() {
        "WIRELESS" => "Wi-Fi".into(),
        "WIRED" => "Wired".into(),
        "VPN" => "VPN".into(),
        "" => "Unknown".into(),
        _ => words(kind),
    }
}

fn guest(c: &ClientOut) -> bool {
    c.access.eq_ignore_ascii_case("GUEST")
}

pub fn clients(all: &[ClientOut], read_at: &str) -> Panel {
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut nets: BTreeMap<&str, Vec<&ClientOut>> = BTreeMap::new();
    for c in all {
        *kinds.entry(link(&c.kind)).or_insert(0) += 1;
        nets.entry(c.network.as_str()).or_default().push(c);
    }
    let guests = all.iter().filter(|c| guest(c)).count();
    let mut by_kind: Vec<(String, usize)> = kinds.into_iter().collect();
    by_kind.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let split: Vec<String> = by_kind
        .iter()
        .map(|(k, n)| format!("{n} {}", if k == "Wired" { "wired" } else { k }))
        .collect();

    let summary = if all.is_empty() {
        "Nothing is connected right now.".to_string()
    } else {
        format!(
            "{} connected: {}.",
            plural(all.len(), "device is", "devices are"),
            split.join(", ")
        )
    };
    let badges = if guests > 0 {
        vec![chip(Tone::Info, &plural(guests, "guest", "guests"))]
    } else {
        vec![]
    };
    // The busiest network first; devices UniFi places on no network last.
    let mut groups: Vec<(&str, Vec<&ClientOut>)> = nets.into_iter().collect();
    groups.sort_by(|a, b| {
        a.0.is_empty()
            .cmp(&b.0.is_empty())
            .then(b.1.len().cmp(&a.1.len()))
            .then(a.0.cmp(b.0))
    });

    let open = all.len() <= 8 || groups.len() == 1;
    let mut left = MAX_ROWS;
    let mut body = if badges.is_empty() { vec![] } else { vec![chips(badges)] };
    let mut attention = vec![];
    for (net, mut members) in groups {
        let label = if net.is_empty() { "No network named" } else { net };
        attention.push(format!("{label}: {}", members.len()));
        members.sort_by_key(|c| c.name.to_lowercase());
        let rows: Vec<Node> = members
            .iter()
            .take(left)
            .map(|c| {
                let mut state = vec![];
                if guest(c) {
                    state.push(chip(Tone::Info, "Guest"));
                }
                state.push(chip(Tone::Plain, &link(&c.kind)));
                let since = if c.connected_at.is_empty() {
                    vec![]
                } else {
                    vec![t("Since "), when(&c.connected_at)]
                };
                row(&c.name, state, vec![line(&[&c.ip, &c.mac]), since])
            })
            .collect();
        left -= rows.len();
        if !rows.is_empty() {
            body.push(fold(label, members.len(), open, list(rows)));
        }
    }
    attention.truncate(10);
    body.extend(not_drawn(all.len(), MAX_ROWS - left));
    Panel {
        html: frame("clients", "Connected now", &summary, body, read_at),
        title: "Connected now".into(),
        summary,
        attention,
    }
}

// ---- threats ---------------------------------------------------------------------

fn severity(code: &str) -> (Tone, u8) {
    match code {
        "VERY_HIGH" | "CRITICAL" => (Tone::Bad, 0),
        "HIGH" => (Tone::Bad, 1),
        "MEDIUM" => (Tone::Warn, 2),
        "LOW" => (Tone::Info, 3),
        _ => (Tone::Plain, 4),
    }
}

fn severity_label(code: &str) -> String {
    match code {
        "" | "UNKNOWN" => "Severity not given".into(),
        c => format!("{} severity", words(c)),
    }
}

/// "Detected" alone reads like good news, so it says that the traffic went through.
fn action(code: &str) -> (Tone, &'static str) {
    match code {
        "blocked" => (Tone::Ok, "Blocked"),
        "detected" => (Tone::Warn, "Seen, not blocked"),
        _ => (Tone::Plain, "Outcome not given"),
    }
}

/// Repeats of one thing: the same rule, outcome and parties.
struct Group<'a> {
    first: &'a Value,
    count: usize,
}

/// `v` is the answer of the `threats` operation, newest event first.
pub fn threats(v: &Value, days: u32, read_at: &str) -> Panel {
    let s = |v: &'_ Value, p: &str| v.pointer(p).and_then(Value::as_str).unwrap_or("").to_string();
    let n = |p: &str| v.pointer(p).and_then(Value::as_u64).unwrap_or(0) as usize;
    let total = n("/total");
    let (blocked, seen) = (n("/by_action/blocked"), n("/by_action/detected"));
    let unknown = total.saturating_sub(blocked + seen);
    let cut = v.get("truncated").and_then(Value::as_bool) == Some(true);
    let window = if days == 1 {
        "the last 24 hours".to_string()
    } else {
        format!("the last {days} days")
    };

    let party = |e: &Value, side: &str| {
        let (name, ip) = (s(e, &format!("/{side}/name")), s(e, &format!("/{side}/ip")));
        match (name.is_empty(), ip.is_empty() || ip == name) {
            (true, true) => "unknown".to_string(),
            (true, false) => ip,
            (false, true) => name,
            (false, false) => format!("{name} ({ip})"),
        }
    };
    let title_of = |e: &Value| {
        let rule = s(e, "/rule");
        if rule.is_empty() { words(&s(e, "/event")) } else { rule }
    };

    let events = v.get("events").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut groups: Vec<(String, Group)> = vec![];
    for e in &events {
        let key = [
            title_of(e),
            s(e, "/action"),
            s(e, "/severity"),
            party(e, "source"),
            party(e, "destination"),
        ]
        .join("\u{1f}");
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, g)) => g.count += 1,
            None => groups.push((key, Group { first: e, count: 1 })),
        }
    }
    // What got through first, then the most severe; the newest stays on top within each.
    groups.sort_by_key(|(_, g)| (s(g.first, "/action") == "blocked", severity(&s(g.first, "/severity")).1));

    let summary = if total == 0 {
        format!("No intrusion events in {window}.")
    } else {
        let mut parts = vec![];
        if blocked > 0 {
            parts.push(format!("{blocked} blocked"));
        }
        if seen > 0 {
            parts.push(format!("{seen} seen but not blocked"));
        }
        if unknown > 0 {
            parts.push(format!("{unknown} with no outcome given"));
        }
        let least = if cut { "At least " } else { "" };
        format!(
            "{least}{} in {window}: {}.",
            plural(total, "intrusion event", "intrusion events"),
            parts.join(", ")
        )
    };

    let mut badges = vec![];
    if total == 0 {
        badges.push(chip(Tone::Ok, "Quiet"));
    }
    if let Some(m) = v.get("by_severity").and_then(Value::as_object) {
        let mut sev: Vec<(&String, u64)> = m.iter().map(|(k, n)| (k, n.as_u64().unwrap_or(0))).collect();
        sev.sort_by_key(|(k, _)| severity(k).1);
        badges.extend(sev.iter().map(|(k, n)| {
            let l = severity_label(k);
            chip(severity(k).0, &format!("{n} {}", lower_first(&l)))
        }));
    }

    let mut attention = vec![];
    let mut rows = vec![];
    for (_, g) in groups.iter().take(MAX_ROWS) {
        let e = g.first;
        let (tone, outcome) = action(&s(e, "/action"));
        let (sev_tone, _) = severity(&s(e, "/severity"));
        let sev = severity_label(&s(e, "/severity"));
        let path = format!("{} to {}", party(e, "source"), party(e, "destination"));
        let times = if g.count > 1 {
            format!("{} times, last ", g.count)
        } else {
            String::new()
        };
        if attention.len() < 10 {
            attention.push(joined(&[&title_of(e), outcome, &sev, &path, &s(e, "/time")]));
        }
        rows.push(row(
            &title_of(e),
            vec![chip(tone, outcome), chip(sev_tone, &sev)],
            vec![
                line(&[&path, &words(&s(e, "/scope"))]),
                vec![t(times), when(&s(e, "/time"))],
            ],
        ));
    }
    let mut body = vec![chips(badges)];
    if !rows.is_empty() {
        body.extend(first_then_more(rows, 3));
    }
    if total > events.len() || groups.len() > MAX_ROWS {
        body.push(el(
            "p",
            "meta",
            vec![t(format!(
                "Drawn from the newest {} of {total} events. Ask Claude for the rest.",
                events.len()
            ))],
        ));
    }
    if cut {
        body.push(el(
            "p",
            "meta",
            vec![t(
                "UniFi's log held more than one reading takes, so older events are missing.",
            )],
        ));
    }
    // Only when a row is left without its rule: otherwise nothing is missing.
    if let Some(note) = v.get("rules_note").and_then(Value::as_str)
        && events.iter().any(|e| s(e, "/rule").is_empty())
    {
        body.push(el("p", "meta", vec![t(note.to_string())]));
    }
    Panel {
        html: frame("threats", "Threats", &summary, body, read_at),
        title: "Threats".into(),
        summary,
        attention,
    }
}
