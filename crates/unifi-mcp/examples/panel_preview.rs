//! Writes the panels with made-up data, to look at them without a network or a server:
//! `cargo run -p unifi-mcp --example panel_preview -- <folder>`.
//!
//! For each panel: `<name>-<theme>.html`, the page as it stands once its result has arrived, and
//! `<name>.html.txt`, the bare markup the tool result carries. `page.html` is the page itself.

use std::path::Path;

use serde_json::json;
use unifi_mcp::panels;
use unifi_mcp::unifi::{ClientOut, DeviceOut};

const NOW: &str = "2026-01-15T09:30:00Z";

fn device(name: &str, model: &str, last: u8, state: &str, firmware: &str) -> DeviceOut {
    DeviceOut {
        host_id: "console-a".into(),
        name: name.into(),
        model: model.into(),
        mac: format!("02:00:00:00:01:{last:02x}"),
        ip: format!("10.99.1.{last}"),
        state: state.into(),
        version: "7.4.1".into(),
        firmware: firmware.into(),
        product_line: "network".into(),
        host: "Example console".into(),
        network: "Management".into(),
        vlan: None,
    }
}

fn client(n: u8) -> ClientOut {
    let (name, kind, net) = match n % 7 {
        0 => ("Laptop", "WIRELESS", "Family"),
        1 => ("Phone", "WIRELESS", "Family"),
        2 => ("Television", "WIRED", "Media"),
        3 => ("Printer", "WIRED", "Office"),
        4 => ("Tablet", "WIRELESS", "Family"),
        5 => ("Visitor phone", "WIRELESS", "Guests"),
        _ => ("Living room speaker with a rather long name", "WIRELESS", "Media"),
    };
    ClientOut {
        id: format!("c{n}"),
        name: format!("{name} {n}"),
        kind: kind.into(),
        ip: format!("10.99.20.{n}"),
        mac: format!("02:00:00:00:02:{n:02x}"),
        connected_at: "2026-01-14T18:05:00Z".into(),
        access: if net == "Guests" { "GUEST" } else { "DEFAULT" }.into(),
        network: net.into(),
        vlan: None,
    }
}

fn main() -> std::io::Result<()> {
    let out = std::env::args().nth(1).unwrap_or_else(|| "target/panels".into());
    let out = Path::new(&out);
    std::fs::create_dir_all(out)?;
    let event = |id: u8, action: &str, severity: &str, rule: Option<&str>, from: &str, to: &str| {
        json!({"id": id, "time": format!("2026-01-15T0{}:12:00Z", 9 - id % 9), "event": "THREAT_BLOCKED", "action": action,
            "severity": severity, "rule": rule, "scope": "inbound",
            "source": {"name": from, "ip": from}, "destination": {"name": to, "ip": if to.starts_with("203") { to } else { "10.99.20.9" }}})
    };
    let scan = Some("Port scan against several addresses");
    let threats = json!({"total": 9, "truncated": false, "by_action": {"blocked": 8, "detected": 1}, "by_severity": {"HIGH": 2, "MEDIUM": 1, "LOW": 6},
    "events": [
        event(1, "blocked", "LOW", scan, "198.51.100.7", "Storage"),
        event(2, "blocked", "LOW", scan, "198.51.100.7", "Storage"),
        event(3, "detected", "MEDIUM", Some("Unusual name lookup"), "Tablet 4", "203.0.113.9"),
        event(4, "blocked", "HIGH", Some("Known bad address"), "203.0.113.80", "Printer 3"),
        event(5, "blocked", "HIGH", Some("Login attempts on a camera"), "203.0.113.81", "Camera"),
        event(6, "blocked", "LOW", scan, "198.51.100.9", "Storage"),
        event(7, "blocked", "LOW", scan, "198.51.100.10", "Storage"),
        event(8, "blocked", "LOW", scan, "198.51.100.11", "Storage"),
        event(9, "blocked", "LOW", None, "198.51.100.12", "Storage"),
    ]});
    let quiet = json!({"total": 0, "truncated": false, "by_action": {}, "by_severity": {}, "events": []});
    let devices = [
        device("Gateway", "UXG Max", 1, "online", "upToDate"),
        device("Hall switch", "USW 24 PoE", 2, "online", "updateAvailable"),
        device("Garden access point", "U7 Outdoor", 3, "offline", "upToDate"),
        device("Office access point", "U7 Pro", 4, "updating", "upToDate"),
    ];
    let clients: Vec<ClientOut> = (1..=29).map(client).collect();
    let shown = [
        ("threats", panels::threats(&threats, 7, NOW)),
        ("threats-quiet", panels::threats(&quiet, 7, NOW)),
        ("devices", panels::devices(&devices, NOW)),
        ("clients", panels::clients(&clients, NOW)),
        ("clients-few", panels::clients(&clients[..5], NOW)),
    ];
    std::fs::write(out.join("page.html"), panels::page())?;
    for (name, p) in &shown {
        println!("== {name}\n{}\n", p.text("the list tool"));
        std::fs::write(out.join(format!("{name}.html.txt")), &p.html)?;
        for theme in ["light", "dark"] {
            // The page with the panel already in place, and no script.
            let page = panels::page();
            let head = page.split("<body>").next().unwrap_or_default();
            let head = head.replacen("<html", &format!("<html data-theme=\"{theme}\""), 1);
            let body = format!("<body><main id=\"panel\">{}</main></body></html>", p.html);
            std::fs::write(out.join(format!("{name}-{theme}.html")), head + &body)?;
        }
    }
    Ok(())
}
