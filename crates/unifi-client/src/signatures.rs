//! One device exempted from one intrusion-prevention signature ("Allow Signature" in
//! the console).
//!
//! The console keeps this as `alerts` in its `ips_suppression` settings section, next to
//! the allow list, one entry a signature. An entry of type `track` holds for the addresses
//! in its `tracking` list; one of type `all` holds for everybody. A change here adds or
//! removes one address of one `track` entry, and never makes an entry for everybody: when
//! the last address goes, the entry goes with it. The section is saved and read back the
//! way `allow_list` does it.

use std::net::Ipv4Addr;

use serde_json::{Value, json};

use crate::unifi::{Ids, R, Unifi, UpErr, s};

const LIST: &str = "alerts";

/// A signature, as the console names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub id: u32,
    pub name: String,
    pub category: String,
}

impl Signature {
    /// The name and category are shown in the console, so they must read like its own.
    pub fn check(id: u32, name: &str, category: &str) -> Result<Self, String> {
        let (name, category) = (name.trim(), category.trim());
        if id == 0 {
            return Err("signature_id must be the number of one signature, such as 2100498.".into());
        }
        if name.is_empty() || name.len() > 200 || !name.chars().all(|c| c == ' ' || c.is_ascii_graphic()) {
            return Err("signature must be the signature's name, 1 to 200 plain characters.".into());
        }
        let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if category.is_empty() || category.len() > 64 || !category.chars().all(plain) {
            return Err("category must be the console's category name, such as emerging-scan.".into());
        }
        Ok(Self {
            id,
            name: name.into(),
            category: category.into(),
        })
    }
}

/// Which end of the traffic the exempted address is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Source,
    Destination,
    Both,
}

impl Side {
    fn word(self) -> &'static str {
        match self {
            Side::Source => "src",
            Side::Destination => "dest",
            Side::Both => "both",
        }
    }
}

/// One change, worked out from what the console holds.
#[derive(Debug, Clone)]
pub struct SignaturePlan {
    /// The address added, or the entries for it that were removed, as the console writes them.
    pub changed: Vec<Value>,
    /// The signature's entry before and after; null when there is none.
    pub before: Value,
    pub after: Value,
    /// The whole section with the change in it.
    section: Value,
}

fn alerts_of(section: &Value) -> Result<Vec<Value>, String> {
    match section.get(LIST) {
        None => Ok(vec![]),
        Some(Value::Array(a)) if a.iter().all(Value::is_object) => Ok(a.clone()),
        Some(_) => Err("The console keeps its allowed signatures in a form this version does not know. Nothing was changed; use the UniFi interface.".into()),
    }
}

fn odd(id: u32) -> String {
    format!(
        "The console's entry for signature {id} is in a form this version does not know. Nothing was changed; use the UniFi interface."
    )
}

fn is_for(e: &Value, ip: Ipv4Addr) -> bool {
    s(e, "mode") == "ip" && s(e, "value").trim().parse() == Ok(ip)
}

/// Where the signature's entry stands, if it has one, and the addresses in it.
fn entry_of(alerts: &[Value], id: u32) -> Result<Option<(usize, Vec<Value>)>, String> {
    let mut hits = alerts
        .iter()
        .enumerate()
        .filter(|(_, e)| e["id"] == id && e.get("gid").is_none_or(|g| *g == 1));
    let Some((at, e)) = hits.next() else { return Ok(None) };
    if hits.next().is_some() {
        return Err(odd(id));
    }
    match (s(e, "type").as_str(), &e["tracking"]) {
        ("all", _) => Err(format!(
            "Signature {id} is already allowed for every device on this site. That is not made or changed here; use the UniFi interface."
        )),
        ("track", Value::Array(t)) if !t.is_empty() && t.iter().all(Value::is_object) => Ok(Some((at, t.clone()))),
        _ => Err(odd(id)),
    }
}

fn plan_add(section: Value, sig: &Signature, ip: Ipv4Addr, side: Side) -> Result<SignaturePlan, String> {
    let mut alerts = alerts_of(&section)?;
    let new = json!({"mode": "ip", "value": ip.to_string(), "direction": side.word()});
    let (before, at) = match entry_of(&alerts, sig.id)? {
        Some((at, mut tracking)) => {
            if let Some(e) = tracking.iter().find(|e| is_for(e, ip)) {
                return Err(format!(
                    "{ip} is already exempt from signature {} (direction {}). Nothing was changed; remove it first to change the direction.",
                    sig.id,
                    s(e, "direction")
                ));
            }
            let before = alerts[at].clone();
            tracking.push(new.clone());
            alerts[at]["tracking"] = json!(tracking);
            (before, at)
        }
        None => {
            alerts.push(
                json!({"id": sig.id, "gid": 1, "type": "track", "category": sig.category,
                "signature": sig.name, "tracking": [new]}),
            );
            (Value::Null, alerts.len() - 1)
        }
    };
    let after = alerts[at].clone();
    Ok(done(section, alerts, vec![new], before, after))
}

fn plan_remove(section: Value, id: u32, ip: Ipv4Addr) -> Result<SignaturePlan, String> {
    let mut alerts = alerts_of(&section)?;
    let none = || format!("{ip} is not exempt from signature {id} as a single address. Nothing was changed.");
    let (at, tracking) = entry_of(&alerts, id)?.ok_or_else(none)?;
    let (gone, left): (Vec<Value>, Vec<Value>) = tracking.into_iter().partition(|e| is_for(e, ip));
    if gone.is_empty() {
        return Err(none());
    }
    let before = alerts[at].clone();
    // An entry without addresses must not stay: a console could read it as "for everybody".
    let after = if left.is_empty() {
        alerts.remove(at);
        Value::Null
    } else {
        alerts[at]["tracking"] = json!(left);
        alerts[at].clone()
    };
    Ok(done(section, alerts, gone, before, after))
}

fn done(mut section: Value, alerts: Vec<Value>, changed: Vec<Value>, before: Value, after: Value) -> SignaturePlan {
    section[LIST] = json!(alerts);
    SignaturePlan {
        changed,
        before,
        after,
        section,
    }
}

/// Is all of `sent` still in `now`? The console may add fields and reorder a list, never drop or add an entry.
fn holds(sent: &Value, now: &Value) -> bool {
    match (sent, now) {
        (Value::Object(a), Value::Object(b)) => a.iter().all(|(k, v)| b.get(k).is_some_and(|w| holds(v, w))),
        (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().all(|v| b.iter().any(|w| holds(v, w))),
        _ => sent == now,
    }
}

/// What the console holds after the write against what was sent: the names of the parts that differ.
fn differences(sent: &Value, now: &Value) -> Vec<String> {
    let gone = |k: &str| now.get(k).is_none_or(|w| !holds(&sent[k], w));
    sent.as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| k.as_str())
        .filter(|k| gone(k))
        .map(|k| match k {
            LIST => "the allowed signatures".to_string(),
            k => format!("the setting {k:?}"),
        })
        .collect()
}

impl Unifi {
    /// Work an exemption out and change nothing.
    pub async fn plan_signature_add(&self, ids: &Ids, sig: &Signature, ip: Ipv4Addr, side: Side) -> R<SignaturePlan> {
        plan_add(self.suppression_section(ids).await?, sig, ip, side).map_err(UpErr::Other)
    }

    /// Work out what taking an exemption back would leave, and change nothing.
    pub async fn plan_signature_remove(&self, ids: &Ids, id: u32, ip: Ipv4Addr) -> R<SignaturePlan> {
        plan_remove(self.suppression_section(ids).await?, id, ip).map_err(UpErr::Other)
    }

    /// Exempt one address, from the section as it is now, and check it.
    pub async fn signature_add(&self, ids: &Ids, sig: &Signature, ip: Ipv4Addr, side: Side) -> R<SignaturePlan> {
        let lock = self.suppression_lock(ids);
        let _one = lock.lock().await;
        let p = self.plan_signature_add(ids, sig, ip, side).await?;
        self.save_signatures(ids, p).await
    }

    /// Take one exemption back, and check it.
    pub async fn signature_remove(&self, ids: &Ids, id: u32, ip: Ipv4Addr) -> R<SignaturePlan> {
        let lock = self.suppression_lock(ids);
        let _one = lock.lock().await;
        let p = self.plan_signature_remove(ids, id, ip).await?;
        self.save_signatures(ids, p).await
    }

    async fn save_signatures(&self, ids: &Ids, p: SignaturePlan) -> R<SignaturePlan> {
        self.save_suppression(ids, &p.section, |now| differences(&p.section, now))
            .await?;
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(10, 99, 1, 10);
    const OTHER: Ipv4Addr = Ipv4Addr::new(10, 99, 1, 11);

    fn sig(id: u32) -> Signature {
        Signature::check(id, "ET SCAN made up", "emerging-scan").unwrap()
    }

    fn section() -> Value {
        json!({"_id": "s1", "key": "ips_suppression",
            "alerts": [
                {"id": 1, "gid": 1, "type": "all", "category": "emerging-scan"},
                {"id": 2, "gid": 1, "type": "track", "category": "emerging-dns", "signature": "two", "later": 7,
                 "tracking": [{"mode": "ip", "value": "203.0.113.7", "direction": "both"},
                              {"mode": "subnet", "value": "10.99.1.0/24", "direction": "src"}]}],
            "whitelist": [{"mode": "ip", "value": "198.51.100.7", "direction": "both"}]})
    }

    #[test]
    fn a_new_signature_gets_an_entry_for_one_address_and_the_undo_takes_it_out() {
        let add = plan_add(section(), &sig(3), IP, Side::Source).unwrap();
        assert!(add.before.is_null());
        assert_eq!(
            add.after,
            json!({"id": 3, "gid": 1, "type": "track", "category": "emerging-scan", "signature": "ET SCAN made up",
                "tracking": [{"mode": "ip", "value": "10.99.1.10", "direction": "src"}]})
        );
        assert_eq!(
            add.section["alerts"].as_array().unwrap()[..2],
            section()["alerts"].as_array().unwrap()[..]
        );
        assert_eq!(add.section["whitelist"], section()["whitelist"]);
        // The last address takes the entry with it: none is left open for everybody.
        let undo = plan_remove(add.section, 3, IP).unwrap();
        assert_eq!(undo.section, section());
        assert!(undo.after.is_null());
    }

    #[test]
    fn an_entry_that_is_there_keeps_all_it_has() {
        let add = plan_add(section(), &sig(2), IP, Side::Both).unwrap();
        let mut want = section();
        want["alerts"][1]["tracking"]
            .as_array_mut()
            .unwrap()
            .push(json!({"mode": "ip", "value": "10.99.1.10", "direction": "both"}));
        assert_eq!(add.section, want, "its own name, category and later field stay");
        assert_eq!(plan_remove(add.section, 2, IP).unwrap().section, section());
    }

    #[test]
    fn what_is_there_already_for_everybody_or_not_understood_changes_nothing() {
        for step in [
            plan_add(section(), &sig(1), IP, Side::Source),
            plan_remove(section(), 1, IP),
        ] {
            assert!(step.unwrap_err().contains("every device"));
        }
        let twice = plan_add(section(), &sig(3), IP, Side::Source).unwrap().section;
        assert!(
            plan_add(twice, &sig(3), IP, Side::Both)
                .unwrap_err()
                .contains("already exempt")
        );
        // The subnet that covers the address is not the address.
        assert!(plan_remove(section(), 2, OTHER).unwrap_err().contains("not exempt"));
        assert!(plan_remove(section(), 9, IP).unwrap_err().contains("not exempt"));
        for tracking in [json!([]), json!("x"), json!(["10.99.1.10"]), Value::Null] {
            let mut v = section();
            v["alerts"][1]["tracking"] = tracking;
            assert!(plan_add(v.clone(), &sig(2), IP, Side::Source).is_err());
            assert!(plan_remove(v, 2, IP).is_err());
        }
        let mut v = section();
        v["alerts"][1]["type"] = json!("later");
        assert!(plan_add(v, &sig(2), IP, Side::Source).is_err());
        let mut v = section();
        v["alerts"][0]["id"] = json!(2);
        assert!(
            plan_add(v, &sig(2), IP, Side::Source).is_err(),
            "two entries for one signature"
        );
        let mut v = section();
        v["alerts"] = json!({});
        assert!(plan_add(v, &sig(2), IP, Side::Source).is_err());
    }

    #[test]
    fn a_loss_or_an_extra_is_noticed_and_an_added_field_is_not() {
        let p = plan_add(section(), &sig(3), IP, Side::Source).unwrap();
        let mut now = p.section.clone();
        now["alerts"][2]["_id"] = json!("e3");
        now["new"] = json!(1);
        now["alerts"].as_array_mut().unwrap().reverse();
        assert!(differences(&p.section, &now).is_empty());
        let mut wide = p.section.clone();
        wide["alerts"][2]["type"] = json!("all");
        assert_eq!(differences(&p.section, &wide), ["the allowed signatures"]);
        now["alerts"].as_array_mut().unwrap().pop();
        now["whitelist"] = json!([]);
        assert_eq!(
            differences(&p.section, &now),
            ["the allowed signatures", "the setting \"whitelist\""]
        );
    }

    #[test]
    fn a_signature_reads_like_one_of_the_consoles() {
        assert!(Signature::check(0, "x", "emerging-scan").is_err());
        for name in ["", " ", "a\nb", &"x".repeat(201)] {
            assert!(Signature::check(5, name, "emerging-scan").is_err(), "{name:?}");
        }
        for category in ["", "Emerging Scan", "a/b", "a\""] {
            assert!(Signature::check(5, "x", category).is_err(), "{category:?}");
        }
    }
}
