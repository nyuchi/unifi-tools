//! The intrusion-prevention allow list: addresses whose traffic UniFi's
//! detection ignores ("Security Detection Allow List" in the console).
//!
//! The console keeps it as `whitelist` in its `ips_suppression` settings section,
//! next to the suppressed signatures, and a write replaces the whole section. So a
//! change here reads the section, alters one entry of the one list, sends everything
//! else back exactly as it came, and reads the result to check that nothing was lost.
//!
//! Only a single IPv4 address can be added or removed. Entries for a subnet or a
//! network are kept but never made or removed here.

use std::net::Ipv4Addr;

use reqwest::Method;
use serde_json::{Value, json};

use crate::unifi::{Ids, R, Unifi, UpErr, s};

const SECTION: &str = "ips_suppression";
const LIST: &str = "whitelist";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowStep {
    Add,
    Remove,
}

/// One change to the list, worked out from what the console holds.
#[derive(Debug, Clone)]
pub struct AllowPlan {
    /// The entries added or removed, as the console writes them.
    pub changed: Vec<Value>,
    pub before: Vec<Value>,
    pub after: Vec<Value>,
    /// The whole section with the new list in it.
    section: Value,
}

/// An address that may stand on the list: one host, never "everything".
pub fn listable(address: &str) -> Result<Ipv4Addr, String> {
    let t = address.trim();
    if t.contains(['/', '-', ',']) {
        return Err("address must be one IPv4 address: ranges are not accepted.".into());
    }
    let ip: Ipv4Addr = t
        .parse()
        .map_err(|_| "address must be one IPv4 address, such as 192.0.2.10.".to_string())?;
    // 0.0.0.0/8 stands for "any"; 224.0.0.0 and up are groups, reserved or broadcast.
    if ip.octets()[0] == 0 || ip.octets()[0] >= 224 || ip.is_loopback() || ip.is_link_local() {
        return Err(format!(
            "{ip} is not the address of one device or server, so it cannot go on the list."
        ));
    }
    Ok(ip)
}

fn is_entry_for(e: &Value, ip: Ipv4Addr) -> bool {
    s(e, "mode") == "ip" && s(e, "value").trim().parse() == Ok(ip)
}

/// The same entry, whatever else the console adds to it.
fn same(a: &Value, b: &Value) -> bool {
    ["mode", "value", "direction"].iter().all(|k| a.get(k) == b.get(k))
}

fn list_of(section: &Value) -> Result<Vec<Value>, String> {
    match section.get(LIST) {
        None => Ok(vec![]),
        Some(Value::Array(a)) if a.iter().all(Value::is_object) => Ok(a.clone()),
        Some(_) => Err("The console keeps its allow list in a form this version does not know. Nothing was changed; use the UniFi interface.".into()),
    }
}

/// The section in an answer of `rest/setting/ips_suppression`.
fn section_of(answer: &Value) -> Result<Value, String> {
    let mut hits = answer
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| s(r, "key") == SECTION);
    match (hits.next(), hits.next()) {
        (Some(one), None) => Ok(one.clone()),
        _ => Err("This console does not show an allow list of its own (settings section ips_suppression). Its version may keep it elsewhere; use the UniFi interface.".into()),
    }
}

fn plan(section: Value, step: AllowStep, ip: Ipv4Addr) -> Result<AllowPlan, String> {
    let before = list_of(&section)?;
    let (hits, others): (Vec<Value>, Vec<Value>) = before.iter().cloned().partition(|e| is_entry_for(e, ip));
    let (changed, after) = match step {
        AllowStep::Add => {
            if let Some(e) = hits.first() {
                return Err(match s(e, "direction").as_str() {
                    "both" => format!("{ip} is already on the allow list. Nothing was changed."),
                    d => format!(
                        "{ip} is already on the allow list, for one direction only ({d:?}). Nothing was changed; remove it first to list it for both."
                    ),
                });
            }
            let e = json!({"mode": "ip", "value": ip.to_string(), "direction": "both"});
            let mut after = before.clone();
            after.push(e.clone());
            (vec![e], after)
        }
        AllowStep::Remove => {
            if hits.is_empty() {
                return Err(format!(
                    "{ip} is not on the allow list as a single address. Nothing was changed."
                ));
            }
            (hits, others)
        }
    };
    let mut section = section;
    section[LIST] = json!(after);
    Ok(AllowPlan {
        changed,
        before,
        after,
        section,
    })
}

/// What the console holds after the write against what was sent: the names of the parts that differ.
fn differences(sent: &AllowPlan, now: &Value) -> Vec<String> {
    let list = list_of(now).unwrap_or_default();
    let mut out = vec![];
    if list.len() != sent.after.len() || !sent.after.iter().all(|e| list.iter().any(|x| same(e, x))) {
        out.push("the allow list".to_string());
    }
    for (k, v) in sent.section.as_object().into_iter().flatten() {
        if k != LIST && now.get(k) != Some(v) {
            out.push(format!("the setting {k:?}"));
        }
    }
    out
}

impl Unifi {
    pub(crate) async fn suppression_section(&self, ids: &Ids) -> R<Value> {
        let path = format!("{}/rest/setting/{SECTION}", Self::legacy(ids));
        section_of(&self.con_get(&ids.host, &path).await?).map_err(UpErr::Other)
    }

    /// Work a change out and change nothing.
    pub async fn plan_allow_change(&self, ids: &Ids, step: AllowStep, ip: Ipv4Addr) -> R<AllowPlan> {
        plan(self.suppression_section(ids).await?, step, ip).map_err(UpErr::Other)
    }

    /// Make one change, from the list as it is now, and check it.
    pub async fn allow_change(&self, ids: &Ids, step: AllowStep, ip: Ipv4Addr) -> R<AllowPlan> {
        let lock = self.suppression_lock(ids);
        let _one = lock.lock().await;
        let p = self.plan_allow_change(ids, step, ip).await?;
        self.save_suppression(ids, &p.section, |now| differences(&p, now))
            .await?;
        Ok(p)
    }

    /// Held over every change to the section, whichever list it is for: two changes at
    /// once would each send back the section without the other's entry.
    pub(crate) fn suppression_lock(&self, ids: &Ids) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        self.flight_lock(&format!("allow-list:{}/{}", ids.host, ids.legacy_site))
    }

    /// Send the whole section and read it back. `wrong` names the parts that are not as sent.
    pub(crate) async fn save_suppression(
        &self,
        ids: &Ids,
        section: &Value,
        wrong: impl Fn(&Value) -> Vec<String>,
    ) -> R<()> {
        let path = format!("{}/set/setting/{SECTION}", Self::legacy(ids));
        let answer = self
            .send(Some(&ids.host), Method::POST, &path, &[], Some(section))
            .await
            .map_err(|e| match e {
                UpErr::KeyRejected(403) => UpErr::Other(
                    "UniFi refused the change (403): the account behind the API key may read but not change settings. Nothing was changed.".into(),
                ),
                UpErr::Timeout | UpErr::Unreachable | UpErr::TooLarge => UpErr::Other(format!(
                    "{e} The change may or may not have been made: read api/s/{{site}}/rest/setting/{SECTION} before trying again."
                )),
                e => e,
            })?;
        if answer["meta"]["rc"] == "error" {
            return Err(UpErr::Other(format!(
                "UniFi refused the change: {}.",
                answer["meta"]["msg"]
                    .as_str()
                    .unwrap_or("no reason given")
                    .chars()
                    .take(120)
                    .collect::<String>()
            )));
        }
        let now = self.suppression_section(ids).await.map_err(|e| {
            UpErr::Other(format!(
                "UniFi accepted the change, but reading it back failed ({e}). Look at the list before going on."
            ))
        })?;
        let wrong = wrong(&now);
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(UpErr::Other(format!(
                "UniFi accepted the change, but what it holds now is not what was sent: {}. Look at it in the UniFi interface; nothing more was changed here.",
                wrong.join(", ")
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

    fn section() -> Value {
        json!({"_id": "s1", "key": SECTION, "site_id": "x",
            "alerts": [{"id": 2100498, "gid": 1, "type": "all", "category": "emerging-scan"}],
            "whitelist": [
                {"mode": "ip", "value": "198.51.100.7", "direction": "both"},
                {"mode": "subnet", "value": "192.0.2.0/24", "direction": "src"},
                {"mode": "network", "value": "n1", "direction": "both"}],
            "later_field": {"n": 9_007_199_254_740_993_u64}})
    }

    #[test]
    fn only_one_real_address_can_be_named() {
        for ok in ["192.0.2.10", " 203.0.113.9 ", "10.99.1.2"] {
            assert!(listable(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "any",
            "example.com",
            "0.0.0.0",
            "0.0.0.0/0",
            "0.1.2.3",
            "192.0.2.0/24",
            "192.0.2.10/32",
            "192.0.2.1-192.0.2.9",
            "192.0.2.1,192.0.2.2",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::/0",
            "2001:db8::1",
            "192.0.2",
            "192.0.2.010",
        ] {
            assert!(listable(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn a_change_touches_one_entry_and_nothing_else() {
        let add = plan(section(), AllowStep::Add, IP).unwrap();
        assert_eq!(
            add.changed,
            [json!({"mode": "ip", "value": "192.0.2.10", "direction": "both"})]
        );
        assert_eq!(add.before.len(), 3);
        assert_eq!(add.after[..3], add.before[..]);
        let mut rest = add.section.clone();
        rest[LIST] = section()[LIST].clone();
        assert_eq!(rest, section(), "everything else is sent back as it came");
        // Taking it out again gives what there was.
        let undo = plan(add.section, AllowStep::Remove, IP).unwrap();
        assert_eq!(undo.section, section());
        assert_eq!(undo.changed, add.changed);
    }

    #[test]
    fn a_subnet_that_covers_the_address_is_not_the_address() {
        // 192.0.2.10 is inside the listed subnet: removing it must not remove the subnet.
        let e = plan(section(), AllowStep::Remove, IP).unwrap_err();
        assert!(e.contains("not on the allow list as a single address"), "{e}");
    }

    #[test]
    fn what_is_there_already_or_not_understood_changes_nothing() {
        let there = Ipv4Addr::new(198, 51, 100, 7);
        assert!(plan(section(), AllowStep::Add, there).unwrap_err().contains("already"));
        let mut one_way = section();
        one_way[LIST][0]["direction"] = json!("src");
        let e = plan(one_way, AllowStep::Add, there).unwrap_err();
        assert!(e.contains("one direction only"), "{e}");
        for odd in [
            json!("x"),
            json!({"ip": "192.0.2.10"}),
            json!(["192.0.2.10"]),
            Value::Null,
        ] {
            let mut v = section();
            v[LIST] = odd;
            assert!(plan(v, AllowStep::Add, IP).is_err());
        }
        // A section that never had an entry has no list yet.
        let p = plan(json!({"key": SECTION, "alerts": []}), AllowStep::Add, IP).unwrap();
        assert_eq!((p.before.len(), p.after.len()), (0, 1));
    }

    #[test]
    fn the_section_must_be_there_once() {
        assert!(section_of(&json!({"data": [{"key": "ips"}, section()]})).is_ok());
        for v in [
            json!({"data": []}),
            json!({"data": [{"key": "ips"}]}),
            json!({"data": [section(), section()]}),
            json!({}),
        ] {
            assert!(section_of(&v).is_err(), "{v}");
        }
    }

    #[test]
    fn a_loss_is_noticed_and_an_added_field_is_not_a_loss() {
        let p = plan(section(), AllowStep::Add, IP).unwrap();
        let mut now = p.section.clone();
        now[LIST][3]["_id"] = json!("e4");
        now["new"] = json!(1);
        assert!(differences(&p, &now).is_empty());
        now["alerts"] = json!([]);
        assert_eq!(differences(&p, &now), ["the setting \"alerts\""]);
        now[LIST].as_array_mut().unwrap().remove(0);
        assert_eq!(differences(&p, &now).len(), 2);
    }
}
