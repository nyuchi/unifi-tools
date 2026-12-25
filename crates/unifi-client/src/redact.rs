//! Hides keys, passwords and codes in an answer from UniFi.
//!
//! The console returns them in plain text next to ordinary settings: Wi-Fi
//! passphrases, the SSH password, VPN and RADIUS secrets, SNMP communities. A
//! value goes when its field's name says it is one, or when it looks like one
//! whatever the field is called. Names are matched by their words, so a new
//! field such as `wireguard_private_key` is covered without being listed. It
//! errs on the side of hiding.

use std::collections::BTreeSet;

use serde_json::Value;

pub const HIDDEN: &str = "[hidden]";

/// An answer without its secrets, and the names of the fields that were hidden.
#[derive(Debug, Clone)]
pub struct Redacted {
    pub value: Value,
    pub hidden: BTreeSet<String>,
}

const WORDS: [&str; 20] = [
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "passcode",
    "psk",
    "psks",
    "ppsk",
    "secret",
    "secrets",
    "token",
    "tokens",
    "credential",
    "credentials",
    "community",
    "cookie",
    "otp",
    "pin",
    "hash",
];

/// Also when run together with other words.
const PARTS: [&str; 11] = [
    "psk",
    "password",
    "passwd",
    "passphrase",
    "secret",
    "privatekey",
    "presharedkey",
    "apikey",
    "authkey",
    "configurationfile",
    "openvpnconfig",
];

/// `..._key` fields that are labels or public by design.
const PLAIN_KEYS: [&str; 4] = ["public", "zone", "sort", "foreign"];

/// The words of `x_wireguardPrivate-key`: x, wireguard, private, key.
fn words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![String::new()];
    let mut lower_before = false;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            out.push(String::new());
            lower_before = false;
            continue;
        }
        if c.is_uppercase() && lower_before {
            out.push(String::new());
        }
        lower_before = c.is_lowercase() || c.is_ascii_digit();
        if let Some(w) = out.last_mut() {
            w.extend(c.to_lowercase());
        }
    }
    out.retain(|w| !w.is_empty());
    out
}

fn secret_name(name: &str, codes: bool) -> bool {
    let w = words(name);
    let joined = w.concat();
    let key = matches!(w.last().map(String::as_str), Some("key" | "keys"))
        && w.len() > 1
        && !PLAIN_KEYS.contains(&w[w.len() - 2].as_str());
    // UniFi marks its own secrets with `x_`.
    name.starts_with("x_")
        || key
        || w.iter().any(|x| WORDS.contains(&x.as_str()))
        || PARTS.iter().any(|p| joined.contains(p))
        || (w.iter().any(|x| x == "code") && (codes || w.iter().any(|x| x == "voucher")))
}

/// Looks like key material: PEM, a JWT, a crypt hash, a 32-byte key in base64
/// (WireGuard), or a URL with a password in it.
fn secret_text(s: &str) -> bool {
    let b64 = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    };
    s.contains("-----BEGIN ")
        || (s.starts_with("eyJ") && s.matches('.').count() == 2)
        || (s.len() > 20 && s.starts_with('$') && s.matches('$').count() >= 3)
        || (s.len() == 44 && s.ends_with('=') && b64(s))
        || s.split_once("://").is_some_and(|(_, rest)| {
            rest.split(['/', '?', '#', ' '])
                .next()
                .and_then(|authority| authority.rsplit_once('@'))
                .is_some_and(|(user, _)| user.contains(':'))
        })
}

/// Nothing to hide: absent, empty or a switch. That one is set, or is not, is worth knowing.
fn harmless(v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(_) => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        Value::Number(_) => false,
    }
}

fn walk(v: &mut Value, name: &str, codes: bool, hidden: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            // `{"name": "ssh_password", "value": "..."}` names its secret in a value.
            let labelled = ["name", "key", "id"]
                .iter()
                .filter_map(|k| m.get(*k).and_then(Value::as_str))
                .any(|l| secret_name(l, codes));
            if labelled
                && let Some(x) = m.get_mut("value")
                && !harmless(x)
            {
                *x = Value::from(HIDDEN);
                hidden.insert("value".into());
            }
            for (k, x) in m.iter_mut() {
                if secret_name(k, codes) && !harmless(x) {
                    *x = Value::from(HIDDEN);
                    hidden.insert(k.clone());
                } else {
                    walk(x, k, codes, hidden);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| walk(x, name, codes, hidden)),
        Value::String(s) if secret_text(s) && !words(name).iter().any(|w| w == "public") => {
            *v = Value::from(HIDDEN);
            hidden.insert(name.to_string());
        }
        _ => {}
    }
}

/// `codes`: a field called just `code` is a guest code here.
pub fn redact(mut value: Value, codes: bool) -> Redacted {
    let mut hidden = BTreeSet::new();
    walk(&mut value, "", codes, &mut hidden);
    Redacted { value, hidden }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secrets_go_whatever_the_api_calls_them() {
        let key = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoxMjM0NTY=";
        for name in [
            "x_passphrase",
            "x_ssh_password",
            "x_ssh_sha512passwd",
            "x_mgmt_key",
            "x_iapp_key",
            "x_authkey",
            "passphrase",
            "sharedSecret",
            "presharedKey",
            "preSharedKeys",
            "private_preshared_keys",
            "sae_psk",
            "wireguard_private_key",
            "openvpn_configuration",
            "wireguard_client_configuration_file",
            "utm_token",
            "apiKey",
            "community",
            "radiusSecret1",
            "voucher_code",
            "PSK",
        ] {
            let r = redact(json!({"a": [{name: "very-secret"}]}), false);
            assert_eq!(r.value["a"][0][name], HIDDEN, "{name}");
            assert!(r.hidden.contains(name));
        }
        for text in [
            "-----BEGIN MADE-UP KEY-----\nAAAA",
            "eyJhbGciOi.eyJzdWIi.c2ln",
            "$6$salt$0123456789abcdef0123",
            key,
            "https://user:hunter2@192.0.2.1/feed",
        ] {
            let r = redact(json!({"notes": {"free": ["ok", text]}}), false);
            assert_eq!(r.value["notes"]["free"], json!(["ok", HIDDEN]), "{text}");
        }
        let pair = json!([{"name": "x_ssh_password", "value": "v"}, {"name": "country", "value": "702"}]);
        let r = redact(pair, false);
        assert_eq!(
            (&r.value[0]["value"], &r.value[1]["value"]),
            (&json!(HIDDEN), &json!("702"))
        );
        assert_eq!(redact(json!({"code": "12345-67890"}), true).value["code"], HIDDEN);
        assert_eq!(
            redact(json!({"x_list": [{"deep": "v"}]}), false).value["x_list"],
            HIDDEN
        );
    }

    #[test]
    fn ordinary_fields_stay() {
        let v = json!({
            "key": "mgmt", "code": 200, "security": "wpapsk", "zone_key": "internal", "name": "Keyboard",
            "public_key": "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoxMjM0NTY=", "passthrough": "on", "monkey": "yes",
            "x_password": "", "password": null, "x_ssh_enabled": true, "x": 12.5, "y": 3, "tx_bytes": 9,
            "mac": "02:00:00:00:00:01", "url": "https://192.0.2.1:8443/x", "contact": "https://example.com/@name"
        });
        let r = redact(v.clone(), false);
        assert_eq!(r.value, v);
        assert!(r.hidden.is_empty());
    }
}
