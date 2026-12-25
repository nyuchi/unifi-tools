//! Hides keys, passwords and codes in an answer from UniFi.
//!
//! The console returns them in plain text next to ordinary settings: Wi-Fi
//! passphrases, the SSH password, VPN and RADIUS secrets, SNMP communities. A
//! value goes when its field's name says it is one, or when it looks like one
//! whatever the field is called. Names are matched by their words, so a new
//! field such as `wireguard_private_key` is covered without being listed. Looks
//! are judged on the text, on each part of it, and on what it decodes to: the
//! console keeps the RADIUS server's certificate, private key and all, as base64
//! in a field that names neither. It errs on the side of hiding.

use std::collections::BTreeSet;

use serde_json::Value;

pub const HIDDEN: &str = "[hidden]";

/// An answer without its secrets, and the names of the fields that were hidden.
#[derive(Debug, Clone)]
pub struct Redacted {
    pub value: Value,
    pub hidden: BTreeSet<String>,
}

const WORDS: [&str; 27] = [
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
    "jwt",
    "bearer",
    "seed",
    "salt",
    "totp",
    "keytab",
    "webhook",
];

/// Also when run together with other words.
const PARTS: [&str; 19] = [
    "psk",
    "password",
    "passwd",
    "passphrase",
    "secret",
    "privatekey",
    "presharedkey",
    "apikey",
    "authkey",
    "sharedkey",
    "sshkey",
    "wepkey",
    "accesskey",
    "masterkey",
    "signingkey",
    "sessionkey",
    "encryptionkey",
    "configurationfile",
    "openvpnconfig",
];

/// `..._key` fields that are labels or public by design.
const PLAIN_KEYS: [&str; 4] = ["public", "zone", "sort", "foreign"];

/// Fields that hold a certificate or key file. Short text in one is a label or an id.
const FILES: [&str; 13] = [
    "cert",
    "certs",
    "certificate",
    "certificates",
    "crt",
    "crts",
    "pem",
    "p12",
    "pfx",
    "pkcs8",
    "pkcs12",
    "keystore",
    "ovpn",
];

/// After `key`, these make the field about a key, not the key: `key_id`, `wpa_key_mgmt`.
const ABOUT_KEYS: [&str; 6] = ["id", "name", "mgmt", "type", "fingerprint", "exchange"];

/// Fields that hold long opaque text which opens nothing.
const LABELS: [&str; 14] = [
    "id",
    "ids",
    "uuid",
    "guid",
    "public",
    "fingerprint",
    "thumbprint",
    "checksum",
    "digest",
    "etag",
    "md5",
    "md5sum",
    "sha256",
    "sha256sum",
];

/// Guest and recovery codes.
const CODES: [&str; 3] = ["voucher", "recovery", "backup"];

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
        || (w.iter().any(|x| matches!(x.as_str(), "code" | "codes"))
            && (codes || w.iter().any(|x| CODES.contains(&x.as_str()))))
}

/// `radius_certificate`, `server_key_pem`: a name that says secret only when what it holds is long.
fn file_name(name: &str, text: &str) -> bool {
    let w = words(name);
    let at = |i: usize| w.get(i).map(String::as_str).unwrap_or("");
    let key = (0..w.len()).any(|i| {
        at(i) == "key" && !ABOUT_KEYS.contains(&at(i + 1)) && !(i > 0 && PLAIN_KEYS.contains(&at(i - 1))) && w.len() > 1
    });
    (text.len() >= 64 && w.iter().any(|x| FILES.contains(&x.as_str())))
        || (key && text.len() >= 20 && !text.contains(' '))
}

// ---- what a value looks like ------------------------------------------------------

/// Bytes of base64 in either alphabet. A cut-off end is dropped, so a clipped value still decodes.
fn from_base64(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut bits, mut n) = (0u32, 0u8);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    Some(out)
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !is_hex(s) {
        return None;
    }
    let (pairs, _) = s.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
        .collect()
}

/// A DER structure: what a certificate, a private key or a PKCS #12 file is underneath.
fn is_der(b: &[u8]) -> bool {
    match b {
        [0x30, n @ 0..=0x7f, rest @ ..] => rest.len() >= 32 && rest.len() == usize::from(*n),
        [0x30, 0x81..=0x83, rest @ ..] => rest.len() >= 32,
        _ => false,
    }
}

/// How sure the look of a value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Look {
    Plain,
    /// Long random text or a certificate: hidden unless the field is an id, a checksum or a public key.
    Opaque,
    /// A private key, a token or a password: hidden in any field.
    Secret,
}

/// Key files in the forms they are written in, encoded or not.
fn file_look(b: &[u8], depth: u8) -> Look {
    let has = |mark: &str| b.windows(mark.len()).any(|w| w == mark.as_bytes());
    if has("PRIVATE KEY") || has("OpenVPN Static key") || has("openssh-key-v1") || has("PuTTY-User-Key-File") {
        return Look::Secret;
    }
    if has("-----BEGIN") || has("---- BEGIN") || is_der(b) {
        return Look::Opaque;
    }
    match std::str::from_utf8(b) {
        Ok(s) if depth < 4 => encoded_look(s, depth + 1),
        _ => Look::Plain,
    }
}

/// What `s` holds when it is base64 or hex, with or without line breaks.
fn encoded_look(s: &str, depth: u8) -> Look {
    let s: String = s.chars().filter(|c| !matches!(c, '\n' | '\r' | '\t')).collect();
    if s.len() < 24 {
        return Look::Plain;
    }
    [from_base64(&s), from_hex(&s)]
        .into_iter()
        .flatten()
        .map(|b| file_look(&b, depth))
        .max()
        .unwrap_or(Look::Plain)
}

/// Random-looking: 32 or more hex digits, or base64 that keeps switching between capitals,
/// small letters and digits, which names and words do not.
fn is_random(s: &str, min: usize) -> bool {
    if s.len() < min {
        return false;
    }
    if is_hex(s) {
        return s.len() >= 32 && s.bytes().any(|b| b.is_ascii_digit()) && s.bytes().any(|b| b.is_ascii_alphabetic());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return false;
    }
    let kind = |b: u8| match b {
        b'A'..=b'Z' => 1,
        b'a'..=b'z' => 2,
        b'0'..=b'9' => 3,
        _ => 0,
    };
    let kinds: Vec<u8> = s.bytes().map(kind).filter(|k| *k > 0).collect();
    let switches = kinds.windows(2).filter(|w| w[0] != w[1]).count();
    [1, 2, 3].iter().all(|k| kinds.contains(k)) && switches * 100 >= kinds.len() * 45
}

/// `PrivateKey = ...`, `password: ...`, `?token=...`: a secret named inside the text.
fn assigns_secret(s: &str) -> bool {
    const SWITCHES: [&str; 10] = [
        "true", "false", "yes", "no", "on", "off", "none", "null", "enabled", "disabled",
    ];
    s.split(['\n', '\r', '&', '?', ';', ',']).any(|part| {
        part.match_indices(['=', ':']).any(|(i, _)| {
            // The two words before it, found from the right so that a long text stays cheap.
            let mut name: Vec<&str> = part[..i]
                .rsplit([' ', '\t', '=', ':', '"', '\''])
                .filter(|w| !w.is_empty())
                .take(2)
                .collect();
            name.reverse();
            let right = part[i + 1..].trim();
            !right.is_empty()
                && !SWITCHES.iter().any(|w| right.eq_ignore_ascii_case(w))
                && secret_name(&name.join(" "), false)
        })
    })
}

/// One part of a text, between spaces and punctuation.
fn part_look(t: &str, min: usize) -> Look {
    if t.starts_with("eyJ") && t.matches('.').count() >= 2 {
        return Look::Secret;
    }
    let look = encoded_look(t, 0);
    let wireguard = t.len() == 44 && t.ends_with('=') && from_base64(t).is_some();
    if look == Look::Plain && (wireguard || is_random(t, min)) {
        return Look::Opaque;
    }
    look
}

fn look(s: &str) -> Look {
    let crypt = s.len() > 20 && s.starts_with('$') && s.matches('$').count() >= 3;
    let login = s.split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?', '#', ' '])
            .next()
            .and_then(|authority| authority.rsplit_once('@'))
            .is_some_and(|(user, _)| user.contains(':'))
    });
    if crypt || login || assigns_secret(s) {
        return Look::Secret;
    }
    // Settings kept as text inside a setting.
    if s.trim_start().starts_with(['{', '['])
        && let Ok(mut inner) = serde_json::from_str::<Value>(s)
    {
        let mut hidden = BTreeSet::new();
        walk(&mut inner, "", false, &mut hidden);
        return if hidden.is_empty() { Look::Plain } else { Look::Secret };
    }
    let whole = file_look(s.as_bytes(), 0);
    let url = s.contains("://");
    s.split(|c: char| c.is_whitespace() || "\"',;<>(){}[]&?#|\\".contains(c))
        .flat_map(|t| t.split(move |c: char| url && matches!(c, '/' | '=')))
        .flat_map(|t| match t.split_once('=') {
            Some((name, rest)) if !rest.trim_matches('=').is_empty() => [name, rest],
            _ => [t, ""],
        })
        .filter(|t| t.len() >= 24)
        .map(|t| part_look(t, if url { 24 } else { 32 }))
        .fold(whole, Look::max)
}

/// Whether a text that belongs to no field, such as an error message, holds a secret.
pub fn holds_secret(s: &str) -> bool {
    look(s) > Look::Plain
}

fn secret_text(name: &str, s: &str) -> bool {
    match look(s) {
        Look::Secret => true,
        Look::Opaque => !words(name).iter().any(|w| LABELS.contains(&w.as_str())),
        Look::Plain => file_name(name, s),
    }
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
            let labelled = ["name", "key", "id", "field", "label"]
                .iter()
                .filter_map(|k| m.get(*k).and_then(Value::as_str))
                .any(|l| secret_name(l, codes));
            for k in ["value", "content", "data", "default", "old", "new", "from", "to"] {
                if labelled
                    && let Some(x) = m.get_mut(k)
                    && !harmless(x)
                {
                    *x = Value::from(HIDDEN);
                    hidden.insert(k.into());
                }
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
        Value::String(s) if s != HIDDEN && secret_text(name, s) => {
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

    /// Base64, to make test values with.
    fn b64(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = c.iter().fold(0u32, |n, x| (n << 8) | u32::from(*x)) << (8 * (3 - c.len()));
            for i in 0..4 {
                out.push(if i <= c.len() {
                    A[(n >> (18 - 6 * i)) as usize & 63] as char
                } else {
                    '='
                });
            }
        }
        out
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn made_up_pem(what: &str) -> String {
        format!("-----BEGIN MADE-UP {what}-----\nbWFkZSB1cA==\n-----END MADE-UP {what}-----\n")
    }

    /// Bytes shaped like a DER structure, holding nothing.
    fn made_up_der() -> Vec<u8> {
        let mut b = vec![0x30, 0x82, 0x01, 0x00];
        b.extend((0..=255u8).map(|i| i.wrapping_mul(37)));
        b
    }

    fn hides(field: &str, text: &str) -> bool {
        redact(json!({ field: text }), false).value[field] == HIDDEN
    }

    #[test]
    fn a_certificate_setting_that_holds_its_key_as_base64_is_hidden() {
        // The shape the console keeps the RADIUS server's certificate in: no `x_`, no "key", no PEM mark.
        let pem = made_up_pem("CERTIFICATE") + &made_up_pem("PRIVATE KEY");
        let wrapped = b64(pem.as_bytes())
            .as_bytes()
            .chunks(64)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        let forms = [
            pem.clone(),
            b64(pem.as_bytes()),
            wrapped,
            b64(b64(pem.as_bytes()).as_bytes()),
            b64(pem.as_bytes()).replace('+', "-").replace('/', "_").replace('=', ""),
            hex(pem.as_bytes()),
            format!("data:application/x-pem-file;base64,{}", b64(pem.as_bytes())),
            json!({"server": {"blob": b64(pem.as_bytes())}}).to_string(),
            format!("<ca>{pem}</ca>"),
        ];
        for text in &forms {
            // Not even a field that says it is public, an id or a checksum may hold a private key.
            for field in [
                "radius_server",
                "certificate",
                "note",
                "public_key",
                "cert_id",
                "sha256",
            ] {
                assert!(hides(field, text), "{field}: {text}");
            }
        }
        // Cut short, as event details are.
        assert!(hides("note", &b64(pem.as_bytes()).chars().take(60).collect::<String>()));
        for der in [b64(&made_up_der()), hex(&made_up_der())] {
            assert!(hides("radius_server", &der));
        }
        let nested = json!([{"key": "radius", "enabled": true, "server": {"files": [b64(pem.as_bytes())]}}]);
        let r = redact(nested, false);
        assert_eq!(
            r.value,
            json!([{"key": "radius", "enabled": true, "server": {"files": [HIDDEN]}}])
        );
        assert!(r.hidden.contains("files"));
    }

    #[test]
    fn key_material_is_known_by_its_look() {
        let random: Vec<u8> = (0..48u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        for text in [
            b64(&random),
            b64(&random[..24]),
            hex(&random[..16]),
            hex(&random[..32]).to_uppercase(),
            format!("set to {} by admin", b64(&random)),
            format!(
                "[Interface]\nPrivateKey = {}\nAddress = 192.0.2.2/32",
                b64(&random[..32])
            ),
            "auth-user-pass\npassword: hunter2".into(),
            "https://example.com/hook?id=4&token=hunter2".into(),
            format!("https://example.com/services/{}", b64(&random[..18])),
            "-----BEGIN OpenVPN Static key V1-----\n00".into(),
            "PuTTY-User-Key-File-3: ssh-ed25519".into(),
            b64(b"openssh-key-v1\0nothing here, made up"),
            "ftp://user:hunter2@192.0.2.1/backup".into(),
        ] {
            assert!(hides("note", &text), "{text}");
        }
        for (field, text) in [
            ("server_key_pem", "made-up-key-content-1"),
            ("webhook_url", "https://example.com/made-up"),
            ("radius_certificate", "abcdefgh".repeat(9).as_str()),
            ("recovery_codes", "1111-2222"),
            ("sslKeystore", "abcdefgh".repeat(9).as_str()),
            ("vpnSharedkey", "short"),
        ] {
            assert!(hides(field, text), "{field}");
        }
        let log = json!({"key": "x_passphrase", "old": "one-secret", "new": "two-secret", "admin": "Sam"});
        assert_eq!(
            redact(log, false).value,
            json!({"key": "x_passphrase", "old": HIDDEN, "new": HIDDEN, "admin": "Sam"})
        );
        assert!(holds_secret("invalid value: password=hunter2") && !holds_secret("api.err.NoSiteContext"));
    }

    #[test]
    fn long_ordinary_text_stays() {
        let v = json!({
            "_id": "0123456789abcdef01234567", "device_id": "0123456789abcdef0123456789abcdef",
            "uuid": "01234567-89ab-cdef-0123-456789abcdef", "name": "Living_Room-Switch-Rack2-Port14-Cable7",
            "sha256sum": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMadeUpMadeUp0123456789MadeUpMade user@example",
            "certificate_name": "My RADIUS certificate", "cert_expires": "2027-01-01T00:00:00Z",
            "key_id": "3f", "wpa_key_mgmt": "wpa-psk-and-sae-transition",
            "msg": "Sam's phone connected to Guest on channel 36 (5 GHz), signal: -61 dBm",
            "description": "managed: monitoring binding (mon-bind.mjs)", "rule": "mon: 192.0.2.1 -> 192.0.2.10:2055/udp",
            "firmware": "https://fw.example.com/data/unifi-firmware/1a2b-U7PRO-8.0.26-0123abcd.bin",
            "list": ["192.0.2.0/24", "02:00:00:00:00:01", "2001:db8::1"], "json": "{\"channel\": 36}",
            "version": "8.0.26+17012.250101.1200", "path": "/proxy/network/integration/v1/sites/default/devices"
        });
        let r = redact(v.clone(), false);
        assert_eq!(r.value, v, "{:?}", r.hidden);
    }

    #[test]
    fn a_very_long_text_is_no_trouble() {
        let started = std::time::Instant::now();
        for text in ["a:b ".repeat(200_000), "a:".repeat(200_000), "x".repeat(400_000)] {
            assert!(!hides("note", &text));
        }
        assert!(started.elapsed().as_secs() < 20);
    }
}
