//! Unit-level checks that need no server.

use std::collections::HashMap;

use unifi_mcp::auth::{Tier, tier_for};
use unifi_mcp::config::Config;
use unifi_mcp::unifi::{NetInfo, ZoneRef, assert_unique_zone_names, binding_body, enc, norm_mac, zone_for_ip};

fn cfg(pairs: &[(&str, &str)]) -> Result<Config, String> {
    let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    Config::load(&|k| m.get(k).cloned()).map_err(|e| e.to_string())
}

#[test]
fn tiers_are_cumulative_and_email_based() {
    let w = vec!["w@x.org".to_string()];
    let a = vec!["a@x.org".to_string()];
    assert_eq!(tier_for(Some("someone@x.org"), &w, &a), Tier::Read);
    assert_eq!(tier_for(Some("W@X.org"), &w, &a), Tier::Write);
    assert_eq!(tier_for(Some("a@x.org"), &w, &a), Tier::Admin);
    assert_eq!(tier_for(None, &w, &a), Tier::Read);
    assert!(Tier::Admin > Tier::Write && Tier::Write > Tier::Read);
}

#[test]
fn config_defaults_are_safe() {
    let c = cfg(&[]).unwrap();
    assert!(!c.writes_enabled);
    assert!(c.access.is_none());
    assert_eq!(c.unifi.base_url, "https://api.ui.com");
    assert_eq!(c.listen_addr, "127.0.0.1:4311");
    assert!(c.admin_emails.is_empty() && c.write_emails.is_empty());
    // Only the exact word turns writes on.
    for v in ["TRUE", "1", "yes", "True", " "] {
        assert!(!cfg(&[("UNIFI_WRITES_ENABLED", v)]).unwrap().writes_enabled, "{v}");
    }
    assert!(cfg(&[("UNIFI_WRITES_ENABLED", "true")]).unwrap().writes_enabled);
}

#[test]
fn config_refuses_cleartext_and_half_set_access() {
    assert!(cfg(&[("UNIFI_BASE_URL", "http://api.ui.com")]).is_err());
    assert!(cfg(&[("UNIFI_BASE_URL", "http://127.0.0.1:9")]).is_ok());
    assert!(cfg(&[("ACCESS_TEAM_DOMAIN", "t.cloudflareaccess.com")]).is_err());
    let c = cfg(&[("ACCESS_TEAM_DOMAIN", "t.cloudflareaccess.com"), ("ACCESS_AUD", "abc")]).unwrap();
    let a = c.access.unwrap();
    assert_eq!(a.team_domain, "https://t.cloudflareaccess.com");
    assert_eq!(a.audiences, vec!["abc".to_string()]);
    assert_eq!(a.jwks_url, "https://t.cloudflareaccess.com/cdn-cgi/access/certs");
    let c = cfg(&[("MCP_RESOURCE_URL", "https://unifi-mcp.example.com/mcp")]).unwrap();
    assert_eq!(
        c.metadata_url().unwrap(),
        "https://unifi-mcp.example.com/.well-known/oauth-protected-resource"
    );
    assert!(c.allowed_hosts.contains(&"unifi-mcp.example.com".to_string()));
}

#[test]
fn secret_files_never_print_their_value() {
    let c = cfg(&[("UNIFI_API_KEY_FILE", "/run/credentials/unifi-api-key")]).unwrap();
    assert!(format!("{:?}", c).contains("SecretFile(/run/credentials/unifi-api-key)"));
}

#[test]
fn path_segments_are_encoded_and_macs_normalised() {
    assert_eq!(enc("a/b?c d"), "a%2Fb%3Fc%20d");
    assert_eq!(enc("abc-123_x.y~"), "abc-123_x.y~");
    assert_eq!(enc("../x"), "..%2Fx");
    assert_eq!(norm_mac("02:00:AA-bb.cc dd"), "0200aabbccdd");
}

fn zr(id: &str, name: &str) -> ZoneRef {
    ZoneRef {
        id: id.into(),
        name: name.into(),
    }
}

fn net(id: &str, zone: &str, ip: &str, prefix: u8) -> NetInfo {
    NetInfo {
        id: id.into(),
        name: id.into(),
        zone_id: zone.into(),
        host_ip: ip.parse().ok(),
        prefix: Some(prefix),
    }
}

#[test]
fn zones_resolve_through_the_owning_network_never_by_name() {
    let zones = vec![zr("z1", "Apps"), zr("z2", "Apps"), zr("z3", "Workloads")];
    assert!(
        assert_unique_zone_names(&zones)
            .unwrap_err()
            .contains("duplicate zone names")
    );
    assert!(assert_unique_zone_names(&[zr("z1", "A"), zr("z3", "B")]).is_ok());
    let nets = vec![net("n1", "z2", "10.99.20.1", 24), net("n2", "z3", "10.99.10.1", 24)];
    assert_eq!(
        zone_for_ip("10.99.20.77".parse().unwrap(), &nets, &zones).unwrap().id,
        "z2"
    );
    assert!(zone_for_ip("10.0.0.1".parse().unwrap(), &nets, &zones).is_err());
    let overlap = vec![net("n1", "z1", "10.99.20.1", 24), net("n2", "z3", "10.99.20.1", 16)];
    assert!(
        zone_for_ip("10.99.20.5".parse().unwrap(), &overlap, &zones)
            .unwrap_err()
            .contains("several networks")
    );
}

#[test]
fn the_binding_body_matches_the_script() {
    let b = binding_body(
        "bind: x",
        &zr("zs", "Apps"),
        &zr("zd", "Workloads"),
        "10.99.20.10".parse().unwrap(),
        "10.99.10.11".parse().unwrap(),
        &[22, 443],
    );
    assert_eq!(b["name"], "bind: x");
    assert_eq!(b["description"], "managed: service-binding");
    assert_eq!(b["loggingEnabled"], true);
    assert_eq!(b["ipProtocolScope"]["protocolFilter"]["preset"]["name"], "TCP_UDP");
    assert_eq!(
        b["source"]["trafficFilter"]["ipAddressFilter"]["items"][0]["value"],
        "10.99.20.10"
    );
}

#[test]
fn listening_off_loopback_needs_authentication() {
    let loop_ = cfg(&[("LISTEN_ADDR", "127.0.0.1:4311")]).unwrap();
    assert!(loop_.listens_on_loopback() && !loop_.auth_configured());
    assert!(cfg(&[("LISTEN_ADDR", "[::1]:4311")]).unwrap().listens_on_loopback());
    assert!(!cfg(&[("LISTEN_ADDR", "0.0.0.0:4311")]).unwrap().listens_on_loopback());
    assert!(
        !cfg(&[("LISTEN_ADDR", "203.0.113.5:4311")])
            .unwrap()
            .listens_on_loopback()
    );
    let with = cfg(&[
        ("LISTEN_ADDR", "0.0.0.0:4311"),
        ("MCP_BEARER_TOKENS_FILE", "/run/secrets/tokens"),
    ])
    .unwrap();
    assert!(with.auth_configured());
    assert!(
        cfg(&[
            ("OIDC_ISSUER", "https://id.example.org"),
            ("OIDC_AUDIENCE", "a"),
            ("ACCESS_TEAM_DOMAIN", "t.example.org"),
            ("ACCESS_AUD", "b")
        ])
        .is_err(),
        "one identity provider at a time"
    );
    assert_eq!(
        cfg(&[("OIDC_ISSUER", "https://id.example.org/"), ("OIDC_AUDIENCE", "a")])
            .unwrap()
            .issuer()
            .as_deref(),
        Some("https://id.example.org")
    );
}

#[tokio::test]
async fn bearer_mode_gives_the_tier_of_the_token() {
    use unifi_mcp::auth::{Authenticator, Tier};
    let (r, a) = (bundu_static_tokens::generate(), bundu_static_tokens::generate());
    let store = bundu_static_tokens::TokenStore::parse(&format!(
        "{} read laptop\n{} admin console\n",
        bundu_static_tokens::hash_token(&r),
        bundu_static_tokens::hash_token(&a)
    ))
    .unwrap();
    let auth = Authenticator::bearer(store);
    let h = |t: &str| {
        let mut m = axum::http::HeaderMap::new();
        m.insert("authorization", format!("Bearer {t}").parse().unwrap());
        m
    };
    assert_eq!(auth.authenticate(&h(&r)).await.unwrap().tier, Tier::Read);
    let c = auth.authenticate(&h(&a)).await.unwrap();
    assert_eq!((c.tier, c.subject.as_str()), (Tier::Admin, "console"));
    assert!(auth.authenticate(&h("nope")).await.is_err());
    assert!(auth.authenticate(&axum::http::HeaderMap::new()).await.is_err());
}

#[test]
fn oidc_tiers_need_a_verified_email_or_a_configured_subject() {
    use serde_json::json;
    use unifi_mcp::auth::{TierLists, tier_for_oidc};
    let lists = TierLists {
        write_emails: vec!["w@example.org".into()],
        admin_emails: vec!["a@example.org".into()],
        write_subs: vec!["sub-writer".into()],
        admin_subs: vec!["sub-admin".into()],
    };
    let tier = |v: serde_json::Value| tier_for_oidc(v.as_object().unwrap(), &lists);
    // An unverified, missing or non-boolean email_verified never grants a tier by email.
    assert_eq!(
        tier(json!({"sub": "x", "email": "a@example.org", "email_verified": false})),
        Tier::Read
    );
    assert_eq!(tier(json!({"sub": "x", "email": "a@example.org"})), Tier::Read);
    assert_eq!(
        tier(json!({"sub": "x", "email": "a@example.org", "email_verified": "true"})),
        Tier::Read
    );
    // Verified, and case and whitespace are normalised.
    assert_eq!(
        tier(json!({"sub": "x", "email": "  A@Example.ORG ", "email_verified": true})),
        Tier::Admin
    );
    assert_eq!(
        tier(json!({"sub": "x", "email": "w@example.org", "email_verified": true})),
        Tier::Write
    );
    assert_eq!(
        tier(json!({"sub": "x", "email": "other@example.org", "email_verified": true})),
        Tier::Read
    );
    // Blank emails never match, even against a blank list entry.
    assert_eq!(
        tier(json!({"sub": "x", "email": "   ", "email_verified": true})),
        Tier::Read
    );
    // The subject mapping works without any email, and an unknown subject stays at read.
    assert_eq!(tier(json!({"sub": "sub-admin"})), Tier::Admin);
    assert_eq!(
        tier(json!({"sub": "sub-writer", "email": "a@example.org", "email_verified": false})),
        Tier::Write
    );
    assert_eq!(tier(json!({"sub": "sub-adm"})), Tier::Read);
    assert_eq!(
        tier(json!({"email": "a@example.org", "email_verified": true, "sub": ""})),
        Tier::Admin
    );
    // Access mode and tier_for: blank and missing emails are read only.
    assert_eq!(tier_for(Some(" "), &["".into()], &["".into()]), Tier::Read);
    assert_eq!(
        tier_for(Some(" W@example.org "), &["w@example.org".into()], &[]),
        Tier::Write
    );
}
