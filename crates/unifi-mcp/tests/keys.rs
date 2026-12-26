//! A key file may hold several keys, one per line: a key made inside a UniFi Fabric sees only that
//! Fabric's consoles, so one server needs several to see everything.

mod common;

use common::*;
use serde_json::{Value, json};

const SECOND: &str = "second-test-key-not-a-secret";

/// Two consoles; `console-b` is visible to the second key only.
fn split() -> MockState {
    let mut m = MockState::two_by_two();
    m.other_keys = vec![(SECOND.into(), vec!["console-b".into()])];
    m
}

async fn with_keys(contents: &str) -> Harness {
    let file = temp_dir("keys").join("api-key");
    std::fs::write(&file, contents).unwrap();
    start(
        Opts::default()
            .mock(split())
            .env("UNIFI_API_KEY_FILE", &file.to_string_lossy()),
    )
    .await
}

async fn ask(h: &Harness, operation: &str, arguments: Value) -> Res {
    let c = as_user(h, READER).await;
    call(
        &c,
        "unifi_execute",
        json!({"operation": operation, "arguments": arguments}),
    )
    .await
}

#[tokio::test]
async fn consoles_of_every_key_are_listed_and_each_is_read_with_its_own_key() {
    let h = with_keys(&format!("# home\n{KEY}\n\n# fabric\noffice: {SECOND}\n")).await;

    let hosts = ask(&h, "hosts", json!({})).await;
    assert!(!hosts.is_error, "{}", hosts.text);
    assert_eq!(hosts.structured["count"], 2, "{}", hosts.text);

    for (host, site) in [("console-a", "site-a1"), ("console-b", "site-b1")] {
        let r = ask(&h, "clients", json!({"host_id": host, "site_id": site})).await;
        assert!(!r.is_error, "{host}: {}", r.text);
    }

    let status = ask(&h, "status", json!({})).await;
    assert_eq!(status.structured["host_count"], 2, "{}", status.text);
    assert_eq!(status.structured["site_count"], 4, "{}", status.text);
    assert_eq!(status.structured["key_count"], 2, "{}", status.text);
    assert_eq!(status.structured["key_errors"], json!([]), "{}", status.text);
    assert_eq!(
        status.structured["key_names"],
        json!(["key-1", "office"]),
        "{}",
        status.text
    );
    assert!(!status.text.contains(SECOND), "{}", status.text);
}

#[tokio::test]
async fn a_rejected_key_is_named_by_position_and_the_others_still_work() {
    let h = with_keys(&format!("{KEY}\nold: revoked-key\n")).await;
    let status = ask(&h, "status", json!({})).await;
    assert!(!status.is_error, "{}", status.text);
    assert_eq!(status.structured["host_count"], 1, "{}", status.text);
    let errors = status.structured["key_errors"].to_string();
    assert!(errors.contains("key \\\"old\\\""), "{errors}");
    assert!(!status.text.contains("revoked-key"), "{}", status.text);
}

#[tokio::test]
async fn when_every_key_is_rejected_the_call_fails() {
    let h = with_keys("revoked-one\nrevoked-two\n").await;
    let r = ask(&h, "hosts", json!({})).await;
    assert!(r.is_error, "{}", r.text);
    assert!(r.text.contains("upstream key rejected"), "{}", r.text);
}
