//! Consoles reached directly, next to the main connection: one server, a cloud key for some
//! consoles and a console's own key for another.

mod common;

use common::*;
use serde_json::{Value, json};

const PIN: &str = "abababababababababababababababababababababababababababababababab";

/// The console reached directly: it has `console-b`'s sites and takes its own key.
async fn direct() -> Mock {
    let mut m = MockState::two_by_two();
    m.consoles.remove(0);
    m.key = "local-key-not-a-secret".into();
    start_mock(m).await
}

async fn with_console(url: &str) -> Harness {
    let file = temp_dir("direct").join("api-key");
    std::fs::write(&file, "local-key-not-a-secret\n").unwrap();
    start(
        Opts::default()
            .mock(MockState::single())
            .env("UNIFI_CONSOLES", "home")
            .env("UNIFI_CONSOLE_HOME_URL", url)
            .env("UNIFI_CONSOLE_HOME_CERT_SHA256", PIN)
            .env("UNIFI_CONSOLE_HOME_API_KEY_FILE", &file.to_string_lossy()),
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
async fn both_connections_are_listed_and_each_console_is_read_over_its_own() {
    let local = direct().await;
    let h = with_console(&local.url()).await;

    let hosts = ask(&h, "hosts", json!({})).await;
    assert!(!hosts.is_error, "{}", hosts.text);
    assert_eq!(hosts.structured["count"], 2, "{}", hosts.text);

    for (host, site) in [("console-a", "site-a1"), ("home", "site-b1")] {
        let r = ask(&h, "clients", json!({"host_id": host, "site_id": site})).await;
        assert!(!r.is_error, "{host}: {}", r.text);
    }
    assert!(local.calls().iter().any(|(_, u, _)| u.contains("/proxy/network/")));
    assert!(!h.mock.calls().iter().any(|(_, u, _)| u.contains("/home/")));

    let status = ask(&h, "status", json!({})).await;
    assert_eq!(status.structured["site_count"], 3, "{}", status.text);
    assert_eq!(status.structured["connection_errors"], json!([]), "{}", status.text);
}

#[tokio::test]
async fn a_console_that_cannot_be_reached_is_reported_and_the_rest_still_answer() {
    let h = with_console("http://127.0.0.1:9").await;
    let status = ask(&h, "status", json!({})).await;
    assert!(!status.is_error, "{}", status.text);
    assert_eq!(status.structured["site_count"], 1, "{}", status.text);
    let errors = status.structured["connection_errors"].to_string();
    assert!(errors.contains("home"), "{errors}");
}
