//! `unifi-ops keys`: named keys in the key file, tested against a fake Site Manager before saving.

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use unifi_ops::keys;

async fn handle(req: Request) -> Response {
    let console = match req.headers().get("x-api-key").and_then(|v| v.to_str().ok()) {
        Some("first-key") => "Home",
        Some("second-key") => "Office",
        _ => return (StatusCode::UNAUTHORIZED, "no").into_response(),
    };
    axum::Json(json!({"data": [{"id": console, "reportedState": {"name": console}}]})).into_response()
}

async fn mock() -> String {
    unifi_client::tls::install_crypto_provider();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, Router::new().fallback(handle)).await;
    });
    format!("http://{addr}")
}

fn file(tag: &str, contents: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("unifi-ops-keys-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("api-key");
    std::fs::write(&f, contents).unwrap();
    f
}

#[tokio::test]
async fn add_tests_the_key_then_saves_it_under_its_name() {
    let base = mock().await;
    let f = file("add", "first-key");
    let seen = keys::add(&f, &base, "office", "second-key").await.unwrap();
    assert_eq!(seen, ["Office"]);
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "first-key\noffice: second-key\n");
    assert_eq!(keys::list(&f).unwrap(), ["key-1", "office"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[tokio::test]
async fn a_rejected_key_a_taken_name_and_a_repeated_key_change_nothing() {
    let base = mock().await;
    let f = file("refuse", "home: first-key\n");
    for (name, key) in [
        ("office", "revoked-key"),
        ("home", "second-key"),
        ("again", "first-key"),
        ("bad name", "second-key"),
        ("office", "two words"),
    ] {
        let e = keys::add(&f, &base, name, key).await.unwrap_err();
        assert!(!e.msg.contains(key), "{}", e.msg);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "home: first-key\n");
    }
}

#[test]
fn remove_and_rename_work_by_name_and_never_leave_the_file_empty() {
    let f = file("remove", "# mine\nfirst-key\noffice: second-key\n");
    keys::rename(&f, "key-1", "home").unwrap();
    assert_eq!(
        std::fs::read_to_string(&f).unwrap(),
        "# mine\nhome: first-key\noffice: second-key\n"
    );
    keys::remove(&f, "office").unwrap();
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "# mine\nhome: first-key\n");
    assert!(keys::remove(&f, "home").is_err());
    assert!(keys::remove(&f, "nobody").is_err());
}
