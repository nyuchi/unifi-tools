//! The pages end to end against a mock upstream: content, titles, safety of the
//! markup, the site switcher, the bearer-mode sign-in and the Bundu floor.

mod common;

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use common::*;
use unifi_dashboard::{AppState, router};

const PAGES: [&str; 6] = ["/", "/devices", "/clients", "/threats", "/history", "/firewall"];

async fn lan() -> Router {
    let base = upstream(true).await;
    let dir = data_dir("lan");
    seed_history(&dir);
    lan_app(&base, &dir)
}

fn h1(html: &str) -> String {
    let a = html.find("<h1>").map(|i| i + 4).unwrap();
    let b = html[a..].find("</h1>").unwrap();
    html[a..a + b].to_string()
}

#[tokio::test]
async fn every_page_renders_with_the_mock_data() {
    let app = lan().await;
    for p in PAGES {
        let r = get(&app, p).await;
        assert_eq!(r.status, StatusCode::OK, "{p}");
        assert!(r.header("content-type").starts_with("text/html"), "{p}");
        assert!(
            r.body.contains("<nav") && r.body.contains("aria-current=\"page\""),
            "{p}"
        );
    }
    let overview = get(&app, "/").await.body;
    assert!(
        overview.contains("UniFi reachable") && overview.contains("3 of 3") || overview.contains("of 3"),
        "{overview}"
    );
    let devices = get(&app, "/devices").await.body;
    assert!(devices.contains("Living room AP") && devices.contains("U7 Pro") && devices.contains("Offline, accepted"));
    assert!(!devices.contains("Cabin AP"), "devices of the other console stay out");
    let clients = get(&app, "/clients").await.body;
    assert!(clients.contains("Phone") && clients.contains("Desktop"));
    let wired = get(&app, "/clients?type=wired").await.body;
    assert!(wired.contains("Desktop") && !wired.contains(">Phone<"));
    let threats = get(&app, "/threats").await.body;
    assert!(threats.contains("Last 24 hours") && threats.contains("SGT"));
    let history = get(&app, "/history?range=6h").await.body;
    assert!(history.contains("Internet availability") && history.contains("<polyline"));
    let fw = get(&app, "/firewall").await.body;
    assert!(fw.contains("bind: phone to printer") && fw.contains("mon: monitor to switch") && fw.contains("Read-only"));
    assert!(fw.contains("Block cameras to internet"));
    assert!(!fw.contains("Allow return traffic"), "built-in policies are hidden");
    assert!(
        !fw.contains("<form method=\"post\""),
        "the firewall page cannot change anything"
    );
}

#[tokio::test]
async fn titles_use_an_em_dash_and_repeat_no_word() {
    let app = lan().await;
    for p in PAGES {
        let html = get(&app, p).await.body;
        let title = h1(&html);
        assert!(title.contains(" — "), "{title}");
        assert!(
            html.contains(&format!("<title>{title}</title>")),
            "{p}: <title> equals the heading"
        );
        let words: Vec<String> = title
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect();
        let mut seen = std::collections::HashSet::new();
        for w in &words {
            assert!(seen.insert(w.clone()), "{title}: repeated word {w}");
        }
    }
    let login = unifi_dashboard::view::LOGIN_TITLE;
    assert!(login.contains(" — "));
}

#[tokio::test]
async fn markup_has_no_script_no_external_reference_and_escapes_data() {
    let app = lan().await;
    for p in PAGES {
        let html = get(&app, p).await.body;
        // Mzizi components carry `data-portal="https://mzizi.dev/..."` as inert metadata; nothing loads it.
        let low = html
            .split("data-portal=\"")
            .enumerate()
            .map(|(i, part)| {
                if i == 0 {
                    part
                } else {
                    part.split_once('"').map_or("", |x| x.1)
                }
            })
            .collect::<String>()
            .to_lowercase();
        assert!(!low.contains("<script"), "{p}");
        assert!(
            !low.contains(" onclick=") && !low.contains(" onerror=") && !low.contains("javascript:"),
            "{p}"
        );
        assert!(
            !low.contains("http://") && !low.contains("https://"),
            "{p}: no external asset"
        );
        assert!(!low.contains("<img") && !low.contains("<iframe"), "{p}");
    }
    let clients = get(&app, "/clients").await.body;
    assert!(!clients.contains("<script>alert(1)</script>") && clients.contains("&#60;script&#62;"));
}

#[tokio::test]
async fn security_headers_and_the_stylesheet() {
    let app = lan().await;
    let r = get(&app, "/").await;
    let csp = r.header("content-security-policy");
    assert!(
        csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'") && !csp.contains("script-src")
    );
    assert_eq!(r.header("x-content-type-options"), "nosniff");
    assert_eq!(r.header("x-frame-options"), "DENY");
    assert_eq!(r.header("referrer-policy"), "no-referrer");
    assert_eq!(r.header("cache-control"), "no-store");
    let css = get(&app, "/assets/dashboard.css").await;
    assert_eq!(css.status, StatusCode::OK);
    assert!(css.header("content-type").starts_with("text/css"));
}

#[tokio::test]
async fn the_site_switcher_lists_sites_and_scopes_each_page() {
    let app = lan().await;
    let home = get(&app, "/devices").await.body;
    assert!(
        home.contains("aria-label=\"Site switcher\"") && home.contains("value=\"s1\"") && home.contains("value=\"s2\"")
    );
    let cabin = get(&app, "/devices?site=s2").await;
    assert_eq!(cabin.status, StatusCode::OK);
    assert!(cabin.body.contains("Cabin AP") && !cabin.body.contains("Living room AP"));
    assert!(
        cabin.body.contains("href=\"/clients?site=s2\""),
        "links keep the chosen site"
    );
    assert!(cabin.body.contains("selected=\"selected\""));
    let cli = get(&app, "/clients?site=s2").await.body;
    assert!(cli.contains("Cabin tablet") && !cli.contains(">Phone<"));
    let api = get(&app, "/api/overview?site=s2").await;
    assert!(api.body.contains("\"siteId\":\"s2\"") && api.body.contains("Cabin"));
}

#[tokio::test]
async fn a_hostile_or_unknown_site_is_an_error_message_never_a_crash() {
    let app = lan().await;
    for q in ["nope", "..%2F..%2Fetc", "%3Cscript%3E", "s1%00", &"a".repeat(500)] {
        let r = get(&app, &format!("/devices?site={q}")).await;
        assert_eq!(r.status, StatusCode::OK, "{q}");
        assert!(r.body.contains("UniFi is not reachable"), "{q}: shown as a message");
        assert!(!r.body.to_lowercase().contains("<script"), "{q}");
    }
    // The cache stays bounded however many distinct ids are tried.
    for i in 0..60 {
        let _ = get(&app, &format!("/devices?site=x{i}")).await;
    }
    assert_eq!(get(&app, "/devices").await.status, StatusCode::OK);
}

#[tokio::test]
async fn an_unreachable_upstream_shows_a_message_and_history_still_renders() {
    unifi_client::tls::install_crypto_provider();
    let dir = data_dir("down");
    seed_history(&dir);
    let app = lan_app("http://127.0.0.1:1", &dir);
    for p in ["/", "/devices", "/clients", "/firewall"] {
        let r = get(&app, p).await;
        assert_eq!(r.status, StatusCode::OK, "{p}");
        assert!(r.body.contains("UniFi is not reachable"), "{p}");
    }
    assert!(get(&app, "/history").await.body.contains("<polyline"));
}

#[tokio::test]
async fn an_empty_history_says_so() {
    let base = upstream(true).await;
    let app = lan_app(&base, &data_dir("empty"));
    assert!(get(&app, "/history").await.body.contains("nothing in this range yet"));
}

fn state_app(base: &str, dir: &std::path::Path) -> (Router, Arc<AppState>) {
    let st = Arc::new(AppState::new(config(&[("DASHBOARD_LAN_ONLY", "true")], base, dir)).unwrap());
    (router(st.clone(), None, None), st)
}

#[tokio::test]
async fn only_sites_the_console_confirms_ever_get_a_cache_slot() {
    let base = upstream(true).await;
    let (app, st) = state_app(&base, &data_dir("slots"));
    // Hostile, malformed and unknown-but-well-formed ids: none may create a slot.
    for i in 0..80 {
        for path in ["/api/overview", "/api/threats"] {
            let _ = get(&app, &format!("{path}?site=unknown{i}")).await;
            let _ = get(&app, &format!("{path}?site=..%2F{i}")).await;
        }
    }
    assert!(
        st.overview_cache.is_empty() && st.threats_cache.is_empty(),
        "no slot for an unconfirmed id"
    );
    // Real sites still work afterwards, and are the only slots.
    assert!(
        get(&app, "/api/overview?site=s2")
            .await
            .body
            .contains("\"siteId\":\"s2\"")
    );
    assert!(
        get(&app, "/api/overview?site=s1")
            .await
            .body
            .contains("\"siteId\":\"s1\"")
    );
    assert_eq!(st.overview_cache.len(), 2);
}

#[tokio::test]
async fn an_empty_site_and_no_site_share_one_slot_and_one_answer() {
    let base = upstream(true).await;
    let (app, st) = state_app(&base, &data_dir("empty-site"));
    let none = get(&app, "/api/overview").await.body;
    let empty = get(&app, "/api/overview?site=").await.body;
    let named = get(&app, "/api/overview?site=s1").await.body;
    let sel = |b: &str| {
        b.split("\"selected\":")
            .nth(1)
            .map(|x| x.split('}').next().unwrap().to_string())
    };
    assert_eq!(sel(&none), sel(&empty));
    assert_eq!(
        sel(&none),
        sel(&named),
        "the default site is s1, so all three are one slot"
    );
    assert_eq!(st.overview_cache.len(), 1);
}

#[tokio::test]
async fn an_upstream_error_is_never_cached_as_a_result() {
    let (base, mock) = upstream_ctl(true).await;
    let (app, _st) = state_app(&base, &data_dir("neg"));
    mock.fail_log.store(true, std::sync::atomic::Ordering::SeqCst);
    let bad = get(&app, "/api/threats").await.body;
    assert!(bad.contains("\"ok\":false"), "{bad}");
    // Well inside the 60 s TTL the next request must try again, not replay the error.
    mock.fail_log.store(false, std::sync::atomic::Ordering::SeqCst);
    let good = get(&app, "/api/threats").await.body;
    assert!(good.contains("\"ok\":true") && good.contains("windows"), "{good}");
    // And a later failure falls back to the last good value, not to an error.
    mock.fail_log.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(get(&app, "/api/threats").await.body.contains("\"ok\":true"));
}

#[tokio::test]
async fn page_loads_and_site_lookups_do_not_spend_the_cloud_quota() {
    let (base, mock) = upstream_ctl(true).await;
    let (app, _st) = state_app(&base, &data_dir("quota"));
    for _ in 0..3 {
        for p in [
            "/",
            "/devices",
            "/clients",
            "/threats",
            "/firewall",
            "/devices?site=s2",
            "/api/overview?site=s1",
            "/api/status",
        ] {
            assert_eq!(get(&app, p).await.status, StatusCode::OK);
        }
    }
    // Hostile and unknown ids are refused from the cached list: no extra upstream calls.
    let before = mock.total();
    for i in 0..50 {
        let _ = get(&app, &format!("/devices?site=unknown{i}")).await;
        let _ = get(&app, &format!("/api/threats?site=..%2F{i}")).await;
    }
    assert_eq!(mock.total(), before, "unknown site ids never reach the upstream");
    // Concurrent cold requests for the same site share one upstream list fetch.
    let (base2, mock2) = upstream_ctl(true).await;
    let (app2, _) = state_app(&base2, &data_dir("quota-cold"));
    let mut tasks = vec![];
    for _ in 0..20 {
        let a = app2.clone();
        tasks.push(tokio::spawn(
            async move { get(&a, "/api/overview?site=s2").await.status },
        ));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), StatusCode::OK);
    }
    assert!(
        mock2.count("/v1/sites") <= 3,
        "20 concurrent requests made {} site-list calls",
        mock2.count("/v1/sites")
    );
    assert!(
        mock.count("/v1/sites") <= 4,
        "{} /v1/sites calls for 24 page loads",
        mock.count("/v1/sites")
    );
    assert!(
        mock.count("/v1/hosts") <= 4,
        "{} /v1/hosts calls",
        mock.count("/v1/hosts")
    );
}

// ---- bearer-mode sign-in ---------------------------------------------------------

struct Bearer {
    app: Router,
    token: String,
}

async fn bearer() -> Bearer {
    let base = upstream(true).await;
    let dir = data_dir("bearer");
    seed_history(&dir);
    let token = bundu_static_tokens::generate();
    let store =
        bundu_static_tokens::TokenStore::parse(&format!("{} read ui-test\n", bundu_static_tokens::hash_token(&token)))
            .unwrap();
    let cfg = config(&[("DASHBOARD_LOGIN_DELAY_MS", "200")], &base, &dir);
    Bearer {
        app: router(Arc::new(AppState::new(cfg).unwrap()), None, Some(Arc::new(store))),
        token,
    }
}

fn cookie_value(r: &Resp, name: &str) -> String {
    r.cookies()
        .iter()
        .find_map(|c| {
            c.strip_prefix(&format!("{name}="))
                .map(|v| v.split(';').next().unwrap().to_string())
        })
        .unwrap_or_default()
}

fn hidden_csrf(html: &str) -> String {
    let a = html.find("name=\"csrf\" value=\"").expect("csrf field") + 19;
    html[a..a + html[a..].find('"').unwrap()].to_string()
}

async fn login_form(b: &Bearer) -> (String, String) {
    let r = get(&b.app, "/login").await;
    assert_eq!(r.status, StatusCode::OK);
    (cookie_value(&r, "unifi_login"), hidden_csrf(&r.body))
}

async fn post_login(b: &Bearer, token: &str, csrf_cookie: &str, csrf_field: &str, extra: &[(&str, &str)]) -> Resp {
    let cookie = format!("unifi_login={csrf_cookie}");
    let mut h = vec![
        ("content-type", "application/x-www-form-urlencoded"),
        ("cookie", cookie.as_str()),
    ];
    h.extend_from_slice(extra);
    send(
        &b.app,
        "POST",
        "/login",
        &h,
        Some(&format!("token={token}&csrf={csrf_field}")),
    )
    .await
}

#[tokio::test]
async fn without_a_session_pages_go_to_the_form_and_the_api_says_401() {
    let b = bearer().await;
    let r = get(&b.app, "/devices").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.header("location"), "/login");
    assert_eq!(get(&b.app, "/api/overview").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(get(&b.app, "/healthz").await.status, StatusCode::OK);
    // The bearer header still works for scripts.
    let auth = format!("Bearer {}", b.token);
    let r = send(&b.app, "GET", "/api/status", &[("authorization", &auth)], None).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn the_login_form_sets_a_strict_http_only_csrf_cookie() {
    let b = bearer().await;
    let r = get(&b.app, "/login").await;
    let c = r.cookies().into_iter().find(|c| c.starts_with("unifi_login=")).unwrap();
    assert!(
        c.contains("HttpOnly") && c.contains("SameSite=Strict") && c.contains("Path=/login"),
        "{c}"
    );
    assert!(r.body.contains("type=\"password\"") && r.body.contains("method=\"post\""));
    assert!(!r.body.to_lowercase().contains("<script"));
}

#[tokio::test]
async fn signing_in_works_and_the_cookie_is_the_only_credential_kept() {
    let b = bearer().await;
    let (cookie_csrf, field_csrf) = login_form(&b).await;
    let r = post_login(&b, &b.token, &cookie_csrf, &field_csrf, &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.header("location"), "/");
    let session = cookie_value(&r, "unifi_session");
    assert_eq!(session.len(), 64);
    let sc = r
        .cookies()
        .into_iter()
        .find(|c| c.starts_with("unifi_session="))
        .unwrap();
    assert!(
        sc.contains("HttpOnly") && sc.contains("SameSite=Strict") && sc.contains("Path=/"),
        "{sc}"
    );
    assert!(!sc.contains("Secure"), "plain http on a LAN: Secure only when asked");
    // The token appears nowhere in what the server sent back.
    assert!(!r.body.contains(&b.token) && !r.header("location").contains(&b.token));
    assert!(r.cookies().iter().all(|c| !c.contains(&b.token)));

    let cookie = format!("unifi_session={session}");
    let page = send(&b.app, "GET", "/devices", &[("cookie", &cookie)], None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("action=\"/logout\"") && page.body.contains("Sign out"));
    assert!(
        !page.body.contains(&b.token) && !page.body.contains(&session),
        "neither secret is rendered"
    );
    let api = send(&b.app, "GET", "/api/overview", &[("cookie", &cookie)], None).await;
    assert_eq!(api.status, StatusCode::OK);
}

#[tokio::test]
async fn the_login_post_needs_a_matching_csrf_pair_and_the_right_origin() {
    let b = bearer().await;
    let (cookie_csrf, field_csrf) = login_form(&b).await;
    // No cookie at all.
    let r = send(
        &b.app,
        "POST",
        "/login",
        &[("content-type", "application/x-www-form-urlencoded")],
        Some(&format!("token={}&csrf={field_csrf}", b.token)),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Mismatched value.
    let r = post_login(&b, &b.token, &cookie_csrf, "0000", &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(cookie_value(&r, "unifi_session").is_empty());
    // Cross-site origin and fetch metadata.
    let r = post_login(
        &b,
        &b.token,
        &cookie_csrf,
        &field_csrf,
        &[("origin", "https://evil.example")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_login(
        &b,
        &b.token,
        &cookie_csrf,
        &field_csrf,
        &[("sec-fetch-site", "cross-site")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // The proper origin is fine.
    let r = post_login(
        &b,
        &b.token,
        &cookie_csrf,
        &field_csrf,
        &[("origin", "http://dash.example.org")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_wrong_token_is_refused_without_echoing_it_with_a_growing_nonzero_delay_and_success_clears_it() {
    let b = bearer().await; // first delay 200 ms, so 200, 400, 800 ...
    let guess = "wrong-token-value-1234-wrong-token-value-1234";
    let mut last = std::time::Duration::ZERO;
    for i in 0..3 {
        let (cc, cf) = login_form(&b).await;
        let t = std::time::Instant::now();
        let r = post_login(&b, guess, &cc, &cf, &[]).await;
        let took = t.elapsed();
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "try {i}");
        assert!(!r.body.contains(guess), "the submitted token is never echoed");
        assert!(r.body.contains("not accepted"));
        assert!(took >= std::time::Duration::from_millis(150), "try {i} took {took:?}");
        assert!(took > last, "delay grows: {took:?} after {last:?}");
        last = took;
    }
    // A valid token is not delayed and signs in; it clears the count.
    let (cc, cf) = login_form(&b).await;
    let t = std::time::Instant::now();
    let good = post_login(&b, &b.token, &cc, &cf, &[]).await;
    assert_eq!(good.status, StatusCode::SEE_OTHER);
    assert!(t.elapsed() < std::time::Duration::from_millis(150));
    assert_eq!(cookie_value(&good, "unifi_session").len(), 64);
    let (cc, cf) = login_form(&b).await;
    let t = std::time::Instant::now();
    assert_eq!(
        post_login(&b, guess, &cc, &cf, &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        t.elapsed() < std::time::Duration::from_millis(350),
        "back to the first delay"
    );
}

#[tokio::test]
async fn concurrent_guesses_from_one_client_get_429_and_the_page_is_the_same_for_any_token() {
    let b = bearer().await;
    let mut forms = vec![];
    for _ in 0..6 {
        forms.push(login_form(&b).await);
    }
    // Fire six at once: one is evaluated (and delayed), the rest are refused immediately.
    let mut tasks = vec![];
    for (i, (cc, cf)) in forms.into_iter().enumerate() {
        let b2 = Bearer {
            app: b.app.clone(),
            token: b.token.clone(),
        };
        let token = if i == 5 {
            b.token.clone()
        } else {
            format!("guess-{i}-guess-{i}-guess-{i}-guess-{i}-guess")
        };
        tasks.push(tokio::spawn(
            async move { post_login(&b2, &token, &cc, &cf, &[]).await },
        ));
    }
    let mut statuses = vec![];
    let mut refused_bodies = vec![];
    for t in tasks {
        let r = t.await.unwrap();
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(r.header("retry-after"), "60");
            refused_bodies.push(r.body.replace(&hidden_csrf(&r.body), "X"));
        }
        statuses.push(r.status);
    }
    let evaluated = statuses.iter().filter(|s| **s != StatusCode::TOO_MANY_REQUESTS).count();
    assert_eq!(evaluated, 1, "exactly one attempt in flight: {statuses:?}");
    assert_eq!(refused_bodies.len(), 5);
    assert!(
        refused_bodies.windows(2).all(|w| w[0] == w[1]),
        "same page whichever token was sent"
    );
}

#[tokio::test]
async fn over_the_budget_every_token_gets_the_same_429_and_a_valid_one_works_within_it() {
    let b = bearer().await;
    // 20 attempts per client per minute: 19 quick valid sign-ins stay well inside it.
    for _ in 0..19 {
        let (cc, cf) = login_form(&b).await;
        assert_eq!(
            post_login(&b, &b.token, &cc, &cf, &[]).await.status,
            StatusCode::SEE_OTHER
        );
    }
    let (cc, cf) = login_form(&b).await;
    assert_eq!(
        post_login(&b, &b.token, &cc, &cf, &[]).await.status,
        StatusCode::SEE_OTHER,
        "the 20th still works"
    );
    let (cc, cf) = login_form(&b).await;
    let right = post_login(&b, &b.token, &cc, &cf, &[]).await;
    let (cc, cf) = login_form(&b).await;
    let wrong = post_login(&b, "x".repeat(64).as_str(), &cc, &cf, &[]).await;
    assert_eq!(
        (right.status, wrong.status),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS)
    );
    assert_eq!(
        right.body.replace(&hidden_csrf(&right.body), "X"),
        wrong.body.replace(&hidden_csrf(&wrong.body), "X")
    );
    assert!(cookie_value(&right, "unifi_session").is_empty());
    // Another client is untouched (trusted proxy mode keys by header).
    let p = bearer_with(&[
        ("DASHBOARD_TRUSTED_PROXIES", "10.99.0.2"),
        ("DASHBOARD_CLIENT_IP_HEADER", "cf-connecting-ip"),
    ])
    .await;
    for _ in 0..20 {
        let (cc, cf) = login_form(&p).await;
        assert_eq!(
            post_login(&p, &p.token, &cc, &cf, &[("cf-connecting-ip", "10.99.7.7")])
                .await
                .status,
            StatusCode::SEE_OTHER
        );
    }
    let (cc, cf) = login_form(&p).await;
    assert_eq!(
        post_login(&p, &p.token, &cc, &cf, &[("cf-connecting-ip", "10.99.7.7")])
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    let (cc, cf) = login_form(&p).await;
    assert_eq!(
        post_login(&p, &p.token, &cc, &cf, &[("cf-connecting-ip", "10.99.7.8")])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
}

async fn bearer_with(extra: &[(&str, &str)]) -> Bearer {
    let base = upstream(true).await;
    let dir = data_dir("bearer-proxy");
    let token = bundu_static_tokens::generate();
    let store =
        bundu_static_tokens::TokenStore::parse(&format!("{} read ui-test\n", bundu_static_tokens::hash_token(&token)))
            .unwrap();
    let mut all = vec![("DASHBOARD_LOGIN_DELAY_MS", "200")];
    all.extend_from_slice(extra);
    let cfg = config(&all, &base, &dir);
    Bearer {
        app: router(Arc::new(AppState::new(cfg).unwrap()), None, Some(Arc::new(store))),
        token,
    }
}

#[tokio::test]
async fn behind_a_trusted_proxy_each_client_has_its_own_failure_delay_and_a_spoofed_header_is_ignored() {
    let timed = |b: &Bearer, hdr: &'static str, ip: String| {
        let b = Bearer {
            app: b.app.clone(),
            token: b.token.clone(),
        };
        async move {
            let (cc, cf) = login_form(&b).await;
            let t = std::time::Instant::now();
            let r = post_login(
                &b,
                "bad-bad-bad-bad-bad-bad-bad-bad-bad-bad-bad",
                &cc,
                &cf,
                &[(hdr, ip.as_str())],
            )
            .await;
            (r.status, t.elapsed())
        }
    };
    let p = bearer_with(&[
        ("DASHBOARD_TRUSTED_PROXIES", "10.99.0.2"),
        ("DASHBOARD_CLIENT_IP_HEADER", "cf-connecting-ip"),
    ])
    .await;
    let (_, d1) = timed(&p, "cf-connecting-ip", "10.99.7.7".into()).await;
    let (_, d2) = timed(&p, "cf-connecting-ip", "10.99.7.7".into()).await;
    let (_, other) = timed(&p, "cf-connecting-ip", "10.99.7.8".into()).await;
    assert!(d2 > d1, "same client: delay grows ({d1:?} then {d2:?})");
    assert!(other < d2, "another client starts from the first delay");
    // Without a trusted proxy the header changes nothing: the delay still grows across spoofed values.
    let b = bearer().await;
    let (_, e1) = timed(&b, "x-forwarded-for", "10.99.8.1".into()).await;
    let (_, e2) = timed(&b, "x-forwarded-for", "10.99.8.2".into()).await;
    assert!(e2 > e1, "spoofed header did not reset the client ({e1:?}, {e2:?})");
    // A peer that is not the configured proxy cannot use the header either.
    let q = bearer_with(&[
        ("DASHBOARD_TRUSTED_PROXIES", "10.99.0.99"),
        ("DASHBOARD_CLIENT_IP_HEADER", "x-forwarded-for"),
    ])
    .await;
    let (_, f1) = timed(&q, "x-forwarded-for", "10.99.9.1".into()).await;
    let (_, f2) = timed(&q, "x-forwarded-for", "10.99.9.2".into()).await;
    assert!(f2 > f1, "untrusted peer's header ignored ({f1:?}, {f2:?})");
}

#[test]
fn proxy_settings_are_validated_and_come_as_a_pair() {
    let load = |pairs: &[(&str, &str)]| {
        let mut p = vec![("UNIFI_API_KEY", "k")];
        p.extend_from_slice(pairs);
        unifi_dashboard::DashConfig::load(&unifi_client::env::Env::from_pairs(&p))
    };
    assert!(
        load(&[("DASHBOARD_TRUSTED_PROXIES", "10.99.0.1")]).is_err(),
        "proxy without header"
    );
    assert!(
        load(&[("DASHBOARD_CLIENT_IP_HEADER", "x-forwarded-for")]).is_err(),
        "header without proxy"
    );
    assert!(
        load(&[
            ("DASHBOARD_TRUSTED_PROXIES", "not-an-ip"),
            ("DASHBOARD_CLIENT_IP_HEADER", "x-forwarded-for")
        ])
        .is_err()
    );
    assert!(
        load(&[
            ("DASHBOARD_TRUSTED_PROXIES", "10.99.0.1"),
            ("DASHBOARD_CLIENT_IP_HEADER", "bad header")
        ])
        .is_err()
    );
    assert!(
        load(&[
            ("DASHBOARD_TRUSTED_PROXIES", "10.99.0.1, ::1"),
            ("DASHBOARD_CLIENT_IP_HEADER", "CF-Connecting-IP")
        ])
        .is_ok()
    );
}

#[tokio::test]
async fn logout_needs_the_session_csrf_and_ends_the_session() {
    let b = bearer().await;
    let (cc, cf) = login_form(&b).await;
    let r = post_login(&b, &b.token, &cc, &cf, &[]).await;
    let session = cookie_value(&r, "unifi_session");
    let cookie = format!("unifi_session={session}");
    let page = send(&b.app, "GET", "/", &[("cookie", &cookie)], None).await;
    let csrf = hidden_csrf(&page.body);
    let form = [
        ("content-type", "application/x-www-form-urlencoded"),
        ("cookie", cookie.as_str()),
    ];
    let bad = send(&b.app, "POST", "/logout", &form, Some("csrf=nope")).await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
    assert_eq!(
        send(&b.app, "GET", "/", &[("cookie", &cookie)], None).await.status,
        StatusCode::OK,
        "still signed in"
    );
    let cross = send(
        &b.app,
        "POST",
        "/logout",
        &[form[0], form[1], ("origin", "https://evil.example")],
        Some(&format!("csrf={csrf}")),
    )
    .await;
    assert_eq!(cross.status, StatusCode::FORBIDDEN);
    let ok = send(&b.app, "POST", "/logout", &form, Some(&format!("csrf={csrf}"))).await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    assert!(
        ok.cookies()
            .iter()
            .any(|c| c.starts_with("unifi_session=;") && c.contains("Max-Age=0"))
    );
    assert_eq!(
        send(&b.app, "GET", "/", &[("cookie", &cookie)], None).await.status,
        StatusCode::SEE_OTHER,
        "the old cookie is dead"
    );
}

#[tokio::test]
async fn forged_or_malformed_session_cookies_are_ignored() {
    let b = bearer().await;
    for c in [
        "unifi_session=",
        "unifi_session=abc",
        &format!("unifi_session={}", "0".repeat(64)),
        "unifi_session=%00%00",
        "other=1",
    ] {
        let r = send(&b.app, "GET", "/devices", &[("cookie", c)], None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{c}");
    }
}

#[tokio::test]
async fn the_secure_attribute_follows_the_forwarded_scheme() {
    let b = bearer().await;
    let r = send(&b.app, "GET", "/login", &[("x-forwarded-proto", "https")], None).await;
    assert!(r.cookies().iter().all(|c| c.contains("Secure")));
}

#[tokio::test]
async fn login_is_absent_without_bearer_mode() {
    let app = lan().await;
    assert_eq!(get(&app, "/login").await.status, StatusCode::NOT_FOUND);
}

// ---- the Bundu floor -------------------------------------------------------------

mod apca {
    //! APCA-W3 (SAPC 0.0.98G) lightness contrast, the absolute Lc.
    fn y(hex: &str) -> f64 {
        let h = hex.trim_start_matches('#');
        let c = |i: usize| (u8::from_str_radix(&h[i..i + 2], 16).unwrap() as f64 / 255.0).powf(2.4);
        0.2126729 * c(0) + 0.7151522 * c(2) + 0.0721750 * c(4)
    }
    pub fn lc(text: &str, bg: &str) -> f64 {
        let clamp = |v: f64| if v >= 0.022 { v } else { v + (0.022 - v).powf(1.414) };
        let (t, b) = (clamp(y(text)), clamp(y(bg)));
        if (b - t).abs() < 0.0005 {
            return 0.0;
        }
        if b > t {
            let s = (b.powf(0.56) - t.powf(0.57)) * 1.14;
            if s < 0.1 { 0.0 } else { (s - 0.027) * 100.0 }
        } else {
            let s = (b.powf(0.65) - t.powf(0.62)) * 1.14;
            if s > -0.1 { 0.0 } else { -(s + 0.027) * 100.0 }
        }
    }
}

#[test]
fn text_and_status_pairs_hold_apca_on_every_surface_in_both_themes() {
    let roles = mzizi_tokens::Roles::mzizi();
    for (name, c) in [("light", &roles.light), ("dark", &roles.dark)] {
        for bg in [c.base, c.surface] {
            assert!(
                apca::lc(c.text_primary, bg) >= 75.0,
                "{name} text on {bg}: {}",
                apca::lc(c.text_primary, bg)
            );
            assert!(
                apca::lc(c.text_secondary, bg) >= 60.0,
                "{name} secondary on {bg}: {}",
                apca::lc(c.text_secondary, bg)
            );
            assert!(
                apca::lc(c.text_tertiary, bg) >= 45.0,
                "{name} tertiary on {bg}: {}",
                apca::lc(c.text_tertiary, bg)
            );
            assert!(
                apca::lc(c.border_control, bg) >= 30.0,
                "{name} control edge on {bg}: {}",
                apca::lc(c.border_control, bg)
            );
        }
        for (label, fg, bg) in [
            ("success", c.status_success_text, c.status_success_container),
            ("warning", c.status_warning_text, c.status_warning_container),
            ("danger", c.status_danger_text, c.status_danger_container),
            ("info", c.status_info_text, c.status_info_container),
            ("neutral", c.status_neutral_text, c.status_neutral_container),
            ("primary", c.primary_foreground, c.primary),
            ("text on container", c.text_primary, c.container),
            ("info link on surface", c.status_info_text, c.surface),
        ] {
            let lc = apca::lc(fg, bg);
            assert!(lc >= 60.0, "{name} {label}: Lc {lc:.1}");
        }
    }
}

#[test]
fn the_stylesheet_holds_the_hit_region_and_spacing_floors() {
    let css = unifi_dashboard::style::css();
    assert!(
        css.contains("--target-floor:45px"),
        "45px by default: touch and narrow windows"
    );
    assert!(
        css.contains("@media (min-width:64rem) and (pointer:fine) and (hover:hover) and (not (any-pointer:coarse)){:root{--target-floor:24px"),
        "24px only on a desktop: fine pointer, 64rem and up, no coarse pointer"
    );
    assert!(css.contains("min-height:var(--target-floor)") && css.contains("min-width:var(--target-floor)"));
    // The layer tokens, at the owner's values of 19 November 2026 (docs.mzizi.dev spacing layers).
    for token in [
        "--space-page-x:17px",
        "--space-section:49px",
        "--space-container:28px",
        "--space-container-gap:21px",
        "--space-card:21px",
        "--space-card-gap:14px",
        "--space-card-stack:7px",
        "--space-control-x:17px",
        "--space-field-x:17px",
        "--space-control-gap:9px",
        "--space-control-between:9px",
        "--space-label-gap:7px",
        "--space-chip-x:12px",
        "--space-pill-x:9px",
        "--space-pill-gap:5px",
        "--leading-floor:1.5",
        "--body:17px",
        "--caption:14px",
    ] {
        assert!(css.contains(token), "{token}");
    }
    assert!(
        css.contains("--space-page-x:28px") && css.contains("--body:15px"),
        "wide page edge and 15px body on a desktop"
    );
    for old in ["--inset", "--hit", "--gap:", "--stack", "--field:", "--card-pad"] {
        assert!(!css.contains(old), "the pre-ruling token {old} is gone");
    }
    assert!(css.contains(":focus-visible"));
    // Every colour is a token role: hex values appear only in the two variable blocks.
    let body: String = css
        .lines()
        .filter(|l| !l.starts_with(":root{color-scheme") && !l.starts_with("@media (prefers-color-scheme:dark)"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!body.contains('#'), "a hand-picked colour outside the token variables");
    let roles = mzizi_tokens::Roles::mzizi();
    assert!(
        css.contains(roles.light.base)
            && css.contains(roles.dark.base)
            && css.contains(roles.light.status_success_text)
    );
}

#[tokio::test]
async fn pages_use_mzizi_icons_and_the_sidebar_shell() {
    let app = lan().await;
    for p in PAGES {
        let html = get(&app, p).await.body;
        let icons = html.matches("<svg class=\"icon\"").count();
        assert!(icons >= 6, "{p}: nav icons present");
        assert!(
            html.contains("<aside class=\"side\"") && html.contains("aria-label=\"Pages\""),
            "{p}: sidebar with the page navigation"
        );
        assert!(!html.contains("fill-opacity"), "{p}: no plate behind an icon");
        // Every icon svg carries round caps and joins.
        for chunk in html.split("<svg class=\"icon\"").skip(1) {
            let tag = &chunk[..chunk.find('>').unwrap()];
            assert!(
                tag.contains("stroke-linecap=\"round\"") && tag.contains("stroke-linejoin=\"round\""),
                "{p}: {tag}"
            );
        }
    }
}
