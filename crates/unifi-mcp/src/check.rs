//! `--check`: say what is configured (never a secret), and with `--probe`
//! make one read-only request to the UniFi cloud to test the key.

use crate::state::AppState;

pub async fn run(st: &AppState, probe: bool) -> bool {
    let c = &st.cfg;
    let mut ok = true;
    let mut line = |good: bool, text: String| {
        println!("{} {text}", if good { "ok  " } else { "FAIL" });
        ok &= good;
    };
    line(
        c.resource_url.is_some(),
        format!("MCP_RESOURCE_URL: {}", c.resource_url.as_deref().unwrap_or("unset")),
    );
    match &c.access {
        Some(a) => line(
            true,
            format!(
                "Cloudflare Access: issuer {} audience set (jwks {})",
                a.team_domain, a.jwks_url
            ),
        ),
        None => line(false, "ACCESS_TEAM_DOMAIN / ACCESS_AUD unset: /mcp answers 503".into()),
    }
    println!(
        "info admin emails: {}, write emails: {}",
        c.admin_emails.len(),
        c.write_emails.len()
    );
    println!("info writes enabled: {}", c.writes_enabled);
    println!("info upstream: {}", st.unifi.base_url());
    match st.unifi.probe_key_file().await {
        Ok(()) => line(true, "UniFi API key file is readable".into()),
        Err(e) => line(
            false,
            format!("UniFi API key: {e} (the server still starts; UniFi tools answer with this error)"),
        ),
    }
    if probe {
        match st.unifi.host_list().await {
            Ok(h) => line(true, format!("UniFi cloud answered: {} console(s)", h.len())),
            Err(e) => line(false, format!("UniFi cloud: {e}")),
        }
    }
    ok
}
