//! Cloudflare Access settings from the environment.

/// `https://<team>.cloudflareaccess.com`, the audiences and the JWKS URL.
#[derive(Debug, Clone)]
pub struct AccessCfg {
    /// No trailing slash. Also the JWT issuer.
    pub team_domain: String,
    /// The Access application's AUD tag (a comma-separated list is accepted, for
    /// a tag that changes while the app is recreated).
    pub audiences: Vec<String>,
    pub jwks_url: String,
}

fn csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

use crate::safe_url::trim_url;

impl AccessCfg {
    /// `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, optional `ACCESS_JWKS_URL`. Neither
    /// set is `Ok(None)` (the service then answers 503); one without the other is an error.
    pub fn load(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<AccessCfg>, String> {
        let val = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        match (val("ACCESS_TEAM_DOMAIN"), val("ACCESS_AUD")) {
            (None, None) => Ok(None),
            (Some(team), Some(aud)) if !csv(&aud).is_empty() => {
                let team = if team.contains("://") {
                    team
                } else {
                    format!("https://{team}")
                };
                let team_domain = trim_url(&team, "ACCESS_TEAM_DOMAIN")?;
                let jwks_url = match val("ACCESS_JWKS_URL") {
                    Some(u) => trim_url(&u, "ACCESS_JWKS_URL")?,
                    None => format!("{team_domain}/cdn-cgi/access/certs"),
                };
                Ok(Some(AccessCfg {
                    team_domain,
                    audiences: csv(&aud),
                    jwks_url,
                }))
            }
            _ => Err("ACCESS_TEAM_DOMAIN and ACCESS_AUD must be set together".into()),
        }
    }
}

impl AccessCfg {
    /// A generic OIDC provider: `OIDC_ISSUER`, `OIDC_AUDIENCE` (comma-separated),
    /// optional `OIDC_JWKS_URL` (default `<issuer>/.well-known/jwks.json`). Neither
    /// set is `Ok(None)`; one without the other is an error. The same URL policy applies.
    pub fn load_oidc(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<AccessCfg>, String> {
        let val = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        match (val("OIDC_ISSUER"), val("OIDC_AUDIENCE")) {
            (None, None) => Ok(None),
            (Some(iss), Some(aud)) if !csv(&aud).is_empty() => {
                let team_domain = trim_url(&iss, "OIDC_ISSUER")?;
                let jwks_url = match val("OIDC_JWKS_URL") {
                    Some(u) => trim_url(&u, "OIDC_JWKS_URL")?,
                    None => format!("{team_domain}/.well-known/jwks.json"),
                };
                Ok(Some(AccessCfg {
                    team_domain,
                    audiences: csv(&aud),
                    jwks_url,
                }))
            }
            _ => Err("OIDC_ISSUER and OIDC_AUDIENCE must be set together".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(pairs: &[(&str, &str)]) -> Result<Option<AccessCfg>, String> {
        let m: std::collections::HashMap<String, String> =
            pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        AccessCfg::load(&|k| m.get(k).cloned())
    }

    #[test]
    fn issuer_is_the_normalised_team_domain() {
        let c = load(&[
            ("ACCESS_TEAM_DOMAIN", "Team.CloudflareAccess.com/"),
            ("ACCESS_AUD", "a,b"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.team_domain, "https://team.cloudflareaccess.com");
        assert_eq!(c.jwks_url, "https://team.cloudflareaccess.com/cdn-cgi/access/certs");
        assert_eq!(c.audiences, vec!["a", "b"]);
    }

    #[test]
    fn hostile_team_domains_and_jwks_urls_are_refused() {
        for bad in [
            "http://127.0.0.1@evil.example",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "https://user:pass@host.example",
            "http://evil.example",
        ] {
            assert!(
                load(&[("ACCESS_TEAM_DOMAIN", bad), ("ACCESS_AUD", "a")]).is_err(),
                "{bad}"
            );
            assert!(
                load(&[
                    ("ACCESS_TEAM_DOMAIN", "https://t.cloudflareaccess.com"),
                    ("ACCESS_AUD", "a"),
                    ("ACCESS_JWKS_URL", bad)
                ])
                .is_err(),
                "jwks {bad}"
            );
        }
        assert!(load(&[("ACCESS_TEAM_DOMAIN", "http://[::1]:9"), ("ACCESS_AUD", "a")]).is_ok());
        assert!(load(&[("ACCESS_TEAM_DOMAIN", "https://t.cloudflareaccess.com")]).is_err());
    }
}
