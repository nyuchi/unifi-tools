//! The URL policy. A URL is parsed, never prefix-matched, so
//! `http://127.0.0.1@evil.example` and `http://localhost.evil.example` are not
//! loopback.

use url::Host;

/// True only when `url` parses, has no userinfo, and its host is exactly
/// `localhost`, `127.0.0.1` or `[::1]`.
pub fn is_loopback_host(url: &str) -> bool {
    match url::Url::parse(url.trim()) {
        Ok(u) => {
            u.username().is_empty()
                && u.password().is_none()
                && match u.host() {
                    Some(Host::Domain(d)) => d == "localhost",
                    Some(Host::Ipv4(a)) => a == std::net::Ipv4Addr::LOCALHOST,
                    Some(Host::Ipv6(a)) => a == std::net::Ipv6Addr::LOCALHOST,
                    None => false,
                }
        }
        Err(_) => false,
    }
}

/// Validate and normalise an upstream, issuer or JWKS URL: scheme `https`
/// (any case), or `http` only for an exactly-loopback host. Userinfo, query,
/// fragment and trailing-dot hosts are refused. The result has a lower-case
/// scheme and host and no trailing slash, so comparisons against it (the JWT
/// issuer) are on the normalised form.
pub fn trim_url(raw: &str, name: &str) -> Result<String, String> {
    let u = url::Url::parse(raw.trim()).map_err(|_| format!("{name} is not a URL"))?;
    match u.scheme() {
        "https" => {}
        "http" if is_loopback_host(u.as_str()) => {}
        "http" => {
            return Err(format!(
                "{name} must be https:// (plain http is for loopback test servers only)"
            ));
        }
        _ => return Err(format!("{name} must start with http:// or https://")),
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(format!("{name} must not contain credentials (user:pass@)"));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(format!("{name} must not contain a query or fragment"));
    }
    let host = u.host_str().unwrap_or("");
    if host.is_empty() || host.ends_with('.') {
        return Err(format!("{name} has no valid host"));
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_is_accepted_and_normalised() {
        assert_eq!(
            trim_url("HTTPS://Team.CloudflareAccess.com/", "x").unwrap(),
            "https://team.cloudflareaccess.com"
        );
        assert_eq!(trim_url(" https://api.ui.com ", "x").unwrap(), "https://api.ui.com");
        assert_eq!(
            trim_url("https://h.example/cdn-cgi/access/certs", "x").unwrap(),
            "https://h.example/cdn-cgi/access/certs"
        );
    }

    #[test]
    fn loopback_http_is_allowed_by_parsed_host_only() {
        for ok in [
            "http://127.0.0.1:8080",
            "http://localhost:9",
            "http://[::1]:80",
            "HTTP://LOCALHOST",
        ] {
            assert!(trim_url(ok, "x").is_ok(), "{ok}");
        }
    }

    #[test]
    fn parser_differentials_are_refused() {
        for bad in [
            "http://127.0.0.1@evil.example",
            "http://127.0.0.1@evil.example/",
            "http://localhost@evil.example",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://localhost.",
            "https://user:pass@host.example",
            "https://user@host.example",
            "https://host.example.",
            "https://host.example/?a=b",
            "http://evil.example",
            "ftp://host.example",
            "javascript:alert(1)",
            "https://",
            "",
        ] {
            assert!(trim_url(bad, "x").is_err(), "{bad} must be refused");
        }
        assert!(!is_loopback_host("http://127.0.0.1@evil.example"));
        assert!(!is_loopback_host("http://localhost.evil.example"));
        assert!(is_loopback_host("http://[::1]:3000"));
    }
}
