//! The public-readiness scan, as a test: no secrets, no personal data in the
//! tracked tree. Private addresses are allowed only in the fictional test
//! range (10.99.0.0/16), the documentation ranges and loopback.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if matches!(name.as_str(), "target" | ".git" | "secrets" | "data" | ".env") || name.ends_with(".lock") {
            continue;
        }
        if p.is_dir() {
            files(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// Files that may name the original project (attribution and history notes).
const ATTRIBUTION: [&str; 5] = [
    "NOTICE",
    "docs/overlap.md",
    "docs/publish-checklist.md",
    "CHANGELOG.md",
    "crates/unifi-monitoring/README.md",
];

fn private_ip(w: &str) -> bool {
    let p: Vec<u32> = w.split('.').filter_map(|x| x.parse().ok()).collect();
    if p.len() != 4 || p.iter().any(|x| *x > 255) {
        return false;
    }
    let private = p[0] == 10 || (p[0] == 192 && p[1] == 168) || (p[0] == 172 && (16..=31).contains(&p[1]));
    private && !(p[0] == 10 && p[1] == 99)
}

#[test]
fn no_secrets_and_no_personal_data_in_the_tree() {
    let r = root();
    let mut all = Vec::new();
    files(&r, &mut all);
    assert!(all.len() > 50, "the scan sees the repository");
    let mut bad = Vec::new();
    let personal = [
        "bundu.family",
        "palantir",
        "aragorn",
        "gondor",
        "rivendell",
        "bryanfawcett@",
        "/Users/",
        "fawcett_n_",
        "galadriel",
        "pippin",
        "treebeard",
    ];
    for f in all {
        let rel = f.strip_prefix(&r).unwrap().to_string_lossy().to_string();
        if rel == "crates/unifi-ops/tests/scan.rs" {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let lower = text.to_lowercase();
        let ip_exempt = rel == "dashboard/tests/guard.rs"
            || rel == "crates/unifi-mcp/tests/units.rs"
            || rel == "crates/unifi-history/src/tests.rs"
            || rel == "crates/unifi-client/src/net.rs";
        for s in [
            "-----begin private key",
            "-----begin rsa private key",
            "-----begin openssh private key",
            "ghp_",
            "github_pat_",
            "xoxb-",
            "akia",
        ] {
            if lower.contains(s) && !rel.starts_with("crates/unifi-ops/tests") {
                bad.push(format!("{rel}: secret-looking text {s:?}"));
            }
        }
        for s in personal {
            if lower.contains(&s.to_lowercase()) {
                bad.push(format!("{rel}: personal string {s:?}"));
            }
        }
        // The repository's own address (github.com/nyuchi/unifi-tools, ghcr.io/nyuchi/unifi-tools) is not another project.
        let without_own_address = lower
            .replace("nyuchi/unifi-tools", "")
            .replace("nyuchi africa (pvt) ltd", "");
        if without_own_address.contains("nyuchi") && !ATTRIBUTION.contains(&rel.as_str()) {
            bad.push(format!(
                "{rel}: the name of another project outside the attribution files"
            ));
        }
        for w in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
            if !ip_exempt && private_ip(w) {
                bad.push(format!("{rel}: private address {w}"));
            }
        }
        for w in text.split_whitespace() {
            if let Some((_, host)) = w
                .trim_matches(|c: char| !c.is_alphanumeric() && c != '@' && c != '.')
                .split_once('@')
            {
                let host = host.to_lowercase();
                let host = host.as_str();
                if host.contains('.')
                    && !host.starts_with("example.")
                    && !host.contains("users.noreply.github.com")
                    && !host.ends_with(".example")
                    && rel != "NOTICE"
                {
                    // An npm-style or scoped name is not an email; only flag user@domain.tld shapes.
                    let user = w.split('@').next().unwrap_or("");
                    if !user.is_empty()
                        && user
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
                        && !host.contains('/')
                        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                    {
                        bad.push(format!("{rel}: email address {w}"));
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn the_scanner_flags_what_it_should() {
    assert!(private_ip("192.168.1.1") && private_ip("172.20.0.5") && private_ip("10.1.2.3"));
    assert!(
        !private_ip("10.99.1.2") && !private_ip("192.0.2.1") && !private_ip("203.0.113.9") && !private_ip("127.0.0.1")
    );
    assert!(!private_ip("1.2.3") && !private_ip("999.1.1.1"));
}
