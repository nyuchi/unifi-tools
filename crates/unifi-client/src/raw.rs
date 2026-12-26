//! Reading any path of a console's Network application, and only reading.
//!
//! [`ReadPath`] is the whole rule for what may be asked: three API families,
//! plain path segments, `GET`, and a short list of queries that UniFi takes as
//! `POST`. Nothing else can be built from it, so a caller cannot reach another
//! host, another application on the console, or an endpoint that changes
//! something. Every answer passes through [`crate::redact`] before it is returned.

use reqwest::Method;
use serde_json::{Value, json};

use crate::extras::FLOW_FILTERS;
use crate::redact::{Redacted, redact};
use crate::unifi::{Ids, R, Unifi, UpErr, enc};

/// The verbs of the console's own API (`api/s/{site}/<verb>/...`) that read.
/// The others (`cmd`, `set`, `add`, `upd`, `del`, `group`) change things.
const READ_VERBS: [&str; 6] = ["stat", "rest", "list", "get", "cnt", "self"];

/// Queries that UniFi takes as `POST` with a body, relative to the site. They search; none
/// of them changes anything. `*` is one segment.
const BODY_QUERIES: [&[&str]; 11] = [
    &["system-log", "all"],
    &["traffic-flows"],
    &["stat", "report", "*"],
    &["stat", "event"],
    &["stat", "session"],
    &["stat", "alluser"],
    &["stat", "sitedpi"],
    &["stat", "stadpi"],
    &["stat", "rogueap"],
    &["stat", "authorization"],
    &["stat", "ips", "event"],
];

const FAMILIES: &str =
    "integration/v1/..., api/s/{site}/... (stat, rest, list, get, cnt or self) and v2/api/site/{site}/...";
const MAX_QUERY: usize = 20;
const MAX_BODY: usize = 20_000;
const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    /// The documented Integration API.
    Official,
    /// `api/s/{site}/...`
    Console,
    /// `v2/api/site/{site}/...`
    V2,
}

/// A path that may be read.
#[derive(Debug, Clone)]
pub struct ReadPath {
    family: Family,
    /// What stands before the site, e.g. `integration/v1/sites`.
    head: Vec<String>,
    /// The site as written: a placeholder or an id. `None` for paths of the whole console.
    site: Option<String>,
    tail: Vec<String>,
}

fn segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | ':'))
}

fn placeholder(s: &str) -> bool {
    matches!(s, "{site}" | "{site_id}" | "{siteId}")
}

impl ReadPath {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let p = raw.trim();
        if p.contains(['?', '#']) {
            return Err("Put query parameters in `query`, not in the path.".into());
        }
        let p = p.strip_prefix('/').unwrap_or(p);
        let p = p.strip_prefix("proxy/network/").unwrap_or(p);
        let segs: Vec<&str> = p.split('/').collect();
        if segs.len() > 16 {
            return Err("The path is too long.".into());
        }
        let own = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let (family, head, site, tail) = match segs.as_slice() {
            ["integration", "v1", "sites", site, tail @ ..] => {
                (Family::Official, own(&segs[..3]), Some(site.to_string()), own(tail))
            }
            ["integration", "v1", tail @ ..] if !tail.is_empty() => {
                (Family::Official, own(&segs[..2]), None, own(tail))
            }
            ["api", "s", site, tail @ ..] if tail.first().is_some_and(|v| READ_VERBS.contains(v)) => {
                (Family::Console, own(&segs[..2]), Some(site.to_string()), own(tail))
            }
            ["v2", "api", "site", site, tail @ ..] if !tail.is_empty() => {
                (Family::V2, own(&segs[..3]), Some(site.to_string()), own(tail))
            }
            _ => {
                return Err(format!(
                    "This path cannot be read here. Paths start with {FAMILIES}; write {{site}} for the site."
                ));
            }
        };
        let ok = |s: &String| segment(s);
        if !tail.iter().all(ok) || !site.as_ref().is_none_or(|s| placeholder(s) || segment(s)) {
            return Err(
                "A path holds only letters, digits and - _ . ~ : between single slashes. Replace placeholders such as {id} with a real id."
                    .into(),
            );
        }
        Ok(Self {
            family,
            head,
            site,
            tail,
        })
    }

    /// Whether a site has to be known to read it.
    pub fn needs_site(&self) -> bool {
        self.site.is_some()
    }

    /// Whether it is one of the queries UniFi takes as `POST` with a body.
    pub fn takes_body(&self) -> bool {
        self.family != Family::Official
            && BODY_QUERIES
                .iter()
                .any(|q| q.len() == self.tail.len() && q.iter().zip(&self.tail).all(|(a, b)| *a == "*" || a == b))
    }

    /// Answers of these paths carry guest codes in a field called just `code`.
    fn holds_codes(&self) -> bool {
        self.tail
            .iter()
            .any(|s| s.contains("voucher") || s.contains("authorization"))
    }

    /// The full path on console `host`. The site written in the path must be the resolved one.
    fn full(&self, host: &str, ids: Option<&Ids>) -> R<String> {
        let mut segs: Vec<String> = self.head.clone();
        if let Some(written) = &self.site {
            let ids = ids.ok_or_else(|| UpErr::Other("This path needs a site.".into()))?;
            let real = match self.family {
                Family::Official => &ids.site,
                Family::Console | Family::V2 => &ids.legacy_site,
            };
            if !placeholder(written) && written != real {
                return Err(UpErr::Other(
                    "The path names another site. Write {site} in the path and pass site_id.".into(),
                ));
            }
            segs.push(real.clone());
        }
        segs.extend(self.tail.iter().cloned());
        let path = segs.iter().map(|s| enc(s)).collect::<Vec<_>>().join("/");
        Ok(format!("/v1/connector/consoles/{}/network/{path}", enc(host)))
    }

    /// The body with what UniFi insists on filled in: the last day, the first page and, for
    /// traffic flows, every filter.
    fn body(&self, given: Option<&Value>, now_ms: i64) -> Result<Option<Value>, String> {
        if !self.takes_body() {
            return match given {
                None => Ok(None),
                Some(_) => Err("Only a search takes a body, and this path is not one. Leave `body` out.".into()),
            };
        }
        let mut body = match given {
            Some(b) if !b.is_object() => return Err("`body` must be an object.".into()),
            Some(b) if b.to_string().len() > MAX_BODY => return Err("`body` is too long.".into()),
            Some(b) => b.clone(),
            // The console's own API answers a plain GET as well; v2 searches need a body.
            None if self.family == Family::Console => return Ok(None),
            None => json!({}),
        };
        if self.family == Family::V2 {
            let mut default = |k: &str, v: Value| {
                if body.get(k).is_none() {
                    body[k] = v;
                }
            };
            default("timestampTo", json!(now_ms));
            default("timestampFrom", json!(now_ms - DAY_MS));
            default("pageNumber", json!(0));
            default("pageSize", json!(100));
            if self.tail[0] == "traffic-flows" {
                default("search_text", json!(""));
                default("skip_count", json!(false));
                FLOW_FILTERS.iter().for_each(|f| default(f, json!([])));
            }
        }
        Ok(Some(body))
    }
}

/// Query parameters as text. The two names the console's own API reads as a command in
/// disguise (`_method`, `json`) are refused.
fn query_pairs(q: &serde_json::Map<String, Value>) -> Result<Vec<(&str, String)>, String> {
    if q.len() > MAX_QUERY {
        return Err(format!("At most {MAX_QUERY} query parameters."));
    }
    q.iter()
        .map(|(k, v)| {
            let name_ok = !k.is_empty()
                && k.len() <= 64
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
            if !name_ok || k.eq_ignore_ascii_case("_method") || k.eq_ignore_ascii_case("json") {
                return Err(format!("The query parameter {k:?} cannot be used."));
            }
            let text = match v {
                Value::String(s) if s.len() <= 2_000 => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => {
                    return Err(format!(
                        "The query parameter {k:?} must be a short text, a number or a boolean."
                    ));
                }
            };
            Ok((k.as_str(), text))
        })
        .collect()
}

impl Unifi {
    /// Read one path. The answer is UniFi's own, with keys, passwords and codes hidden.
    pub async fn read_path(
        &self,
        host: &str,
        ids: Option<&Ids>,
        path: &ReadPath,
        query: &serde_json::Map<String, Value>,
        body: Option<&Value>,
    ) -> R<Redacted> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let body = path.body(body, now).map_err(UpErr::Other)?;
        let method = if body.is_some() { Method::POST } else { Method::GET };
        let pairs = query_pairs(query).map_err(UpErr::Other)?;
        let full = path.full(host, ids)?;
        let v = self.send(Some(host), method, &full, &pairs, body.as_ref()).await?;
        Ok(redact(v, path.holds_codes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> Ids {
        Ids {
            host: "console-a".into(),
            host_name: "Home".into(),
            site: "site-a1".into(),
            site_name: "Default".into(),
            legacy_site: "default".into(),
        }
    }

    fn full(p: &str) -> String {
        let p = ReadPath::parse(p).unwrap_or_else(|e| panic!("{p}: {e}"));
        p.full("console-a", Some(&ids())).unwrap()
    }

    #[test]
    fn the_three_families_are_built_on_the_resolved_console_and_site() {
        let base = "/v1/connector/consoles/console-a/network";
        for (given, want) in [
            ("integration/v1/info", "integration/v1/info"),
            ("integration/v1/sites", "integration/v1/sites"),
            ("integration/v1/sites/{site}/wans", "integration/v1/sites/site-a1/wans"),
            (
                "/integration/v1/sites/site-a1/wans",
                "integration/v1/sites/site-a1/wans",
            ),
            ("/proxy/network/api/s/{site}/stat/health", "api/s/default/stat/health"),
            (
                "api/s/{site}/stat/user/02:00:00:00:00:01",
                "api/s/default/stat/user/02%3A00%3A00%3A00%3A00%3A01",
            ),
            ("v2/api/site/{site}/trafficrules", "v2/api/site/default/trafficrules"),
        ] {
            assert_eq!(full(given), format!("{base}/{want}"));
        }
    }

    #[test]
    fn nothing_outside_the_reads_can_be_named() {
        for p in [
            "",
            "/",
            "https://example.com/integration/v1/info",
            "//example.com/integration/v1/info",
            "integration/v1",
            "integration/v1/",
            "integration/v1/../../api/auth/login",
            "integration/v1/%2e%2e/x",
            "integration/v1//info",
            "integration/v2/info",
            "integration/v1/info?x=1",
            "integration/v1/info#x",
            "integration/v1/a b",
            "integration/v1/a\\b",
            "integration/v1/a@b",
            "integration/v1/sites/{site}/devices/{id}",
            "api/s/{site}",
            "api/s/{site}/cmd/devmgr",
            "api/s/{site}/set/setting/mgmt",
            "api/s/{site}/upd/user/x",
            "api/s/{site}/add/wlanconf",
            "api/s/{site}/del/user/x",
            "api/s/{site}/group/user",
            "api/s/../cmd/stat/x",
            "api/login",
            "api/system/poweroff",
            "dl/backup/latest.unf",
            "v2/api/site/{site}",
            "v2/api/fingerprint",
            "proxy/protect/api/cameras",
            "/proxy/access/api/v2/doors",
        ] {
            assert!(ReadPath::parse(p).is_err(), "{p} was accepted");
        }
        let other = ReadPath::parse("api/s/elsewhere/stat/health").unwrap();
        assert!(
            other.full("console-a", Some(&ids())).is_err(),
            "another site is refused"
        );
    }

    #[test]
    fn only_searches_take_a_body() {
        let body = json!({"name": "x"});
        for p in [
            "integration/v1/sites/{site}/firewall/policies",
            "integration/v1/sites/{site}/devices/d1/actions",
            "integration/v1/sites/{site}/stat/event",
            "api/s/{site}/rest/wlanconf",
            "api/s/{site}/stat/report",
            "v2/api/site/{site}/trafficrules",
            "v2/api/site/{site}/system-log/setting",
            "v2/api/site/{site}/traffic-flows/x",
        ] {
            let p = ReadPath::parse(p).unwrap();
            assert!(!p.takes_body() && p.body(Some(&body), 0).is_err());
            assert_eq!(p.body(None, 0).unwrap(), None, "without a body it is a GET");
        }
        let flows = ReadPath::parse("v2/api/site/{site}/traffic-flows").unwrap();
        let b = flows
            .body(Some(&json!({"risk": ["high"], "pageSize": 5})), 2 * DAY_MS)
            .unwrap()
            .unwrap();
        assert_eq!(b["risk"], json!(["high"]));
        assert_eq!(b["except_for"], json!([]));
        assert_eq!((&b["pageSize"], &b["pageNumber"]), (&json!(5), &json!(0)));
        assert_eq!(
            (&b["timestampFrom"], &b["timestampTo"]),
            (&json!(DAY_MS), &json!(2 * DAY_MS))
        );
        let report = ReadPath::parse("api/s/{site}/stat/report/daily.site").unwrap();
        assert_eq!(
            report.body(Some(&json!({"attrs": ["bytes"]})), 0).unwrap(),
            Some(json!({"attrs": ["bytes"]}))
        );
    }

    #[test]
    fn query_parameters_cannot_smuggle_a_command() {
        let q = |v: Value| query_pairs(v.as_object().unwrap()).map(|p| p.len());
        assert_eq!(
            q(json!({"limit": 200, "filter": "name.eq('x')", "_sort": "-time", "a": true})),
            Ok(4)
        );
        for bad in [
            json!({"_method": "DELETE"}),
            json!({"_Method": "PUT"}),
            json!({"json": "{\"cmd\":\"restart\"}"}),
            json!({"a b": 1}),
            json!({"": 1}),
            json!({"x": {"y": 1}}),
        ] {
            assert!(q(bad.clone()).is_err(), "{bad}");
        }
    }
}
