//! The dashboard's data loaders: one cached JSON value per site and page. The
//! JSON API and the server-rendered pages read the same values, so a page and
//! `/api/*` never disagree and several open tabs share one pass over the
//! console API (about 100 requests a minute per console).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{Value, json};
use unifi_client::UpErr;
use unifi_client::unifi::{Ids, Target};
use unifi_history::Range;
use unifi_history::bucket::bucketize;
use unifi_history::latest_services;
use unifi_history::probes::{HostProbe, probe_hosts};
use unifi_history::store::now_ms;
use unifi_history::threats::{WINDOW_DAYS, summarize, unsupported};

use crate::app::AppState;
use crate::cache::Ttl;

/// Most sites cached at once. Keys come only from ids the console confirmed, so
/// this is a backstop; past it the least recently used slot is evicted.
const MAX_SITES: usize = 32;

type Slot = (Instant, Arc<Ttl<Value>>);

/// One TTL cache per confirmed site, least recently used evicted.
#[derive(Default)]
pub struct SiteCache {
    slots: Mutex<HashMap<String, Slot>>,
}

impl SiteCache {
    /// The slot for a key. Callers pass only keys derived from a resolved console and site.
    pub fn slot(&self, key: &str) -> Arc<Ttl<Value>> {
        let mut g = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((used, s)) = g.get_mut(key) {
            *used = Instant::now();
            return s.clone();
        }
        if g.len() >= MAX_SITES
            && let Some(old) = g.iter().min_by_key(|(_, (used, _))| *used).map(|(k, _)| k.clone())
        {
            g.remove(&old);
        }
        let s = Arc::new(Ttl::default());
        g.insert(key.to_string(), (Instant::now(), s.clone()));
        s
    }

    pub fn len(&self) -> usize {
        self.slots.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A site id from the query string: short, and only characters a UniFi id uses.
pub fn valid_site(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn iso_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

pub fn err_body(e: impl std::fmt::Display) -> Value {
    json!({"ok": false, "error": e.to_string(), "generatedAt": iso_now()})
}

/// The key's sites, cached for a minute. Concurrent misses wait on one upstream call
/// (the cache holds its lock while loading), a failed refresh serves the last good list,
/// and nothing that names a site reaches the cloud API unless this has expired.
pub async fn sites(st: &AppState) -> Result<Vec<Value>, UpErr> {
    st.site_list.get(AppState::SITES_TTL, || st.unifi.sites()).await
}

/// A missing or empty `site` is the default site. Normalised once, before anything keys on it.
pub fn normalise(site: Option<&str>) -> Option<&str> {
    site.filter(|s| !s.is_empty())
}

/// The console and site a request names, confirmed by the console. A malformed id
/// is refused before any lookup; a well-formed one must be in the key's site list.
/// Only the returned ids may key a cache slot.
async fn resolve(st: &AppState, site: Option<&str>) -> Result<Ids, UpErr> {
    let target = match normalise(site) {
        None => Target::default(),
        Some(site) => {
            if !valid_site(site) {
                return Err(UpErr::Other("That site id is not valid.".into()));
            }
            let rows = sites(st).await?;
            let row = rows
                .iter()
                .find(|r| r.get("siteId").and_then(Value::as_str) == Some(site))
                .ok_or_else(|| UpErr::Other("That site is not one this key can see.".into()))?;
            Target {
                host: row.get("hostId").and_then(Value::as_str).map(str::to_string),
                site: Some(site.to_string()),
            }
        }
    };
    st.unifi.resolve(&target).await
}

fn key(ids: &Ids) -> String {
    format!("{}/{}", ids.host, ids.site)
}

async fn probes(st: &AppState) -> Vec<HostProbe> {
    let r: Result<Vec<HostProbe>, std::convert::Infallible> = st
        .probe_cache
        .get(AppState::PROBE_TTL, || async { Ok(probe_hosts(&st.cfg.probes).await) })
        .await;
    r.unwrap_or_default()
}

/// Sites, consoles, devices, clients, networks, live stats, firewall and probes
/// for one site. The console bridge is additive: when it fails, the cloud part
/// still renders and the extras are `null`.
pub async fn overview(st: &AppState, site: Option<&str>) -> Value {
    // Resolve first: the console confirms the site, and only then does a cache slot exist for it.
    let ids = match resolve(st, site).await {
        Ok(ids) => ids,
        Err(e) => return err_body(e),
    };
    let r: Result<Value, UpErr> = st
        .overview_cache
        .slot(&key(&ids))
        .get(AppState::OVERVIEW_TTL, || async {
            let started = Instant::now();
            let (sites, hosts, devices) =
                tokio::try_join!(sites(st), st.unifi.hosts_raw(), st.unifi.devices(None))?;
            let latency_ms = started.elapsed().as_millis() as u64;
            let (clients, inventory, stats, profiles, firewall, probes) = tokio::join!(
                st.unifi.clients(&ids),
                st.unifi.inventory(&ids),
                st.unifi.device_stats(&ids),
                st.unifi.port_profiles(&ids),
                st.unifi.firewall_overview(&ids),
                probes(st),
            );
            let inv = inventory.ok();
            Ok(json!({
                "ok": true,
                "baseUrl": st.unifi.base_url(),
                "latencyMs": latency_ms,
                "generatedAt": iso_now(),
                "selected": {"siteId": ids.site, "siteName": ids.site_name, "hostId": ids.host, "hostName": ids.host_name},
                "sites": sites,
                "hosts": hosts,
                "devices": devices,
                "clients": clients.ok(),
                "ignoredMacs": st.cfg.ignored_macs,
                "networks": inv.as_ref().map(|i| &i.0),
                "wlans": inv.as_ref().map(|i| &i.1),
                "portForwards": inv.as_ref().map(|i| &i.2),
                "stats": stats.ok(),
                "profiles": profiles.ok(),
                "firewall": firewall.ok(),
                "probes": probes,
            }))
        })
        .await;
    // A failed load is returned, never stored: the cache keeps only successes.
    r.unwrap_or_else(err_body)
}

/// The security-event summary for one site, cached for 60 s. Errors are not cached.
pub async fn threats(st: &AppState, site: Option<&str>) -> Value {
    let ids = match resolve(st, site).await {
        Ok(ids) => ids,
        Err(e) => return err_body(e),
    };
    let r: Result<Value, UpErr> = st
        .threats_cache
        .slot(&key(&ids))
        .get(AppState::THREATS_TTL, || async {
            let now = now_ms();
            match st.unifi.security_events(&ids, WINDOW_DAYS).await {
                Ok(log) => Ok(serde_json::to_value(summarize(&log.events, now, WINDOW_DAYS)).unwrap_or(Value::Null)),
                // Older firmware has no system-log endpoint: an empty state, not an error.
                Err(UpErr::NotFound(_)) | Err(UpErr::Status(405, _)) => {
                    Ok(serde_json::to_value(unsupported(now)).unwrap_or(Value::Null))
                }
                Err(e) => Err(e),
            }
        })
        .await;
    r.unwrap_or_else(err_body)
}

/// Charts and service states for one range, from the poller's history store.
pub async fn history(st: &AppState, range: Range) -> Value {
    let cache = &st.history_cache[range.key];
    let r: Result<Value, std::convert::Infallible> = cache
        .get(AppState::HISTORY_TTL, || async {
            let now = now_ms();
            let ticks = st.store.read_range(range.hours, now);
            let buckets = bucketize(&ticks, range.hours, range.bucket_min, now);
            Ok(
                json!({"ok": true, "range": range.key, "bucketMin": range.bucket_min, "count": ticks.len(), "buckets": buckets, "services": latest_services(&ticks)}),
            )
        })
        .await;
    r.unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cache_evicts_the_least_recently_used_slot_instead_of_refusing() {
        let c = SiteCache::default();
        for i in 0..MAX_SITES + 10 {
            let _ = c.slot(&format!("h/{i}"));
        }
        assert_eq!(c.len(), MAX_SITES);
        let newest = format!("h/{}", MAX_SITES + 9);
        let slot = c.slot(&newest);
        assert!(Arc::ptr_eq(&slot, &c.slot(&newest)), "the newest key is kept");
        assert_eq!(c.len(), MAX_SITES);
    }

    #[test]
    fn an_empty_site_is_the_default_site() {
        assert_eq!(normalise(Some("")), None);
        assert_eq!(normalise(None), None);
        assert_eq!(normalise(Some("s1")), Some("s1"));
    }
}
