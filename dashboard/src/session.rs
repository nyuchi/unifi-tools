//! Browser sign-in for bearer-token mode: a random server-side session behind an
//! `HttpOnly`, `SameSite=Strict` cookie, a per-session CSRF token for every
//! state-changing form, a double-submit token for the login form, and a
//! sign-in limiter per client address: one attempt in flight, a sliding-window
//! budget counted before the token is looked at, and a growing delay on failures
//! (see docs/security.md).
//!
//! The token is only ever read from the POST body. It is never put in a URL,
//! never logged and never echoed. A session id is random (256 bits), stored
//! only as its SHA-256, and dies on logout or after eight hours.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bundu_static_tokens::{Level, generate, hash_token};

pub const SESSION_COOKIE: &str = "unifi_session";
pub const LOGIN_COOKIE: &str = "unifi_login";
pub const SESSION_TTL: Duration = Duration::from_secs(8 * 3600);
const MAX_SESSIONS: usize = 256;
const MAX_TRACKED_PEERS: usize = 1024;

#[derive(Clone)]
pub struct Session {
    pub csrf: String,
    pub level: Level,
    pub label: String,
    expires: Instant,
}

struct Client {
    /// Start times of attempts inside the window.
    attempts: std::collections::VecDeque<Instant>,
    /// Failures since the last success or the last reset period.
    consecutive_fails: u32,
    in_flight: bool,
    last_activity: Instant,
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<String, Session>,
    clients: HashMap<IpAddr, Client>,
    /// Times of failed attempts from all clients (bounded). Only ever adds delay.
    global_fails: std::collections::VecDeque<Instant>,
}

/// Sign-in limits. Tests shrink them.
#[derive(Clone, Copy)]
pub struct Limits {
    /// Sliding window the budgets count over.
    pub window: Duration,
    /// Attempts (any outcome) per client per window; over it the client gets 429.
    pub per_client: usize,
    /// Failed attempts from all clients per window. Past it, clients that have failed
    /// recently wait the maximum delay; a client with a clean history is never affected.
    pub global: usize,
    /// Delay after the first failure; doubles with each consecutive failure.
    pub fail_base: Duration,
    pub fail_cap: Duration,
    /// A client's record is dropped (failure count included) after this long idle.
    pub reset: Duration,
    /// Most clients tracked at once; the least recently active idle one is evicted.
    pub max_clients: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            window: Duration::from_secs(60),
            per_client: 20,
            global: 300,
            fail_base: Duration::from_millis(500),
            fail_cap: Duration::from_secs(8),
            reset: Duration::from_secs(15 * 60),
            max_clients: MAX_TRACKED_PEERS,
        }
    }
}

pub struct Sessions {
    inner: Mutex<Inner>,
    limits: Limits,
}

impl Default for Sessions {
    fn default() -> Self {
        Sessions::with_limits(Limits::default())
    }
}

/// The key a client is limited under: the address, except IPv6 which is grouped by /64
/// (one subscriber owns a whole /64, so changing the low bits must not mint a fresh budget).
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::V6(o.into())
        }
        v4 => v4,
    }
}

/// Constant-time string equality.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

/// A cookie's value from a `Cookie` header.
pub fn cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

/// A fresh random value for a CSRF token or session id (hex, 256 bits).
pub fn random_token() -> String {
    generate()
}

/// Why a sign-in was not even evaluated. The page is the same for both.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Another attempt from this client is still running.
    Busy,
    /// This client's budget for the window is spent.
    OverBudget,
}

/// The one in-flight attempt of a client. Dropping it frees the slot.
pub struct Permit<'a> {
    sessions: &'a Sessions,
    peer: IpAddr,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.sessions.lock().clients.get_mut(&self.peer) {
            c.in_flight = false;
        }
    }
}

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn with_limits(limits: Limits) -> Sessions {
        Sessions {
            inner: Mutex::default(),
            limits,
        }
    }

    /// Tracked clients (for tests and metrics).
    pub fn tracked(&self) -> usize {
        self.lock().clients.len()
    }

    /// Admit one attempt, before the token is evaluated. At most one per client runs at a
    /// time, and every admitted attempt (right or wrong) counts in the client's window. Only
    /// this client's own history can refuse it: a flood from elsewhere never does.
    pub fn begin(&self, peer: IpAddr) -> Result<Permit<'_>, Refused> {
        let peer = client_key(peer);
        let mut g = self.lock();
        let (w, now) = (self.limits.window, Instant::now());
        if !g.clients.contains_key(&peer) && g.clients.len() >= self.limits.max_clients {
            // Age out idle records first, then evict the least recently active idle one.
            let reset = self.limits.reset;
            g.clients
                .retain(|_, c| c.in_flight || c.last_activity.elapsed() < reset);
            if g.clients.len() >= self.limits.max_clients {
                let lru = g
                    .clients
                    .iter()
                    .filter(|(_, c)| !c.in_flight)
                    .min_by_key(|(_, c)| c.last_activity)
                    .map(|(k, _)| *k);
                match lru {
                    Some(k) => {
                        g.clients.remove(&k);
                    }
                    // Every slot is a running attempt: do not allocate. This attempt runs
                    // untracked and its failures take the maximum delay.
                    None => {
                        return Ok(Permit {
                            sessions: self,
                            peer: IpAddr::from([0, 0, 0, 0]),
                        });
                    }
                }
            }
        }
        let c = g.clients.entry(peer).or_insert_with(|| Client {
            attempts: Default::default(),
            consecutive_fails: 0,
            in_flight: false,
            last_activity: now,
        });
        if c.last_activity.elapsed() >= self.limits.reset {
            c.consecutive_fails = 0;
        }
        if c.in_flight {
            return Err(Refused::Busy);
        }
        while c.attempts.front().is_some_and(|t| t.elapsed() >= w) {
            c.attempts.pop_front();
        }
        if c.attempts.len() >= self.limits.per_client {
            c.last_activity = now;
            return Err(Refused::OverBudget);
        }
        c.attempts.push_back(now);
        c.in_flight = true;
        c.last_activity = now;
        Ok(Permit { sessions: self, peer })
    }

    /// Record a failed attempt and say how long to hold the answer back: `fail_base`
    /// doubling with each consecutive failure, up to `fail_cap`; the cap when failures
    /// across all clients have spent the global budget, or when the client is untracked.
    /// Never zero.
    pub fn fail_delay(&self, peer: IpAddr) -> Duration {
        let peer = client_key(peer);
        let mut g = self.lock();
        let (w, cap) = (self.limits.window, self.limits.fail_cap.max(Duration::from_millis(1)));
        while g.global_fails.front().is_some_and(|t| t.elapsed() >= w) {
            g.global_fails.pop_front();
        }
        if g.global_fails.len() >= 4 * self.limits.global.max(1) {
            g.global_fails.pop_front();
        }
        g.global_fails.push_back(Instant::now());
        let flooded = g.global_fails.len() > self.limits.global;
        let Some(c) = g.clients.get_mut(&peer) else {
            return cap;
        };
        c.consecutive_fails = c.consecutive_fails.saturating_add(1);
        c.last_activity = Instant::now();
        let shift = (c.consecutive_fails - 1).min(16);
        let d = self
            .limits
            .fail_base
            .saturating_mul(1u32 << shift)
            .clamp(Duration::from_millis(1), cap);
        if flooded { cap } else { d }
    }

    /// A new session. Returns the cookie value (the only copy of the id) and the session.
    pub fn create(&self, level: Level, label: &str, peer: IpAddr) -> Option<(String, Session)> {
        let mut g = self.lock();
        g.sessions.retain(|_, s| s.expires > Instant::now());
        if g.sessions.len() >= MAX_SESSIONS {
            return None;
        }
        if let Some(c) = g.clients.get_mut(&client_key(peer)) {
            c.consecutive_fails = 0;
        }
        let id = random_token();
        let s = Session {
            csrf: random_token(),
            level,
            label: label.to_string(),
            expires: Instant::now() + SESSION_TTL,
        };
        g.sessions.insert(hash_token(&id), s.clone());
        Some((id, s))
    }

    /// The live session for a cookie value.
    pub fn get(&self, id: &str) -> Option<Session> {
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let g = self.lock();
        g.sessions
            .get(&hash_token(id))
            .filter(|s| s.expires > Instant::now())
            .cloned()
    }

    pub fn destroy(&self, id: &str) {
        self.lock().sessions.remove(&hash_token(id));
    }
}

/// A `Set-Cookie` value. `Path` and `SameSite=Strict` always; `Secure` when asked.
pub fn set_cookie(name: &str, value: &str, path: &str, max_age: u64, secure: bool) -> String {
    format!(
        "{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; SameSite=Strict{}",
        if secure { "; Secure" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_parse_and_compare_in_constant_time() {
        assert_eq!(cookie("a=1; unifi_session=abc; b=2", "unifi_session"), Some("abc"));
        assert_eq!(cookie("a=1", "unifi_session"), None);
        assert!(ct_eq("abc", "abc") && !ct_eq("abc", "abd") && !ct_eq("abc", "ab"));
    }

    fn lim(per_client: usize, global: usize) -> Limits {
        Limits {
            window: Duration::from_millis(100),
            per_client,
            global,
            fail_base: Duration::from_millis(10),
            fail_cap: Duration::from_millis(60),
            reset: Duration::from_millis(100),
            max_clients: 50,
        }
    }

    #[test]
    fn one_attempt_per_client_is_in_flight_and_others_are_refused_until_it_ends() {
        let s = Sessions::with_limits(lim(20, 100));
        let (a, b): (IpAddr, IpAddr) = ("10.99.0.2".parse().unwrap(), "10.99.0.3".parse().unwrap());
        let p = s.begin(a).unwrap();
        assert_eq!(s.begin(a).err(), Some(Refused::Busy), "a concurrent extra is refused");
        assert!(s.begin(b).is_ok(), "another client is unaffected");
        drop(p);
        assert!(s.begin(a).is_ok(), "the slot frees when the attempt ends");
    }

    #[test]
    fn every_attempt_counts_against_the_window_and_the_window_slides() {
        let s = Sessions::with_limits(lim(3, 100));
        let a: IpAddr = "10.99.0.2".parse().unwrap();
        for _ in 0..3 {
            drop(s.begin(a).unwrap());
        }
        assert_eq!(s.begin(a).err(), Some(Refused::OverBudget));
        std::thread::sleep(Duration::from_millis(130));
        assert!(s.begin(a).is_ok(), "budget returns as the window slides");
    }

    #[test]
    fn a_flood_of_failures_never_refuses_a_clean_client_and_only_adds_delay_to_failing_ones() {
        let s = Sessions::with_limits(lim(10, 3));
        for i in 0..20 {
            let ip: IpAddr = format!("10.99.1.{i}").parse().unwrap();
            drop(s.begin(ip).unwrap());
            s.fail_delay(ip);
        }
        let clean: IpAddr = "10.99.2.1".parse().unwrap();
        assert!(
            s.begin(clean).is_ok(),
            "a clean client is never refused by the global budget"
        );
        // A failing client during the flood waits the cap rather than being refused.
        let f: IpAddr = "10.99.1.1".parse().unwrap();
        drop(s.begin(f).unwrap());
        assert_eq!(s.fail_delay(f), Duration::from_millis(60));
    }

    #[test]
    fn failures_delay_longer_each_time_up_to_a_cap_and_success_resets() {
        let s = Sessions::with_limits(lim(50, 500));
        let a: IpAddr = "10.99.0.2".parse().unwrap();
        drop(s.begin(a).unwrap());
        let d: Vec<_> = (0..5).map(|_| s.fail_delay(a)).collect();
        assert_eq!(d[0], Duration::from_millis(10));
        assert_eq!(d[1], Duration::from_millis(20));
        assert_eq!(d[2], Duration::from_millis(40));
        assert_eq!(d[3], Duration::from_millis(60), "capped");
        assert!(d.iter().all(|x| !x.is_zero()));
        s.create(Level::Read, "t", a).unwrap();
        assert_eq!(s.fail_delay(a), Duration::from_millis(10), "success cleared the count");
    }

    #[test]
    fn ipv6_clients_share_a_budget_per_slash_64() {
        let s = Sessions::with_limits(lim(2, 100));
        let mk = |t: &str| -> IpAddr { t.parse().unwrap() };
        drop(s.begin(mk("2001:db8:1:2::1")).unwrap());
        drop(s.begin(mk("2001:db8:1:2:ffff::9")).unwrap());
        assert_eq!(s.begin(mk("2001:db8:1:2:1::5")).err(), Some(Refused::OverBudget));
        assert!(s.begin(mk("2001:db8:1:3::1")).is_ok(), "another /64 is separate");
        assert_eq!(client_key(mk("10.99.2.3")), mk("10.99.2.3"), "IPv4 is per address");
    }

    #[test]
    fn memory_is_bounded_under_a_spray_of_distinct_failing_addresses() {
        let s = Sessions::with_limits(Limits {
            reset: Duration::from_secs(900),
            max_clients: 1024,
            ..lim(20, 300)
        });
        for i in 0u32..100_000 {
            let ip = IpAddr::from([10, (i >> 16) as u8, (i >> 8) as u8, i as u8]);
            drop(s.begin(ip).unwrap());
            s.fail_delay(ip);
        }
        assert!(s.tracked() <= 1024, "tracked {}", s.tracked());
    }

    #[test]
    fn idle_records_age_out_and_in_flight_ones_are_never_evicted() {
        let s = Sessions::with_limits(Limits {
            max_clients: 2,
            ..lim(20, 300)
        });
        let (a, b, c, d): (IpAddr, IpAddr, IpAddr, IpAddr) = (
            "10.99.3.1".parse().unwrap(),
            "10.99.3.2".parse().unwrap(),
            "10.99.3.3".parse().unwrap(),
            "10.99.3.4".parse().unwrap(),
        );
        let pa = s.begin(a).unwrap();
        let pb = s.begin(b).unwrap();
        // Both slots are running attempts: a third runs untracked, nothing is allocated, and its
        // failure takes the maximum delay.
        let pc = s.begin(c).unwrap();
        assert_eq!(s.tracked(), 2);
        assert_eq!(s.fail_delay(c), Duration::from_millis(60));
        drop((pa, pb, pc));
        // With idle records, the least recently active one makes room.
        assert!(s.begin(d).is_ok());
        assert_eq!(s.tracked(), 2);
        // A record idle past the reset period forgets its failures even with failures recorded.
        s.fail_delay(d);
        std::thread::sleep(Duration::from_millis(130));
        drop(s.begin(d).unwrap());
        assert_eq!(
            s.fail_delay(d),
            Duration::from_millis(10),
            "the old failures were forgotten"
        );
    }

    #[test]
    fn sessions_are_found_by_cookie_only_while_alive() {
        let s = Sessions::default();
        let (id, sess) = s.create(Level::Read, "t", "10.99.0.2".parse().unwrap()).unwrap();
        assert_eq!(s.get(&id).unwrap().csrf, sess.csrf);
        assert!(s.get("nope").is_none());
        s.destroy(&id);
        assert!(s.get(&id).is_none());
    }
}
