//! Fixed-window rate limits held in memory: per caller across every tool, and
//! a smaller one per caller for write tools.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct RateLimiter {
    user_per_min: u32,
    write_per_min: u32,
    windows: Mutex<HashMap<String, (Instant, u32)>>,
}

const PERIOD: Duration = Duration::from_secs(60);
const MAX_KEYS: usize = 10_000;

impl RateLimiter {
    pub fn new(user_per_min: u32, write_per_min: u32) -> Self {
        Self {
            user_per_min,
            write_per_min,
            windows: Mutex::new(HashMap::new()),
        }
    }

    fn hit(&self, key: String, limit: u32) -> bool {
        let now = Instant::now();
        let mut map = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_KEYS && !map.contains_key(&key) {
            map.retain(|_, (t, _)| now.duration_since(*t) < PERIOD);
            if map.len() >= MAX_KEYS {
                return false;
            }
        }
        let e = map.entry(key).or_insert((now, 0));
        if now.duration_since(e.0) >= PERIOD {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= limit
    }

    /// None when allowed, otherwise the limit that was hit.
    pub fn check(&self, who: &str, write: bool) -> Option<String> {
        if who.is_empty() {
            return Some("rate limit: the caller has no identity".to_string());
        }
        if !self.hit(format!("u:{who}"), self.user_per_min) {
            return Some(format!("rate limit: {} calls per minute per caller", self.user_per_min));
        }
        if write && !self.hit(format!("w:{who}"), self.write_per_min) {
            return Some(format!(
                "rate limit: {} write calls per minute per caller",
                self.write_per_min
            ));
        }
        None
    }
}
