//! A small TTL cache that serves the last good value when a refresh fails, so
//! several open tabs share one pass over the console API (100 requests a minute).

use std::future::Future;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

pub struct Ttl<T> {
    slot: Mutex<Option<(Instant, T)>>,
}

impl<T: Clone> Default for Ttl<T> {
    fn default() -> Self {
        Ttl { slot: Mutex::new(None) }
    }
}

impl<T: Clone> Ttl<T> {
    /// The cached value younger than `ttl`, else `load()`. A failed load returns
    /// the stale value when there is one.
    pub async fn get<E, F, Fut>(&self, ttl: Duration, load: F) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let mut g = self.slot.lock().await;
        if let Some((at, v)) = g.as_ref()
            && at.elapsed() < ttl
        {
            return Ok(v.clone());
        }
        match load().await {
            Ok(v) => {
                *g = Some((Instant::now(), v.clone()));
                Ok(v)
            }
            Err(e) => g.as_ref().map(|(_, v)| v.clone()).ok_or(e),
        }
    }
}
