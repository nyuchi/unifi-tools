//! Shared application state.

use std::sync::Arc;

use crate::audit::Audit;
use crate::config::Config;
use crate::metrics::Metrics;
use crate::ratelimit::RateLimiter;
use crate::unifi::Unifi;

pub struct AppState {
    pub cfg: Config,
    pub metrics: Arc<Metrics>,
    pub unifi: Unifi,
    pub audit: Audit,
    pub limiter: RateLimiter,
}

impl AppState {
    pub fn new(cfg: Config, metrics: Arc<Metrics>) -> Result<Self, String> {
        let observer: unifi_client::Observer = {
            let m = metrics.clone();
            Arc::new(move |s: &str| m.upstream(s))
        };
        let unifi = Unifi::new(&cfg.unifi, Some(observer))?;
        Ok(Self {
            audit: Audit::new(cfg.audit_file.clone()),
            limiter: RateLimiter::new(cfg.rate_user_per_min, cfg.rate_write_per_min),
            cfg,
            metrics,
            unifi,
        })
    }
}
