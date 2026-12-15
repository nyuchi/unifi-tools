//! The dashboard: configuration, the request guard (Host allowlist and
//! private-peer check), Cloudflare Access, OIDC or bearer-token authentication
//! (with a browser sign-in for bearer mode), the JSON API, and server-rendered
//! pages built from Mzizi Roots components and Mzizi tokens.

pub mod api;
pub mod app;
pub mod cache;
pub mod config;
pub mod data;
pub mod guard;
pub mod icons;
pub mod login;
pub mod pages;
pub mod session;
pub mod style;
pub mod view;

pub use app::{AppState, router};
pub use config::DashConfig;
