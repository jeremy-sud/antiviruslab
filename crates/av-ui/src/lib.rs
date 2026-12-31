//! `av-ui`: Simple, lightweight local web interface and automatic protection engine for Aegis.
//!
//! Strictly honors modular separation (`AGENTS.md` Section 3) and Zero-Trust engineering:
//! - 100% pure Rust (`#![forbid(unsafe_code)]`, zero Node.js/Electron/WebKit build dependencies).
//! - Real-time automatic protection active out of the box via `av-monitor` with low RAM/disk caps.
//! - Loopback-only binding by default (`127.0.0.1:8787`), refusing external interfaces unless
//!   explicitly enabled via `allow_remote = true`.
//! - Per-session 256-bit CSPRNG anti-CSRF token (`X-Aegis-Token`) checked in constant time.
//! - Hardened browser headers (`CSP script-src 'self'`, `X-Frame-Options: DENY`, `nosniff`).

pub mod api;
pub mod error;
pub mod http;
pub mod protection;
pub mod server;
pub mod state;

pub use error::{UiError, UiResult};
pub use http::{HttpRequest, HttpResponse, STRICT_CSP, constant_time_eq, percent_decode};
pub use protection::{
    DEFAULT_WATCH_POLL_INTERVAL_MS, ProtectionController, ProtectionStatus,
    discover_default_watch_dirs,
};
pub use server::{RunningUiServer, UiServer};
pub use state::{
    DEFAULT_UI_BIND_ADDR, DEFAULT_UI_CACHE_CAPACITY, DEFAULT_UI_MAX_FILE_SIZE, ResourceMetrics,
    RuleFileSummary, UiConfig, UiState, current_process_rss_bytes, default_ui_config,
};
