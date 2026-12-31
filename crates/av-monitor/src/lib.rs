//! `av-monitor`: Real-time filesystem monitoring abstractions and watchers for Aegis EDR.
//!
//! Isolates OS-facing filesystem event observation from pure scanning logic (`av-core`)
//! and daemon orchestration (`av-daemon`).

pub mod error;
pub mod event;
pub mod watcher;

pub use error::{MonitorError, MonitorResult};
pub use event::{MonitorBackendKind, MonitorEvent, MonitorEventKind, WatchConfig};
pub use watcher::{FileMonitor, PollingFileMonitor};
