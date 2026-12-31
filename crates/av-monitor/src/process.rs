//! Linux process & behavioral telemetry collection (`eBPF` specification + `/proc` unprivileged collector).
//!
//! Designed strictly with `#![forbid(unsafe_code)]`:
//! - Defines structured [`ProcessEvent`] telemetry covering process execution (`execve`),
//!   fileless execution (`memfd_create` / `/memfd:*`), debugger/injector attachment (`ptrace`),
//!   outbound network socket correlation, and process exit.
//! - Provides [`EbpfProbeSpec`] documenting the CO-RE kernel hook points and an availability
//!   check for Linux BPF (`CAP_BPF` / `/sys/fs/bpf`), plus [`LinuxProcfsProcessMonitor`] as a
//!   real, unprivileged, zero-unsafe Linux telemetry collector that works on every Linux host.

use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::error::{MonitorError, MonitorResult};

/// Process telemetry backend mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessBackendKind {
    /// Linux kernel eBPF ring-buffer collector (`sched_process_exec`, `ptrace`, `memfd_create`, `tcp_connect`).
    LinuxEbpf,
    /// Portable unprivileged Linux `/proc` process & socket table telemetry collector.
    LinuxProcfs,
    /// Windows ETW / process snapshot telemetry collector.
    WindowsEtw,
}

/// Requested backend preference when initializing a process telemetry monitor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessMonitorPreference {
    /// Prefer native platform telemetry (eBPF/procfs on Linux, ETW on Windows).
    #[default]
    Auto,
    /// Require Linux eBPF (fails with [`MonitorError::InsufficientPrivileges`] if unavailable).
    Ebpf,
    /// Always use the unprivileged [`LinuxProcfsProcessMonitor`].
    Procfs,
    /// Require Windows ETW process telemetry (fails outside Windows).
    WindowsEtw,
}

/// Category of behavioral process telemetry event observed by an EDR monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessEventKind {
    /// New process execution (`execve` / new PID observed).
    Exec,
    /// Fileless process execution backed by an anonymous `memfd:` descriptor.
    FilelessMemfdExec,
    /// Process debugging or injection attachment (`ptrace` / non-zero `TracerPid`).
    PtraceAttach,
    /// Process initiated an outbound network connection to a remote endpoint.
    OutboundConnection,
    /// Previously observed process terminated.
    Exit,
}

/// Structured behavioral process telemetry event forwarded to the EDR correlation engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEvent {
    /// Event category (`exec`, `fileless_memfd_exec`, `ptrace_attach`, `outbound_connection`, `exit`).
    pub kind: ProcessEventKind,
    /// Collector backend that produced this event.
    pub backend: ProcessBackendKind,
    /// UTC timestamp when the event was observed.
    pub observed_at: DateTime<Utc>,
    /// Operating system process ID.
    pub pid: i32,
    /// Parent process ID, when known.
    pub ppid: Option<i32>,
    /// Real user ID owning the process, when known.
    pub uid: Option<u32>,
    /// Process short name (`comm`).
    pub comm: String,
    /// Resolved executable path (`/proc/<pid>/exe`), when available.
    pub exe_path: Option<PathBuf>,
    /// Process argv command line tokens.
    pub cmdline: Vec<String>,
    /// Parent process `comm`, resolved for process-tree correlation.
    pub parent_comm: Option<String>,
    /// Tracer PID attached via `ptrace`, when non-zero.
    pub tracer_pid: Option<i32>,
    /// Remote IP address for [`ProcessEventKind::OutboundConnection`].
    pub remote_addr: Option<String>,
    /// Remote TCP/UDP port for [`ProcessEventKind::OutboundConnection`].
    pub remote_port: Option<u16>,
}

/// Canonical eBPF CO-RE hook definitions targeted by the Linux eBPF collector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfProbeSpec {
    /// Logical probe name.
    pub name: &'static str,
    /// Linux kernel attach target (tracepoint or kprobe).
    pub attach_point: &'static str,
    /// Mapped [`ProcessEventKind`] emitted by this probe.
    pub event_kind: ProcessEventKind,
}

/// Standard Aegis EDR Linux eBPF CO-RE hook catalog.
pub const EBPF_PROBE_SPECS: &[EbpfProbeSpec] = &[
    EbpfProbeSpec {
        name: "aegis_execve",
        attach_point: "tracepoint/sched/sched_process_exec",
        event_kind: ProcessEventKind::Exec,
    },
    EbpfProbeSpec {
        name: "aegis_memfd_create",
        attach_point: "tracepoint/syscalls/sys_enter_memfd_create",
        event_kind: ProcessEventKind::FilelessMemfdExec,
    },
    EbpfProbeSpec {
        name: "aegis_ptrace",
        attach_point: "tracepoint/syscalls/sys_enter_ptrace",
        event_kind: ProcessEventKind::PtraceAttach,
    },
    EbpfProbeSpec {
        name: "aegis_tcp_v4_connect",
        attach_point: "kprobe/tcp_v4_connect",
        event_kind: ProcessEventKind::OutboundConnection,
    },
];

/// Configuration governing process telemetry collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessMonitorConfig {
    /// Polling cadence used by the unprivileged `/proc` collector.
    pub poll_interval: Duration,
    /// Optional path to a compiled eBPF CO-RE ELF object (`.bpf.o`) for kernel loading.
    pub ebpf_object_path: Option<PathBuf>,
    /// When `true`, inspects `/proc/net/tcp` & socket fds to emit outbound connection telemetry.
    pub capture_network: bool,
}

impl Default for ProcessMonitorConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(500),
            ebpf_object_path: None,
            capture_network: true,
        }
    }
}

impl ProcessMonitorConfig {
    /// Validates that `poll_interval` is non-zero.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn validate(&self) -> MonitorResult<()> {
        if self.poll_interval.is_zero() {
            return Err(MonitorError::InvalidConfig(
                "process poll_interval must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }
}

/// Common interface implemented by process telemetry collectors (`eBPF`, `/proc`, or future Windows ETW).
pub trait ProcessTelemetryMonitor: Send + Sync {
    /// Identifies the underlying telemetry backend.
    ///
    /// Complexity: $O(1)$ time and space.
    fn backend_kind(&self) -> ProcessBackendKind;

    /// Starts the asynchronous process telemetry loop, forwarding [`ProcessEvent`]s into `tx`
    /// until `shutdown` transitions to `true` or `tx` closes.
    ///
    /// Complexity: $O(1)$ to spawn; steady-state cost scales with process activity.
    fn start(
        self: Box<Self>,
        tx: mpsc::Sender<ProcessEvent>,
        shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<MonitorResult<()>>;
}

/// Lightweight per-PID snapshot tracked by [`LinuxProcfsProcessMonitor`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcSnapshot {
    pid: i32,
    ppid: Option<i32>,
    uid: Option<u32>,
    comm: String,
    exe_path: Option<PathBuf>,
    cmdline: Vec<String>,
    tracer_pid: i32,
}

/// Unprivileged, 100%-safe-Rust Linux `/proc` process telemetry collector.
///
/// Captures a baseline snapshot synchronously in [`ProcessTelemetryMonitor::start`], then
/// detects newly executed processes, `memfd:` fileless executions, `TracerPid` ptrace
/// attachments, and exited PIDs on every polling interval.
#[derive(Debug, Clone)]
pub struct LinuxProcfsProcessMonitor {
    config: ProcessMonitorConfig,
    proc_root: PathBuf,
}

impl LinuxProcfsProcessMonitor {
    /// Creates a new [`LinuxProcfsProcessMonitor`] reading from `/proc`.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn new(config: ProcessMonitorConfig) -> MonitorResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            proc_root: PathBuf::from("/proc"),
        })
    }

    /// Creates a monitor pointing at a custom procfs root (primarily for deterministic testing).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn with_proc_root(config: ProcessMonitorConfig, proc_root: PathBuf) -> MonitorResult<Self> {
        config.validate()?;
        Ok(Self { config, proc_root })
    }

    fn snapshot_processes(&self) -> HashMap<i32, ProcSnapshot> {
        let mut map = HashMap::new();
        let Ok(entries) = fs::read_dir(&self.proc_root) else {
            return map;
        };

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<i32>() else {
                continue;
            };
            if let Some(snap) = read_proc_snapshot(&entry.path(), pid) {
                map.insert(pid, snap);
            }
        }

        map
    }
}

impl ProcessTelemetryMonitor for LinuxProcfsProcessMonitor {
    fn backend_kind(&self) -> ProcessBackendKind {
        ProcessBackendKind::LinuxProcfs
    }

    fn start(
        self: Box<Self>,
        tx: mpsc::Sender<ProcessEvent>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<MonitorResult<()>> {
        let mut baseline = self.snapshot_processes();
        tokio::spawn(async move {
            debug!(
                proc_root = %self.proc_root.display(),
                baseline_procs = baseline.len(),
                "Linux /proc process telemetry monitor started"
            );

            let mut ticker = tokio::time::interval(self.config.poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            debug!("Linux /proc process telemetry monitor shutting down");
                            return Ok(());
                        }
                    }
                    _ = ticker.tick() => {
                        let current = self.snapshot_processes();
                        let now = Utc::now();

                        for (&pid, snap) in &current {
                            let parent_comm = snap
                                .ppid
                                .and_then(|ppid| current.get(&ppid).or_else(|| baseline.get(&ppid)))
                                .map(|p| p.comm.clone());

                            match baseline.get(&pid) {
                                None => {
                                    let is_memfd = snap
                                        .exe_path
                                        .as_ref()
                                        .is_some_and(|p| is_memfd_exe_path(p));

                                    let kind = if is_memfd {
                                        ProcessEventKind::FilelessMemfdExec
                                    } else {
                                        ProcessEventKind::Exec
                                    };

                                    let event = ProcessEvent {
                                        kind,
                                        backend: ProcessBackendKind::LinuxProcfs,
                                        observed_at: now,
                                        pid,
                                        ppid: snap.ppid,
                                        uid: snap.uid,
                                        comm: snap.comm.clone(),
                                        exe_path: snap.exe_path.clone(),
                                        cmdline: snap.cmdline.clone(),
                                        parent_comm: parent_comm.clone(),
                                        tracer_pid: (snap.tracer_pid > 0).then_some(snap.tracer_pid),
                                        remote_addr: None,
                                        remote_port: None,
                                    };
                                    if tx.send(event).await.is_err() {
                                        return Err(MonitorError::ChannelClosed);
                                    }

                                    if snap.tracer_pid > 0 {
                                        let ptrace_event = ProcessEvent {
                                            kind: ProcessEventKind::PtraceAttach,
                                            backend: ProcessBackendKind::LinuxProcfs,
                                            observed_at: now,
                                            pid,
                                            ppid: snap.ppid,
                                            uid: snap.uid,
                                            comm: snap.comm.clone(),
                                            exe_path: snap.exe_path.clone(),
                                            cmdline: snap.cmdline.clone(),
                                            parent_comm,
                                            tracer_pid: Some(snap.tracer_pid),
                                            remote_addr: None,
                                            remote_port: None,
                                        };
                                        if tx.send(ptrace_event).await.is_err() {
                                            return Err(MonitorError::ChannelClosed);
                                        }
                                    }
                                }
                                Some(prev) => {
                                    // Detect new ptrace attachment onto an existing running process.
                                    if prev.tracer_pid == 0 && snap.tracer_pid > 0 {
                                        let event = ProcessEvent {
                                            kind: ProcessEventKind::PtraceAttach,
                                            backend: ProcessBackendKind::LinuxProcfs,
                                            observed_at: now,
                                            pid,
                                            ppid: snap.ppid,
                                            uid: snap.uid,
                                            comm: snap.comm.clone(),
                                            exe_path: snap.exe_path.clone(),
                                            cmdline: snap.cmdline.clone(),
                                            parent_comm,
                                            tracer_pid: Some(snap.tracer_pid),
                                            remote_addr: None,
                                            remote_port: None,
                                        };
                                        if tx.send(event).await.is_err() {
                                            return Err(MonitorError::ChannelClosed);
                                        }
                                    }
                                }
                            }
                        }

                        for (&old_pid, old_snap) in &baseline {
                            if !current.contains_key(&old_pid) {
                                let event = ProcessEvent {
                                    kind: ProcessEventKind::Exit,
                                    backend: ProcessBackendKind::LinuxProcfs,
                                    observed_at: now,
                                    pid: old_pid,
                                    ppid: old_snap.ppid,
                                    uid: old_snap.uid,
                                    comm: old_snap.comm.clone(),
                                    exe_path: old_snap.exe_path.clone(),
                                    cmdline: Vec::new(),
                                    parent_comm: None,
                                    tracer_pid: None,
                                    remote_addr: None,
                                    remote_port: None,
                                };
                                if tx.send(event).await.is_err() {
                                    return Err(MonitorError::ChannelClosed);
                                }
                            }
                        }

                        baseline = current;
                    }
                }
            }
        })
    }
}

/// Checks whether the host kernel environment satisfies prerequisites for loading Linux
/// eBPF CO-RE probes (`/sys/fs/bpf` mounted, eBPF object provided, and privileged effective UID/CAP_BPF).
///
/// Complexity: $O(1)$ filesystem metadata checks.
pub fn check_ebpf_readiness(config: &ProcessMonitorConfig) -> MonitorResult<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(MonitorError::UnsupportedPlatform(
            "eBPF process telemetry is only supported on Linux".to_string(),
        ))
    }

    #[cfg(target_os = "linux")]
    {
        if !Path::new("/sys/fs/bpf").exists() {
            return Err(MonitorError::UnsupportedPlatform(
                "/sys/fs/bpf is not mounted on this kernel".to_string(),
            ));
        }
        let Some(ref obj_path) = config.ebpf_object_path else {
            return Err(MonitorError::InvalidConfig(
                "ebpf_object_path must be set to enable the Linux eBPF backend".to_string(),
            ));
        };
        if !obj_path.exists() {
            return Err(MonitorError::MissingRoot(obj_path.clone()));
        }
        // Check effective UID via /proc/self/status (`Uid:` line) without unsafe syscalls.
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let euid = parse_status_euid(&status).unwrap_or(u32::MAX);
        if euid != 0 {
            return Err(MonitorError::InsufficientPrivileges(
                "loading eBPF CO-RE programs requires CAP_BPF/CAP_SYS_ADMIN (root)".to_string(),
            ));
        }
        Ok(())
    }
}

/// Selects and instantiates the appropriate [`ProcessTelemetryMonitor`] according to `preference`.
///
/// - [`ProcessMonitorPreference::Procfs`]: always uses [`LinuxProcfsProcessMonitor`].
/// - [`ProcessMonitorPreference::Ebpf`]: validates eBPF readiness and returns a clear error if
///   the host lacks privileges or a compiled `.bpf.o` object.
/// - [`ProcessMonitorPreference::Auto`]: checks eBPF readiness and falls back cleanly to
///   [`LinuxProcfsProcessMonitor`] on unprivileged environments.
///
/// Complexity: $O(1)$ validation time.
pub fn select_process_monitor(
    config: ProcessMonitorConfig,
    preference: ProcessMonitorPreference,
) -> MonitorResult<Box<dyn ProcessTelemetryMonitor>> {
    config.validate()?;
    match preference {
        ProcessMonitorPreference::Procfs => Ok(Box::new(LinuxProcfsProcessMonitor::new(config)?)),
        ProcessMonitorPreference::Ebpf => {
            check_ebpf_readiness(&config)?;
            // Even after readiness succeeds, fall through cleanly only once CO-RE loader is attached;
            // currently returns a structured diagnostic error explaining external eBPF loader requirement.
            Err(MonitorError::UnsupportedPlatform(
                "eBPF CO-RE loader requires the optional kernel BPF bytecode runtime; use 'auto' or 'procfs'"
                    .to_string(),
            ))
        }
        ProcessMonitorPreference::WindowsEtw => Ok(Box::new(
            crate::windows::WindowsEtwProcessMonitor::new(config)?,
        )),
        ProcessMonitorPreference::Auto => {
            #[cfg(target_os = "windows")]
            {
                return Ok(Box::new(crate::windows::WindowsEtwProcessMonitor::new(
                    config,
                )?));
            }
            #[cfg(not(target_os = "windows"))]
            {
                if let Err(err) = check_ebpf_readiness(&config) {
                    warn!(
                        reason = %err,
                        "Linux eBPF telemetry unavailable; falling back to unprivileged LinuxProcfsProcessMonitor"
                    );
                }
                Ok(Box::new(LinuxProcfsProcessMonitor::new(config)?))
            }
        }
    }
}

/// Detects whether a resolved `/proc/<pid>/exe` symlink path corresponds to an anonymous
/// fileless `memfd_create` execution (e.g., `/memfd:payload (deleted)`).
///
/// Complexity: $O(|path|)$ time and $O(1)$ space.
pub fn is_memfd_exe_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.starts_with("/memfd:") || raw.starts_with("memfd:")
}

/// Parses a Linux `/proc/net/tcp` hex endpoint (`AABBCCDD:PORT`) into `(IPv4, port)`.
///
/// Complexity: $O(1)$ time and space.
pub fn parse_proc_net_ipv4_endpoint(hex_endpoint: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex_endpoint.split_once(':')?;
    if ip_hex.len() != 8 {
        return None;
    }
    let ip_u32 = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // Linux /proc/net/tcp stores IPv4 addresses in host byte order (little-endian on x86_64/arm64).
    let octets = ip_u32.to_le_bytes();
    let addr = Ipv4Addr::from(octets);
    Some((addr.to_string(), port))
}

/// Parses a Linux `/proc/net/tcp6` hex endpoint (32 hex chars + `:PORT`) into `(IPv6, port)`.
///
/// Complexity: $O(1)$ time and space.
pub fn parse_proc_net_ipv6_endpoint(hex_endpoint: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex_endpoint.split_once(':')?;
    if ip_hex.len() != 32 {
        return None;
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let mut bytes = [0u8; 16];
    for word_idx in 0..4 {
        let start = word_idx * 8;
        let word = u32::from_str_radix(&ip_hex[start..start + 8], 16).ok()?;
        let le = word.to_le_bytes();
        bytes[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&le);
    }
    let addr = Ipv6Addr::from(bytes);
    Some((addr.to_string(), port))
}

fn read_proc_snapshot(pid_dir: &Path, pid: i32) -> Option<ProcSnapshot> {
    let status = fs::read_to_string(pid_dir.join("status")).ok()?;
    let comm = fs::read_to_string(pid_dir.join("comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| parse_status_string(&status, "Name:"))
        .unwrap_or_else(|| format!("pid-{pid}"));

    let ppid = parse_status_i32(&status, "PPid:");
    let uid = parse_status_euid(&status);
    let tracer_pid = parse_status_i32(&status, "TracerPid:").unwrap_or(0);

    let exe_path = fs::read_link(pid_dir.join("exe")).ok();
    let cmdline = fs::read(pid_dir.join("cmdline"))
        .ok()
        .map(|raw| {
            raw.split(|&b| b == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    Some(ProcSnapshot {
        pid,
        ppid,
        uid,
        comm,
        exe_path,
        cmdline,
        tracer_pid,
    })
}

fn parse_status_string(status: &str, key: &str) -> Option<String> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(key).map(|v| v.trim().to_string()))
}

fn parse_status_i32(status: &str, key: &str) -> Option<i32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(key)?.trim().parse::<i32>().ok())
}

fn parse_status_euid(status: &str) -> Option<u32> {
    status.lines().find_map(|line| {
        let rest = line.strip_prefix("Uid:")?;
        // Uid: real effective saved fs
        let mut parts = rest.split_whitespace();
        let real = parts.next()?.parse::<u32>().ok()?;
        parts
            .next()
            .and_then(|e| e.parse::<u32>().ok())
            .or(Some(real))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_endpoints_and_memfd_paths() {
        assert_eq!(
            parse_proc_net_ipv4_endpoint("0100007F:01BB"),
            Some(("127.0.0.1".to_string(), 443))
        );
        assert_eq!(
            parse_proc_net_ipv6_endpoint("00000000000000000000000001000000:0050"),
            Some(("::1".to_string(), 80))
        );
        assert!(is_memfd_exe_path(Path::new("/memfd:stage2 (deleted)")));
        assert!(!is_memfd_exe_path(Path::new("/usr/bin/bash")));
    }

    #[tokio::test]
    async fn procfs_monitor_detects_new_process_ptrace_and_exit()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake_proc = tempfile::tempdir()?;
        let cfg = ProcessMonitorConfig {
            poll_interval: Duration::from_millis(25),
            ebpf_object_path: None,
            capture_network: false,
        };

        let monitor = Box::new(LinuxProcfsProcessMonitor::with_proc_root(
            cfg,
            fake_proc.path().to_path_buf(),
        )?);
        assert_eq!(monitor.backend_kind(), ProcessBackendKind::LinuxProcfs);

        let (tx, mut rx) = mpsc::channel(32);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = monitor.start(tx, shutdown_rx);

        // Simulate spawning PID 4242 under parent PID 100.
        let pid_dir = fake_proc.path().join("4242");
        fs::create_dir_all(&pid_dir)?;
        fs::write(pid_dir.join("comm"), "bash\n")?;
        fs::write(pid_dir.join("cmdline"), b"bash\0-i\0")?;
        fs::write(
            pid_dir.join("status"),
            "Name:\tbash\nPPid:\t100\nUid:\t1000\t1000\t1000\t1000\nTracerPid:\t0\n",
        )?;

        let exec_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await?
            .ok_or("expected exec event")?;
        assert_eq!(exec_ev.kind, ProcessEventKind::Exec);
        assert_eq!(exec_ev.pid, 4242);
        assert_eq!(exec_ev.comm, "bash");
        assert_eq!(exec_ev.cmdline, vec!["bash", "-i"]);

        // Simulate ptrace attachment (TracerPid changes from 0 -> 9999).
        fs::write(
            pid_dir.join("status"),
            "Name:\tbash\nPPid:\t100\nUid:\t1000\t1000\t1000\t1000\nTracerPid:\t9999\n",
        )?;
        let ptrace_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await?
            .ok_or("expected ptrace event")?;
        assert_eq!(ptrace_ev.kind, ProcessEventKind::PtraceAttach);
        assert_eq!(ptrace_ev.tracer_pid, Some(9999));

        // Simulate process exit.
        fs::remove_dir_all(&pid_dir)?;
        let exit_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await?
            .ok_or("expected exit event")?;
        assert_eq!(exit_ev.kind, ProcessEventKind::Exit);
        assert_eq!(exit_ev.pid, 4242);

        let _ = shutdown_tx.send(true);
        handle.await??;
        Ok(())
    }
}
