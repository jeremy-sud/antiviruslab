//! SIEM export formatters (Elastic Common Schema 8.11 & Syslog RFC 5424) and optional
//! local Prometheus `/metrics` HTTP exposition server.
//!
//! Zero external HTTP framework dependencies: the loopback Prometheus endpoint runs on
//! safe `tokio::net::TcpListener` with bounded request reads and graceful shutdown.

use std::fs::OpenOptions;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use av_core::{CacheStats, ScanReport, Verdict, VerdictCache};
use av_quarantine::EdrAlertRecord;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Elastic Common Schema version emitted by all ECS JSON formatters.
pub const ECS_VERSION: &str = "8.11.0";

/// Syslog `local4` facility (`20 * 8 = 160`) used for security/EDR alerts per RFC 5424.
const SYSLOG_FACILITY_LOCAL4: u8 = 20;

/// Formats a behavioral [`EdrAlertRecord`] into Elastic Common Schema (`ECS 8.11.0`) JSON.
///
/// Complexity: $O(|cmdline|)$ serialization time.
pub fn format_edr_alert_ecs(alert: &EdrAlertRecord) -> Value {
    json!({
        "@timestamp": alert.observed_at,
        "ecs": { "version": ECS_VERSION },
        "agent": {
            "name": "aegis-edr",
            "type": "aegis-edr",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "event": {
            "id": alert.id,
            "kind": "alert",
            "category": ["process", "intrusion_detection"],
            "type": ["info"],
            "severity": severity_to_numeric(&alert.severity),
            "risk_score": alert.score,
        },
        "rule": {
            "id": alert.rule_id,
            "name": alert.title,
        },
        "process": {
            "pid": alert.pid,
            "name": alert.comm,
            "executable": alert.exe_path,
            "args": alert.cmdline,
            "parent": {
                "pid": alert.ppid,
                "name": alert.parent_comm,
            },
        },
        "destination": {
            "ip": alert.remote_addr,
            "port": alert.remote_port,
        },
        "file": {
            "path": alert.related_file,
        },
        "message": alert.title,
    })
}

/// Formats an `av-core` [`ScanReport`] into Elastic Common Schema (`ECS 8.11.0`) JSON.
///
/// Complexity: $O(|indicators|)$ serialization time.
pub fn format_scan_report_ecs(report: &ScanReport) -> Value {
    let kind = if report.verdict == Verdict::Clean {
        "event"
    } else {
        "alert"
    };
    let sev_label = match report.verdict {
        Verdict::Malicious => "critical",
        Verdict::Suspicious => "medium",
        Verdict::Clean => "low",
    };

    json!({
        "@timestamp": chrono::Utc::now().to_rfc3339(),
        "ecs": { "version": ECS_VERSION },
        "agent": {
            "name": "aegis-edr",
            "type": "aegis-edr",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "event": {
            "kind": kind,
            "category": ["malware", "file"],
            "severity": severity_to_numeric(sev_label),
            "risk_score": report.score,
            "duration": report.duration_ms.saturating_mul(1_000_000),
        },
        "file": {
            "path": report.target,
            "size": report.metrics.size_bytes,
            "hash": {
                "sha256": report.metrics.sha256,
            },
        },
        "threat": {
            "indicator": {
                "name": report.primary_threat_name(),
            }
        },
        "labels": {
            "verdict": report.verdict.to_string(),
            "blake3": report.metrics.blake3,
        }
    })
}

/// Formats a behavioral [`EdrAlertRecord`] into an RFC 5424 Syslog wire message.
///
/// Complexity: $O(|title| + |rule\_id|)$ time and space.
pub fn format_edr_alert_rfc5424(alert: &EdrAlertRecord, hostname: &str) -> String {
    let sev_code = match alert.severity.to_ascii_lowercase().as_str() {
        "critical" => 2u8, // Critical
        "high" => 3u8,     // Error
        "medium" => 4u8,   // Warning
        _ => 6u8,          // Informational
    };
    let pri = SYSLOG_FACILITY_LOCAL4
        .saturating_mul(8)
        .saturating_add(sev_code);
    let safe_host = sanitize_syslog_token(hostname, "localhost");
    let safe_msgid = sanitize_syslog_token(&alert.rule_id, "AEGIS");
    let safe_comm = sanitize_sd_value(&alert.comm);
    let safe_msg = alert.title.replace(['\r', '\n'], " ");

    format!(
        "<{pri}>1 {} {safe_host} aegis-edr {} {safe_msgid} [aegis@32473 alert_id=\"{}\" severity=\"{}\" score=\"{}\" comm=\"{safe_comm}\"] {safe_msg}",
        alert.observed_at,
        alert.pid,
        sanitize_sd_value(&alert.id),
        sanitize_sd_value(&alert.severity),
        alert.score
    )
}

/// Optional SIEM sink writing ECS NDJSON lines to disk and/or forwarding RFC 5424 Syslog over UDP.
#[derive(Debug, Clone)]
pub struct SiemSink {
    ecs_log_path: Option<PathBuf>,
    syslog_udp_addr: Option<String>,
    hostname: String,
}

impl SiemSink {
    /// Creates a new [`SiemSink`] with optional ECS file and UDP RFC 5424 syslog destinations.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn new(ecs_log_path: Option<PathBuf>, syslog_udp_addr: Option<String>) -> Self {
        let hostname = std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "aegis-host".to_string());
        Self {
            ecs_log_path,
            syslog_udp_addr,
            hostname,
        }
    }

    /// Exports an [`EdrAlertRecord`] to all configured SIEM outputs without failing the caller.
    ///
    /// Complexity: $O(|alert|)$ serialization + non-fatal I/O.
    pub fn emit_edr_alert(&self, alert: &EdrAlertRecord) {
        if let Some(ref path) = self.ecs_log_path {
            let ecs = format_edr_alert_ecs(alert);
            append_ndjson(path, &ecs);
        }
        if let Some(ref target) = self.syslog_udp_addr {
            let msg = format_edr_alert_rfc5424(alert, &self.hostname);
            send_syslog_udp(target, msg.as_bytes());
        }
    }

    /// Exports a non-clean [`ScanReport`] in ECS JSON format when an ECS log path is configured.
    ///
    /// Complexity: $O(|report|)$ serialization + non-fatal I/O.
    pub fn emit_scan_report(&self, report: &ScanReport) {
        if let Some(ref path) = self.ecs_log_path {
            let ecs = format_scan_report_ecs(report);
            append_ndjson(path, &ecs);
        }
    }
}

/// Lock-free atomic operational telemetry counters exported via Prometheus `/metrics`.
#[derive(Debug, Default)]
pub struct DaemonMetrics {
    /// Total files scanned by the daemon.
    pub scans_total: AtomicU64,
    /// Total files classified as `clean`.
    pub scans_clean_total: AtomicU64,
    /// Total files classified as `suspicious`.
    pub scans_suspicious_total: AtomicU64,
    /// Total files classified as `malicious`.
    pub scans_malicious_total: AtomicU64,
    /// Total malicious files isolated into encrypted quarantine.
    pub quarantined_total: AtomicU64,
    /// Total process telemetry events ingested.
    pub process_events_total: AtomicU64,
    /// Total behavioral EDR alerts emitted by the correlation engine.
    pub edr_alerts_total: AtomicU64,
}

impl DaemonMetrics {
    /// Increments the total and per-verdict atomic scan counters.
    ///
    /// Complexity: $O(1)$ lock-free atomic increments.
    pub fn record_scan(&self, verdict: Verdict) {
        self.scans_total.fetch_add(1, Ordering::Relaxed);
        match verdict {
            Verdict::Clean => {
                self.scans_clean_total.fetch_add(1, Ordering::Relaxed);
            }
            Verdict::Suspicious => {
                self.scans_suspicious_total.fetch_add(1, Ordering::Relaxed);
            }
            Verdict::Malicious => {
                self.scans_malicious_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Renders all daemon metrics and [`CacheStats`] in Prometheus text exposition format 0.0.4.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn render_prometheus(&self, cache: CacheStats, rules_loaded: usize) -> String {
        format!(
            concat!(
                "# HELP aegis_scans_total Total files scanned by verdict.\n",
                "# TYPE aegis_scans_total counter\n",
                "aegis_scans_total{{verdict=\"clean\"}} {}\n",
                "aegis_scans_total{{verdict=\"suspicious\"}} {}\n",
                "aegis_scans_total{{verdict=\"malicious\"}} {}\n",
                "# HELP aegis_quarantined_total Total malicious files isolated into encrypted quarantine.\n",
                "# TYPE aegis_quarantined_total counter\n",
                "aegis_quarantined_total {}\n",
                "# HELP aegis_process_events_total Total Linux process telemetry events observed.\n",
                "# TYPE aegis_process_events_total counter\n",
                "aegis_process_events_total {}\n",
                "# HELP aegis_edr_alerts_total Total behavioral EDR correlation alerts emitted.\n",
                "# TYPE aegis_edr_alerts_total counter\n",
                "aegis_edr_alerts_total {}\n",
                "# HELP aegis_verdict_cache_entries Current entries stored in the LRU verdict cache.\n",
                "# TYPE aegis_verdict_cache_entries gauge\n",
                "aegis_verdict_cache_entries {}\n",
                "# HELP aegis_verdict_cache_hits_total Cumulative LRU verdict cache hits.\n",
                "# TYPE aegis_verdict_cache_hits_total counter\n",
                "aegis_verdict_cache_hits_total {}\n",
                "# HELP aegis_verdict_cache_misses_total Cumulative LRU verdict cache misses.\n",
                "# TYPE aegis_verdict_cache_misses_total counter\n",
                "aegis_verdict_cache_misses_total {}\n",
                "# HELP aegis_yara_rules_loaded Number of compiled YARA-X rules currently active.\n",
                "# TYPE aegis_yara_rules_loaded gauge\n",
                "aegis_yara_rules_loaded {}\n"
            ),
            self.scans_clean_total.load(Ordering::Relaxed),
            self.scans_suspicious_total.load(Ordering::Relaxed),
            self.scans_malicious_total.load(Ordering::Relaxed),
            self.quarantined_total.load(Ordering::Relaxed),
            self.process_events_total.load(Ordering::Relaxed),
            self.edr_alerts_total.load(Ordering::Relaxed),
            cache.entries,
            cache.hits,
            cache.misses,
            rules_loaded,
        )
    }
}

/// Spawns a lightweight local HTTP/1.1 Prometheus metrics endpoint bound to `bind_addr`
/// serving `GET /metrics` and `GET /healthz`, stopping cleanly when `shutdown` signals `true`.
///
/// Returns the bound local [`SocketAddr`] (supporting port `0` ephemeral allocation in tests)
/// together with the background task [`JoinHandle`].
///
/// Complexity: $O(1)$ per request.
pub async fn spawn_metrics_server(
    bind_addr: SocketAddr,
    metrics: Arc<DaemonMetrics>,
    cache: Arc<VerdictCache>,
    rules_loaded: Arc<AtomicUsize>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    info!(addr = %local_addr, "Prometheus /metrics HTTP server listening");

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        debug!("Prometheus /metrics server shutting down");
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((mut stream, _peer)) = accept_res else {
                        continue;
                    };
                    let metrics_ref = Arc::clone(&metrics);
                    let cache_ref = Arc::clone(&cache);
                    let rules_ref = Arc::clone(&rules_loaded);

                    tokio::spawn(async move {
                        let mut req_buf = [0u8; 1024];
                        let n = match stream.read(&mut req_buf).await {
                            Ok(n) if n > 0 => n,
                            _ => return,
                        };
                        let req_line = std::str::from_utf8(&req_buf[..n])
                            .ok()
                            .and_then(|s| s.lines().next())
                            .unwrap_or("");

                        let response = if req_line.starts_with("GET /metrics") {
                            let body = metrics_ref.render_prometheus(
                                cache_ref.stats(),
                                rules_ref.load(Ordering::Relaxed),
                            );
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        } else if req_line.starts_with("GET /healthz") {
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"
                                .to_string()
                        } else {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
                                .to_string()
                        };

                        let _ = stream.write_all(response.as_bytes()).await;
                    });
                }
            }
        }
    });

    Ok((local_addr, handle))
}

fn severity_to_numeric(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => 90,
        "high" => 70,
        "medium" => 50,
        _ => 20,
    }
}

fn sanitize_syslog_token(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic() && !c.is_whitespace())
        .take(48)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn sanitize_sd_value(raw: &str) -> String {
    raw.replace(['"', '\\', ']', '\r', '\n'], "_")
}

fn append_ndjson(path: &PathBuf, value: &Value) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(line) = serde_json::to_string(value) else {
        return;
    };
    match OpenOptions::new().create(true).append(true).open(path) {
        Ok(mut file) => {
            if let Err(err) = writeln!(file, "{line}") {
                warn!(path = %path.display(), error = %err, "failed writing SIEM ECS event");
            }
        }
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed opening SIEM ECS log file");
        }
    }
}

fn send_syslog_udp(target: &str, payload: &[u8]) {
    match UdpSocket::bind("0.0.0.0:0") {
        Ok(sock) => {
            if let Err(err) = sock.send_to(payload, target) {
                warn!(target = %target, error = %err, "failed sending RFC 5424 syslog UDP packet");
            }
        }
        Err(err) => {
            warn!(error = %err, "failed binding ephemeral UDP socket for syslog");
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpStream;

    use super::*;

    fn sample_alert() -> EdrAlertRecord {
        EdrAlertRecord {
            id: "11111111-2222-3333-4444-555555555555".to_string(),
            rule_id: "EDR_WEBSERVER_SHELL_SPAWN".to_string(),
            title: "Server process 'nginx' spawned shell 'bash'".to_string(),
            severity: "critical".to_string(),
            score: 90,
            pid: 4321,
            ppid: Some(1234),
            comm: "bash".to_string(),
            parent_comm: Some("nginx".to_string()),
            exe_path: Some("/usr/bin/bash".to_string()),
            cmdline: vec!["bash".to_string(), "-i".to_string()],
            remote_addr: Some("198.51.100.7".to_string()),
            remote_port: Some(4444),
            related_file: None,
            observed_at: "2026-12-30T18:50:00Z".to_string(),
        }
    }

    #[test]
    fn formats_valid_ecs_and_rfc5424_syslog() {
        let alert = sample_alert();
        let ecs = format_edr_alert_ecs(&alert);
        assert_eq!(ecs["ecs"]["version"], ECS_VERSION);
        assert_eq!(ecs["event"]["kind"], "alert");
        assert_eq!(ecs["rule"]["id"], "EDR_WEBSERVER_SHELL_SPAWN");
        assert_eq!(ecs["process"]["pid"], 4321);
        assert_eq!(ecs["destination"]["port"], 4444);

        let syslog = format_edr_alert_rfc5424(&alert, "prod-web-01");
        assert!(syslog.starts_with(
            "<162>1 2026-12-30T18:50:00Z prod-web-01 aegis-edr 4321 EDR_WEBSERVER_SHELL_SPAWN"
        ));
        assert!(syslog.contains("severity=\"critical\""));
    }

    #[tokio::test]
    async fn prometheus_metrics_endpoint_serves_valid_exposition()
    -> Result<(), Box<dyn std::error::Error>> {
        let metrics = Arc::new(DaemonMetrics::default());
        metrics
            .scans_malicious_total
            .fetch_add(3, Ordering::Relaxed);
        metrics.edr_alerts_total.fetch_add(2, Ordering::Relaxed);
        let cache = Arc::new(VerdictCache::new(64));
        let rules_loaded = Arc::new(AtomicUsize::new(5));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let bind_addr: SocketAddr = "127.0.0.1:0".parse()?;
        let (addr, handle) =
            spawn_metrics_server(bind_addr, metrics, cache, rules_loaded, shutdown_rx).await?;

        let mut conn = TcpStream::connect(addr).await?;
        conn.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut resp = String::new();
        conn.read_to_string(&mut resp).await?;

        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("aegis_scans_total{verdict=\"malicious\"} 3"));
        assert!(resp.contains("aegis_edr_alerts_total 2"));
        assert!(resp.contains("aegis_yara_rules_loaded 5"));

        let _ = shutdown_tx.send(true);
        handle.await?;
        Ok(())
    }
}
