//! REST API router and embedded frontend asset handlers for `av-ui`.
//!
//! All mutating endpoints (`POST`, `DELETE`) require the per-session 256-bit
//! `X-Aegis-Token` header verified in constant time against [`UiState::session_token`]
//! to defeat CSRF and DNS-rebinding attacks from untrusted browser tabs.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use av_core::{DiagnosticCheck, SelfTestReport, Verdict, run_core_self_checks};
use av_quarantine::validate_reputation_fields;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::desktop::apply_session_autostart;
use crate::http::{HttpRequest, HttpResponse, constant_time_eq};
use crate::modes::{PreferencesPatch, detect_power_status};
use crate::protection::discover_default_watch_dirs;
use crate::scheduler::ScheduleFrequency;
use crate::state::UiState;
use crate::updater::{apply_local_signed_update, apply_remote_signed_update};

const INDEX_HTML: &str = include_str!("../assets/index.html");
const STYLES_CSS: &str = include_str!("../assets/styles.css");
const APP_JS: &str = include_str!("../assets/app.js");

#[derive(Debug, Deserialize)]
struct ScanRequest {
    target: String,
    #[serde(default)]
    auto_quarantine: bool,
}

#[derive(Debug, Deserialize)]
struct QuarantineFileRequest {
    path: String,
    threat_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RestoreRequest {
    destination: Option<String>,
    #[serde(default)]
    force: bool,
}

#[derive(Debug, Deserialize)]
struct HashUpsertRequest {
    hash_hex: String,
    #[serde(default = "default_sha256")]
    algorithm: String,
    classification: String,
    #[serde(default)]
    label: String,
}

fn default_sha256() -> String {
    "sha256".to_string()
}

#[derive(Debug, Deserialize)]
struct SignerTrustRequest {
    thumbprint_sha256: String,
    publisher_name: String,
}

#[derive(Debug, Deserialize)]
struct ForensicExportRequest {
    output_path: String,
    #[serde(default = "default_export_limit")]
    limit: usize,
}

fn default_export_limit() -> usize {
    200
}

#[derive(Debug, Deserialize)]
struct ProtectionUpdateRequest {
    enabled: Option<bool>,
    auto_quarantine: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ProtectionFolderRequest {
    action: String,
    path: String,
}

#[derive(Debug, Deserialize)]
struct PauseProtectionRequest {
    #[serde(default = "default_pause_minutes")]
    minutes: u64,
}

fn default_pause_minutes() -> u64 {
    15
}

#[derive(Debug, Deserialize)]
struct ScheduleUpdateRequest {
    enabled: Option<bool>,
    frequency: Option<ScheduleFrequency>,
    hour_utc: Option<u8>,
}

#[derive(Debug, Deserialize)]
struct RulesSignedUpdateRequest {
    public_key_hex: String,
    bundle_path: Option<String>,
    feed_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CompactMaintenanceRequest {
    #[serde(default = "default_keep_telemetry")]
    keep_telemetry: usize,
    #[serde(default = "default_keep_alerts")]
    keep_alerts: usize,
    #[serde(default = "default_prune_archived")]
    prune_archived: bool,
}

fn default_keep_telemetry() -> usize {
    50
}

fn default_keep_alerts() -> usize {
    50
}

fn default_prune_archived() -> bool {
    true
}

#[derive(Debug, Serialize)]
struct QuarantinedScanItem {
    quarantine_id: String,
    original_path: String,
    threat_name: String,
    sha256: String,
}

/// Dispatches a parsed [`HttpRequest`] to static console assets or JSON API handlers.
///
/// Complexity: $O(1)$ routing dispatch; CPU-bound scanning/crypto executes on `spawn_blocking`.
pub async fn handle_request(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    // Static UI console routes (GET only).
    if req.method == "GET" {
        match req.path.as_str() {
            "/" | "/index.html" => {
                let rendered = INDEX_HTML.replace("__AEGIS_SESSION_TOKEN__", state.session_token());
                return HttpResponse::ok_html(rendered);
            }
            "/assets/styles.css" => {
                return HttpResponse::ok_asset("text/css; charset=utf-8", STYLES_CSS);
            }
            "/assets/app.js" => {
                return HttpResponse::ok_asset("application/javascript; charset=utf-8", APP_JS);
            }
            "/api/health" => {
                return HttpResponse::ok_json(&serde_json::json!({
                    "status": "ok",
                    "version": env!("CARGO_PKG_VERSION"),
                }));
            }
            _ => {}
        }
    }

    // Enforce anti-CSRF session token on every state-changing API call.
    let is_mutating = matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    if is_mutating {
        let provided = req.header("x-aegis-token").unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), state.session_token().as_bytes()) {
            return HttpResponse::error_json(
                403,
                "Forbidden",
                "missing or invalid X-Aegis-Token header",
            );
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/overview") => handle_overview(state).await,
        ("GET", "/api/preferences") => handle_preferences_get(state).await,
        ("POST", "/api/preferences") => handle_preferences_update(state, req).await,
        ("POST", "/api/protection") => handle_protection_update(state, req).await,
        ("POST", "/api/protection/pause") => handle_protection_pause(state, req).await,
        ("POST", "/api/protection/folders") => handle_protection_folder(state, req).await,
        ("POST", "/api/diagnostics/selftest") => handle_diagnostics_selftest(state).await,
        ("POST", "/api/scan") => handle_scan(state, req).await,
        ("POST", "/api/scan/quick") => handle_quick_scan(state).await,
        ("GET", "/api/schedule") => handle_schedule_get(state).await,
        ("POST", "/api/schedule") => handle_schedule_update(state, req).await,
        ("POST", "/api/schedule/run") => handle_schedule_run_now(state).await,
        ("POST", "/api/maintenance/compact") => handle_maintenance_compact(state, req).await,
        ("GET", "/api/rules") => handle_list_rules(state).await,
        ("POST", "/api/rules/reload") => handle_reload_rules(state).await,
        ("POST", "/api/rules/update") => handle_rules_signed_update(state, req).await,
        ("GET", "/api/quarantine") => handle_quarantine_list(state, req).await,
        ("POST", "/api/quarantine/file") => handle_quarantine_file(state, req).await,
        ("GET", "/api/hashes") => handle_hashes_list(state, req).await,
        ("POST", "/api/hashes") => handle_hashes_upsert(state, req).await,
        ("GET", "/api/signers") => handle_signers_list(state).await,
        ("POST", "/api/signers") => handle_signers_trust(state, req).await,
        ("GET", "/api/telemetry") => handle_telemetry_query(state, req).await,
        ("GET", "/api/alerts") => handle_alerts_query(state, req).await,
        ("POST", "/api/forensic/export") => handle_forensic_export(state, req).await,
        _ => handle_parameterized_routes(state, req).await,
    }
}

async fn handle_parameterized_routes(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    if let Some(rest) = req.path.strip_prefix("/api/quarantine/") {
        if req.method == "POST"
            && let Some(id) = rest.strip_suffix("/restore")
            && !id.is_empty()
            && !id.contains('/')
        {
            return handle_quarantine_restore(state, id.to_string(), req).await;
        }
        if req.method == "DELETE" && !rest.is_empty() && !rest.contains('/') {
            return handle_quarantine_delete(state, rest.to_string()).await;
        }
    }

    if req.method == "DELETE"
        && let Some(hash) = req.path.strip_prefix("/api/hashes/")
        && !hash.is_empty()
        && !hash.contains('/')
    {
        return handle_hashes_remove(state, hash.to_string()).await;
    }

    if req.method == "DELETE"
        && let Some(thumb) = req.path.strip_prefix("/api/signers/")
        && !thumb.is_empty()
        && !thumb.contains('/')
    {
        return handle_signers_remove(state, thumb.to_string()).await;
    }

    HttpResponse::error_json(404, "Not Found", "endpoint not found")
}

async fn handle_overview(state: Arc<UiState>) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let engine = state.engine_snapshot().map_err(|e| e.to_string())?;
        let quarantine = state.quarantine();
        let journal_mode = quarantine
            .store()
            .journal_mode()
            .map_err(|e| e.to_string())?;
        let active_quarantine = quarantine.list(false).map_err(|e| e.to_string())?.len();
        let total_quarantine = quarantine.list(true).map_err(|e| e.to_string())?.len();
        let allow_hashes = quarantine
            .store()
            .list_reputation(Some("allow"))
            .map_err(|e| e.to_string())?
            .len();
        let block_hashes = quarantine
            .store()
            .list_reputation(Some("block"))
            .map_err(|e| e.to_string())?
            .len();
        let trusted_signers = quarantine
            .store()
            .list_trusted_signers()
            .map_err(|e| e.to_string())?
            .len();
        let telemetry = quarantine
            .query_telemetry(200, None, None)
            .map_err(|e| e.to_string())?;
        let alerts = quarantine
            .query_edr_alerts(200, None, None)
            .map_err(|e| e.to_string())?;

        let mut clean_scans = 0usize;
        let mut suspicious_scans = 0usize;
        let mut malicious_scans = 0usize;
        for ev in &telemetry {
            match ev.verdict.as_str() {
                "clean" => clean_scans += 1,
                "suspicious" => suspicious_scans += 1,
                "malicious" => malicious_scans += 1,
                _ => {}
            }
        }

        let mut critical_alerts = 0usize;
        let mut high_alerts = 0usize;
        for al in &alerts {
            match al.severity.as_str() {
                "critical" => critical_alerts += 1,
                "high" => high_alerts += 1,
                _ => {}
            }
        }

        let _ = state.protection().check_auto_resume(&state);
        let cache_stats = state.cache().stats();
        let protection = state.protection().status().map_err(|e| e.to_string())?;
        let schedule = state.scheduler().status().map_err(|e| e.to_string())?;
        let preferences = state.preferences().get().map_err(|e| e.to_string())?;
        let power = detect_power_status();
        let resources = state.resource_metrics();

        Ok(serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "rules_dir": state.config().rules_dir.display().to_string(),
            "quarantine_dir": state.config().quarantine_dir.display().to_string(),
            "rules_loaded": engine.yara_rule_count(),
            "sqlite_journal_mode": journal_mode,
            "protection": protection,
            "schedule": schedule,
            "preferences": preferences,
            "power": power,
            "resources": resources,
            "quarantine": {
                "active": active_quarantine,
                "total": total_quarantine,
            },
            "reputation": {
                "allow": allow_hashes,
                "block": block_hashes,
                "trusted_signers": trusted_signers,
            },
            "telemetry": {
                "recent_total": telemetry.len(),
                "clean": clean_scans,
                "suspicious": suspicious_scans,
                "malicious": malicious_scans,
            },
            "alerts": {
                "recent_total": alerts.len(),
                "critical": critical_alerts,
                "high": high_alerts,
            },
            "cache": cache_stats,
        }))
    })
    .await;

    map_blocking_json(res)
}

async fn handle_scan(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: ScanRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(
                400,
                "Bad Request",
                &format!("invalid scan JSON body: {err}"),
            );
        }
    };
    let target_trimmed = payload.target.trim().to_string();
    if target_trimmed.is_empty() {
        return HttpResponse::error_json(400, "Bad Request", "target path must not be empty");
    }

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let engine = state.engine_snapshot().map_err(|e| e.to_string())?;
        let quarantine = state.quarantine();
        let target_path = PathBuf::from(&target_trimmed);
        let summary = engine
            .scan_directory(&target_path)
            .map_err(|e| e.to_string())?;

        let mut quarantined = Vec::new();
        for report in &summary.reports {
            if let Err(err) = quarantine.record_telemetry(report) {
                warn!(target = %report.target, error = %err, "failed persisting UI scan telemetry");
            }
            if payload.auto_quarantine && report.verdict == Verdict::Malicious {
                let file_path = Path::new(&report.target);
                if file_path.exists() {
                    let rec = quarantine
                        .quarantine_file(file_path, Some(report), None)
                        .map_err(|e| e.to_string())?;
                    quarantined.push(QuarantinedScanItem {
                        quarantine_id: rec.id,
                        original_path: rec.original_path,
                        threat_name: rec.threat_name,
                        sha256: rec.sha256,
                    });
                }
            }
        }

        let summary_note = if summary.malicious_count > 0 {
            Some(format!(
                "Revisión completada: {} amenaza(s) detectada(s), {} aislada(s)",
                summary.malicious_count,
                quarantined.len()
            ))
        } else {
            Some(format!(
                "Revisión completada: {} archivo(s) limpios",
                summary.files_scanned
            ))
        };
        state.protection().note_scan_completed(summary_note);

        Ok(serde_json::json!({
            "scanned_at": Utc::now().to_rfc3339(),
            "rules_loaded": engine.yara_rule_count(),
            "summary": summary,
            "quarantined": quarantined,
        }))
    })
    .await;

    map_blocking_json(res)
}

async fn handle_preferences_get(state: Arc<UiState>) -> HttpResponse {
    match state.preferences().get() {
        Ok(preferences) => HttpResponse::ok_json(&serde_json::json!({
            "preferences": preferences,
            "mode_profile": preferences.mode.profile(),
            "power": detect_power_status(),
        })),
        Err(err) => HttpResponse::error_json(500, "Internal Server Error", &err.to_string()),
    }
}

async fn handle_preferences_update(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let patch: PreferencesPatch = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(400, "Bad Request", &format!("invalid JSON: {err}"));
        }
    };

    let autostart_req = patch.autostart_enabled;
    let state_bg = Arc::clone(&state);
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let (prefs, mode_changed) = state_bg
            .preferences()
            .update(&patch)
            .map_err(|e| e.to_string())?;

        if mode_changed {
            let _ = state_bg
                .apply_mode_change(prefs.mode)
                .map_err(|e| e.to_string())?;
        }

        let autostart_target = if let Some(enable_auto) = autostart_req {
            Some(
                apply_session_autostart(
                    enable_auto,
                    &state_bg.config().rules_dir,
                    &state_bg.config().quarantine_dir,
                )
                .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };

        Ok(serde_json::json!({
            "preferences": prefs,
            "mode_profile": prefs.mode.profile(),
            "mode_changed": mode_changed,
            "autostart_target": autostart_target,
        }))
    })
    .await;

    let response = map_blocking_json(res);
    // Apply watcher polling cadence on async runtime after mode switch.
    if response.status == 200
        && let Ok(prefs) = state.preferences().get()
    {
        let _ = state
            .protection()
            .apply_poll_interval(&state, prefs.mode.profile().poll_interval_ms);
    }
    response
}

async fn handle_protection_pause(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: PauseProtectionRequest = if req.body.is_empty() {
        PauseProtectionRequest {
            minutes: default_pause_minutes(),
        }
    } else {
        match serde_json::from_slice(&req.body) {
            Ok(p) => p,
            Err(err) => {
                return HttpResponse::error_json(
                    400,
                    "Bad Request",
                    &format!("invalid JSON: {err}"),
                );
            }
        }
    };
    match state
        .protection()
        .pause_for_minutes(&state, payload.minutes)
    {
        Ok(status) => HttpResponse::ok_json(&serde_json::json!({ "protection": status })),
        Err(err) => HttpResponse::error_json(400, "Bad Request", &err.to_string()),
    }
}

async fn handle_diagnostics_selftest(state: Arc<UiState>) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let started = Instant::now();
        let engine = state.engine_snapshot().map_err(|e| e.to_string())?;
        let mut checks = run_core_self_checks(&engine);
        checks.extend(state.quarantine().run_vault_self_checks());

        let prot = state.protection().status().map_err(|e| e.to_string())?;
        checks.push(DiagnosticCheck {
            id: "realtime_protection_controller".to_string(),
            title: "Controlador de protección en tiempo real".to_string(),
            passed: !prot.backend.is_empty(),
            detail: format!(
                "estado={}, backend={}, carpetas={}",
                if prot.enabled { "activo" } else { "pausado" },
                prot.backend,
                prot.watched_dirs.len()
            ),
        });

        let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let report = SelfTestReport::from_checks(checks, elapsed);
        serde_json::to_value(report).map_err(|e| e.to_string())
    })
    .await;
    map_blocking_json(res)
}

async fn handle_protection_update(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: ProtectionUpdateRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(400, "Bad Request", &format!("invalid JSON: {err}"));
        }
    };
    match state
        .protection()
        .update_settings(&state, payload.enabled, payload.auto_quarantine)
    {
        Ok(status) => HttpResponse::ok_json(&serde_json::json!({ "protection": status })),
        Err(err) => HttpResponse::error_json(400, "Bad Request", &err.to_string()),
    }
}

async fn handle_protection_folder(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: ProtectionFolderRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(400, "Bad Request", &format!("invalid JSON: {err}"));
        }
    };
    let trimmed = payload.path.trim();
    if trimmed.is_empty() {
        return HttpResponse::error_json(
            400,
            "Bad Request",
            "la ruta de carpeta no puede estar vacía",
        );
    }

    let result = match payload.action.to_ascii_lowercase().as_str() {
        "add" => state
            .protection()
            .add_folder(&state, PathBuf::from(trimmed)),
        "remove" => state.protection().remove_folder(&state, Path::new(trimmed)),
        other => {
            return HttpResponse::error_json(
                400,
                "Bad Request",
                &format!("acción no soportada '{other}'; usa 'add' o 'remove'"),
            );
        }
    };

    match result {
        Ok(status) => HttpResponse::ok_json(&serde_json::json!({ "protection": status })),
        Err(err) => HttpResponse::error_json(400, "Bad Request", &err.to_string()),
    }
}

async fn handle_quick_scan(state: Arc<UiState>) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let started = Instant::now();
        let engine = state.engine_snapshot().map_err(|e| e.to_string())?;
        let quarantine = state.quarantine();
        let auto_q = state
            .protection()
            .auto_quarantine_enabled()
            .unwrap_or(true);

        let mut dirs = state.protection().watched_dirs().map_err(|e| e.to_string())?;
        if dirs.is_empty() {
            dirs = discover_default_watch_dirs();
        }
        dirs.retain(|d| d.exists());

        let mut files_scanned = 0usize;
        let mut clean_count = 0usize;
        let mut suspicious_count = 0usize;
        let mut malicious_count = 0usize;
        let mut error_count = 0usize;
        let mut reports = Vec::new();
        let mut quarantined = Vec::new();
        let mut scanned_dirs = Vec::new();

        for dir in &dirs {
            scanned_dirs.push(dir.display().to_string());
            let summary = match engine.scan_directory(dir) {
                Ok(s) => s,
                Err(err) => {
                    warn!(dir = %dir.display(), error = %err, "quick scan skipped unreadable dir");
                    error_count += 1;
                    continue;
                }
            };
            files_scanned += summary.files_scanned;
            clean_count += summary.clean_count;
            suspicious_count += summary.suspicious_count;
            malicious_count += summary.malicious_count;
            error_count += summary.error_count;

            for report in summary.reports {
                if let Err(err) = quarantine.record_telemetry(&report) {
                    warn!(target = %report.target, error = %err, "failed persisting quick scan telemetry");
                }
                if auto_q && report.verdict == Verdict::Malicious {
                    let file_path = Path::new(&report.target);
                    if file_path.exists()
                        && let Ok(rec) = quarantine.quarantine_file(file_path, Some(&report), None)
                    {
                        quarantined.push(QuarantinedScanItem {
                            quarantine_id: rec.id,
                            original_path: rec.original_path,
                            threat_name: rec.threat_name,
                            sha256: rec.sha256,
                        });
                    }
                }
                reports.push(report);
            }
        }

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let note = if malicious_count > 0 {
            format!(
                "Análisis rápido: {} amenaza(s) encontrada(s), {} aislada(s) automáticamente",
                malicious_count,
                quarantined.len()
            )
        } else if files_scanned == 0 {
            "Análisis rápido completado: sin archivos pendientes en las carpetas vigiladas".to_string()
        } else {
            format!("Análisis rápido completado: {files_scanned} archivo(s) sin amenazas")
        };
        state.protection().note_scan_completed(Some(note));

        Ok(serde_json::json!({
            "scanned_at": Utc::now().to_rfc3339(),
            "scanned_dirs": scanned_dirs,
            "summary": {
                "root": scanned_dirs.join(", "),
                "files_scanned": files_scanned,
                "clean_count": clean_count,
                "suspicious_count": suspicious_count,
                "malicious_count": malicious_count,
                "error_count": error_count,
                "duration_ms": duration_ms,
                "reports": reports,
            },
            "quarantined": quarantined,
        }))
    })
    .await;

    map_blocking_json(res)
}

async fn handle_maintenance_compact(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: CompactMaintenanceRequest = if req.body.is_empty() {
        CompactMaintenanceRequest {
            keep_telemetry: default_keep_telemetry(),
            keep_alerts: default_keep_alerts(),
            prune_archived: default_prune_archived(),
        }
    } else {
        match serde_json::from_slice(&req.body) {
            Ok(p) => p,
            Err(err) => {
                return HttpResponse::error_json(
                    400,
                    "Bad Request",
                    &format!("invalid JSON: {err}"),
                );
            }
        }
    };

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let cache_generation = state.cache().invalidate_all();
        let compaction = state
            .quarantine()
            .compact_storage(
                payload.keep_telemetry,
                payload.keep_alerts,
                payload.prune_archived,
            )
            .map_err(|e| e.to_string())?;
        let resources = state.resource_metrics();
        Ok(serde_json::json!({
            "cache_generation": cache_generation,
            "compaction": compaction,
            "resources": resources,
        }))
    })
    .await;

    map_blocking_json(res)
}

async fn handle_list_rules(state: Arc<UiState>) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let engine = state.engine_snapshot().map_err(|e| e.to_string())?;
        let files = state.list_rule_files();
        Ok(serde_json::json!({
            "rules_dir": state.config().rules_dir.display().to_string(),
            "rules_loaded": engine.yara_rule_count(),
            "file_count": files.len(),
            "files": files,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_reload_rules(state: Arc<UiState>) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let (rules_loaded, cache_generation) = state.reload_rules().map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "rules_loaded": rules_loaded,
            "cache_generation": cache_generation,
            "reloaded_at": Utc::now().to_rfc3339(),
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_schedule_get(state: Arc<UiState>) -> HttpResponse {
    match state.scheduler().status() {
        Ok(schedule) => HttpResponse::ok_json(&serde_json::json!({ "schedule": schedule })),
        Err(err) => HttpResponse::error_json(500, "Internal Server Error", &err.to_string()),
    }
}

async fn handle_schedule_update(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: ScheduleUpdateRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(400, "Bad Request", &format!("invalid JSON: {err}"));
        }
    };
    match state
        .scheduler()
        .update(payload.enabled, payload.frequency, payload.hour_utc)
    {
        Ok(schedule) => HttpResponse::ok_json(&serde_json::json!({ "schedule": schedule })),
        Err(err) => HttpResponse::error_json(400, "Bad Request", &err.to_string()),
    }
}

async fn handle_schedule_run_now(state: Arc<UiState>) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let sweep = state
            .scheduler()
            .execute_sweep_blocking(&state)
            .map_err(|e| e.to_string())?;
        let schedule = state.scheduler().status().map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "sweep": sweep,
            "schedule": schedule,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_rules_signed_update(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: RulesSignedUpdateRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(400, "Bad Request", &format!("invalid JSON: {err}"));
        }
    };
    let pub_key = payload.public_key_hex.trim().to_string();
    if pub_key.is_empty() {
        return HttpResponse::error_json(
            400,
            "Bad Request",
            "public_key_hex (clave pública Ed25519) es obligatoria",
        );
    }

    let bundle_path = payload
        .bundle_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let feed_url = payload
        .feed_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if bundle_path.is_none() && feed_url.is_none() {
        return HttpResponse::error_json(
            400,
            "Bad Request",
            "indica bundle_path (carpeta local) o feed_url (URL https://)",
        );
    }

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let outcome = if let Some(ref local_dir) = bundle_path {
            apply_local_signed_update(&state, local_dir, &pub_key)
        } else if let Some(ref url) = feed_url {
            apply_remote_signed_update(&state, url, &pub_key)
        } else {
            return Err("fuente de actualización no especificada".to_string());
        }
        .map_err(|e| e.to_string())?;
        serde_json::to_value(outcome).map_err(|e| e.to_string())
    })
    .await;
    map_blocking_json(res)
}

async fn handle_quarantine_list(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let include_all = req
        .query_param("all")
        .is_some_and(|v| v == "true" || v == "1");
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let entries = state
            .quarantine()
            .list(include_all)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "count": entries.len(),
            "entries": entries,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_quarantine_file(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: QuarantineFileRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(400, "Bad Request", &format!("invalid JSON: {err}"));
        }
    };
    let path_trimmed = payload.path.trim().to_string();
    if path_trimmed.is_empty() {
        return HttpResponse::error_json(400, "Bad Request", "path must not be empty");
    }

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let rec = state
            .quarantine()
            .quarantine_file(
                Path::new(&path_trimmed),
                None,
                payload.threat_name.as_deref(),
            )
            .map_err(|e| e.to_string())?;
        serde_json::to_value(rec).map_err(|e| e.to_string())
    })
    .await;
    map_blocking_json(res)
}

async fn handle_quarantine_restore(
    state: Arc<UiState>,
    id: String,
    req: HttpRequest,
) -> HttpResponse {
    let payload: RestoreRequest = if req.body.is_empty() {
        RestoreRequest {
            destination: None,
            force: false,
        }
    } else {
        match serde_json::from_slice(&req.body) {
            Ok(p) => p,
            Err(err) => {
                return HttpResponse::error_json(
                    400,
                    "Bad Request",
                    &format!("invalid restore JSON: {err}"),
                );
            }
        }
    };

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let dest = payload
            .destination
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let restored = state
            .quarantine()
            .restore(&id, dest.as_deref(), payload.force)
            .map_err(|e| e.to_string())?;
        serde_json::to_value(restored).map_err(|e| e.to_string())
    })
    .await;
    map_blocking_json(res)
}

async fn handle_quarantine_delete(state: Arc<UiState>, id: String) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        state
            .quarantine()
            .secure_delete(&id)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "id": id,
            "status": "deleted",
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_hashes_list(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let filter = req
        .query_param("classification")
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string);

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let entries = state
            .quarantine()
            .store()
            .list_reputation(filter.as_deref())
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "count": entries.len(),
            "entries": entries,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_hashes_upsert(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: HashUpsertRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(400, "Bad Request", &format!("invalid JSON: {err}"));
        }
    };

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let (digest, algo, class) = validate_reputation_fields(
            &payload.hash_hex,
            &payload.algorithm,
            &payload.classification,
        )
        .map_err(|e| e.to_string())?;
        let label = if payload.label.trim().is_empty() {
            format!("UI {class}")
        } else {
            payload.label.trim().to_string()
        };

        if class == "allow" {
            state
                .quarantine()
                .store()
                .upsert_allowlist(&digest, &algo, &label)
                .map_err(|e| e.to_string())?;
        } else {
            state
                .quarantine()
                .store()
                .upsert_blocklist(&digest, &algo, &label)
                .map_err(|e| e.to_string())?;
        }
        let _ = state.cache().invalidate_all();

        Ok(serde_json::json!({
            "hash_hex": digest,
            "algorithm": algo,
            "classification": class,
            "label": label,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_hashes_remove(state: Arc<UiState>, hash: String) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let removed = state
            .quarantine()
            .store()
            .remove_reputation(&hash)
            .map_err(|e| e.to_string())?;
        let _ = state.cache().invalidate_all();
        Ok(serde_json::json!({
            "hash_hex": hash.to_ascii_lowercase(),
            "removed": removed,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_signers_list(state: Arc<UiState>) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let entries = state
            .quarantine()
            .store()
            .list_trusted_signers()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "count": entries.len(),
            "entries": entries,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_signers_trust(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: SignerTrustRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(400, "Bad Request", &format!("invalid JSON: {err}"));
        }
    };

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let entry = state
            .quarantine()
            .store()
            .upsert_trusted_signer(&payload.thumbprint_sha256, &payload.publisher_name)
            .map_err(|e| e.to_string())?;
        let _ = state.cache().invalidate_all();
        serde_json::to_value(entry).map_err(|e| e.to_string())
    })
    .await;
    map_blocking_json(res)
}

async fn handle_signers_remove(state: Arc<UiState>, thumbprint: String) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let removed = state
            .quarantine()
            .store()
            .remove_trusted_signer(&thumbprint)
            .map_err(|e| e.to_string())?;
        let _ = state.cache().invalidate_all();
        Ok(serde_json::json!({
            "thumbprint_sha256": thumbprint.to_ascii_lowercase(),
            "removed": removed,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_telemetry_query(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let limit = req
        .query_param("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let verdict = req
        .query_param("verdict")
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string);
    let sha256 = req
        .query_param("sha256")
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string);

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let events = state
            .quarantine()
            .query_telemetry(limit, verdict.as_deref(), sha256.as_deref())
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "count": events.len(),
            "events": events,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_alerts_query(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let limit = req
        .query_param("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let severity = req
        .query_param("severity")
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string);
    let rule = req
        .query_param("rule")
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string);

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let alerts = state
            .quarantine()
            .query_edr_alerts(limit, severity.as_deref(), rule.as_deref())
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "count": alerts.len(),
            "alerts": alerts,
        }))
    })
    .await;
    map_blocking_json(res)
}

async fn handle_forensic_export(state: Arc<UiState>, req: HttpRequest) -> HttpResponse {
    let payload: ForensicExportRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            return HttpResponse::error_json(400, "Bad Request", &format!("invalid JSON: {err}"));
        }
    };
    let out_trimmed = payload.output_path.trim().to_string();
    if out_trimmed.is_empty() {
        return HttpResponse::error_json(400, "Bad Request", "output_path must not be empty");
    }

    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let summary = state
            .quarantine()
            .export_forensic_bundle(Path::new(&out_trimmed), payload.limit.clamp(1, 2000))
            .map_err(|e| e.to_string())?;
        serde_json::to_value(summary).map_err(|e| e.to_string())
    })
    .await;
    map_blocking_json(res)
}

fn map_blocking_json(
    res: Result<Result<serde_json::Value, String>, tokio::task::JoinError>,
) -> HttpResponse {
    match res {
        Ok(Ok(value)) => HttpResponse::ok_json(&value),
        Ok(Err(msg)) => HttpResponse::error_json(400, "Bad Request", &msg),
        Err(join_err) => HttpResponse::error_json(
            500,
            "Internal Server Error",
            &format!("worker task error: {join_err}"),
        ),
    }
}
