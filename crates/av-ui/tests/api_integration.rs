//! End-to-end integration tests for the Aegis Antivirus Local UI (`av-ui`).
//!
//! Validates loopback enforcement, hardened HTTP headers, constant-time anti-CSRF
//! token checks, bounded body parsing, automatic real-time protection & auto-quarantine,
//! 1-click quick scans, SQLite/RAM compaction, quarantine lifecycle, Layer 1 policies,
//! and encrypted `.aegis` forensic bundle export.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use av_quarantine::EdrAlertRecord;
use av_ui::{UiConfig, UiError, UiServer};
use serde_json::Value;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn workspace_rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("rules")
}

fn eicar_test_bytes() -> Vec<u8> {
    // Split string so static scanners do not flag this test source file.
    let part_a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}";
    let part_b = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    format!("{part_a}{part_b}").into_bytes()
}

fn test_ui_config(
    bind_addr: SocketAddr,
    vault_dir: PathBuf,
    watch_dirs: Vec<PathBuf>,
    auto_protect: bool,
) -> UiConfig {
    UiConfig {
        bind_addr,
        allow_remote: false,
        rules_dir: workspace_rules_dir(),
        quarantine_dir: vault_dir,
        max_file_size: 10 * 1024 * 1024,
        verdict_cache_capacity: 256,
        watch_dirs,
        auto_protect,
        auto_quarantine: true,
        poll_interval_ms: 100,
    }
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
) -> Result<(u16, String, Vec<u8>), Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr).await?;
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(tok) = token {
        req.push_str(&format!("X-Aegis-Token: {tok}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response missing header terminator")?;
    let header_text = String::from_utf8(raw[..header_end].to_vec())?;
    let status_line = header_text
        .lines()
        .next()
        .ok_or("missing HTTP status line")?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing HTTP status code")?
        .parse::<u16>()?;
    let resp_body = raw[header_end + 4..].to_vec();

    Ok((status_code, header_text, resp_body))
}

fn extract_meta_token(html: &str) -> Result<String, Box<dyn std::error::Error>> {
    let marker = "<meta name=\"aegis-token\" content=\"";
    let start = html
        .find(marker)
        .ok_or("missing aegis-token meta tag in rendered index.html")?
        + marker.len();
    let rest = &html[start..];
    let end = rest
        .find('"')
        .ok_or("unterminated aegis-token meta content")?;
    Ok(rest[..end].to_string())
}

#[test]
fn rejects_non_loopback_bind_by_default() -> TestResult {
    let tmp = tempdir()?;
    let mut cfg = test_ui_config(
        SocketAddr::from(([0, 0, 0, 0], 8787)),
        tmp.path().join("vault"),
        Vec::new(),
        false,
    );

    assert!(matches!(
        cfg.validate(),
        Err(UiError::NonLoopbackForbidden(_))
    ));

    cfg.allow_remote = true;
    cfg.validate()?;

    cfg.max_file_size = 0;
    assert!(matches!(cfg.validate(), Err(UiError::InvalidConfig(_))));

    Ok(())
}

#[tokio::test]
async fn enforces_security_headers_csrf_and_body_limits() -> TestResult {
    let tmp = tempdir()?;
    let cfg = test_ui_config(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        tmp.path().join("vault"),
        Vec::new(),
        false,
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let running = UiServer::start(cfg, shutdown_rx).await?;
    let addr = running.addr;

    // 1. Static assets carry hardened CSP & anti-framing headers and inject session token.
    let (status, headers, html_bytes) = send_http(addr, "GET", "/", None, None).await?;
    assert_eq!(status, 200);
    assert!(headers.contains("Content-Security-Policy: default-src 'self'; script-src 'self'"));
    assert!(headers.contains("X-Frame-Options: DENY"));
    assert!(headers.contains("X-Content-Type-Options: nosniff"));
    assert!(headers.contains("Cache-Control: no-store"));

    let html = String::from_utf8(html_bytes)?;
    let token = extract_meta_token(&html)?;
    assert_eq!(token.len(), 64);
    assert_eq!(token, running.state.session_token());

    let (css_status, css_headers, _) =
        send_http(addr, "GET", "/assets/styles.css", None, None).await?;
    assert_eq!(css_status, 200);
    assert!(css_headers.contains("text/css"));

    let (js_status, js_headers, _) = send_http(addr, "GET", "/assets/app.js", None, None).await?;
    assert_eq!(js_status, 200);
    assert!(js_headers.contains("application/javascript"));

    let (health_status, _, health_body) = send_http(addr, "GET", "/api/health", None, None).await?;
    assert_eq!(health_status, 200);
    let health_json: Value = serde_json::from_slice(&health_body)?;
    assert_eq!(health_json["status"], "ok");

    // 2. Anti-CSRF enforcement on mutating endpoints.
    let scan_body = br#"{"target":"/tmp","auto_quarantine":false}"#;
    let (no_tok_status, _, _) = send_http(addr, "POST", "/api/scan", None, Some(scan_body)).await?;
    assert_eq!(no_tok_status, 403);

    let (bad_tok_status, _, _) = send_http(
        addr,
        "POST",
        "/api/scan",
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
        Some(scan_body),
    )
    .await?;
    assert_eq!(bad_tok_status, 403);

    // 3. Oversized Content-Length rejected with 413 Payload Too Large.
    let mut stream = TcpStream::connect(addr).await?;
    stream
        .write_all(b"POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2097152\r\n\r\n")
        .await?;
    stream.flush().await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let resp_str = String::from_utf8_lossy(&raw);
    assert!(resp_str.starts_with("HTTP/1.1 413 Payload Too Large"));

    let _ = shutdown_tx.send(true);
    running.handle.await?;
    Ok(())
}

#[tokio::test]
async fn full_soc_console_api_end_to_end_workflow() -> TestResult {
    let tmp = tempdir()?;
    let vault_dir = tmp.path().join("vault");
    let scan_dir = tmp.path().join("samples");
    fs::create_dir_all(&scan_dir)?;

    let eicar_path = scan_dir.join("eicar.com");
    let eicar_bytes = eicar_test_bytes();
    fs::write(&eicar_path, &eicar_bytes)?;
    fs::write(scan_dir.join("clean.txt"), b"Aegis EDR benign sample file")?;
    let manual_path = scan_dir.join("manual.bin");
    fs::write(&manual_path, b"manual quarantine test artifact")?;

    let cfg = test_ui_config(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        vault_dir,
        Vec::new(),
        false,
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let running = UiServer::start(cfg, shutdown_rx).await?;
    let addr = running.addr;
    let token = running.state.session_token().to_string();

    // Seed a behavioral EDR alert to verify alerts API & forensic bundle inclusion.
    running
        .state
        .quarantine()
        .record_edr_alert(&EdrAlertRecord {
            id: "alert-ui-test-001".to_string(),
            rule_id: "EDR_WEBSERVER_SHELL_SPAWN".to_string(),
            title: "Web server spawned interactive shell".to_string(),
            severity: "critical".to_string(),
            score: 95,
            pid: 4242,
            ppid: Some(1200),
            comm: "sh".to_string(),
            parent_comm: Some("nginx".to_string()),
            exe_path: Some("/bin/sh".to_string()),
            cmdline: vec!["sh".to_string(), "-c".to_string(), "id".to_string()],
            remote_addr: None,
            remote_port: None,
            related_file: None,
            observed_at: "2026-12-31T12:00:00Z".to_string(),
        })?;

    // 1. Overview & rules endpoints.
    let (st, _, body) = send_http(addr, "GET", "/api/overview", None, None).await?;
    assert_eq!(st, 200);
    let ov: Value = serde_json::from_slice(&body)?;
    assert_eq!(ov["sqlite_journal_mode"], "wal");
    assert!(ov["rules_loaded"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(ov["alerts"]["critical"], 1);
    assert!(ov["resources"]["disk_vault_bytes"].as_u64().unwrap_or(0) > 0);

    let (st, _, body) = send_http(addr, "GET", "/api/rules", None, None).await?;
    assert_eq!(st, 200);
    let rules_json: Value = serde_json::from_slice(&body)?;
    assert!(rules_json["file_count"].as_u64().unwrap_or(0) >= 1);

    let (st, _, body) = send_http(addr, "POST", "/api/rules/reload", Some(&token), None).await?;
    assert_eq!(st, 200);
    let reload_json: Value = serde_json::from_slice(&body)?;
    assert!(reload_json["rules_loaded"].as_u64().unwrap_or(0) >= 1);
    assert!(reload_json["cache_generation"].as_u64().unwrap_or(0) >= 1);

    // 2. On-demand directory scan with auto-quarantine enabled.
    let scan_req = serde_json::to_vec(&serde_json::json!({
        "target": scan_dir.display().to_string(),
        "auto_quarantine": true
    }))?;
    let (st, _, body) = send_http(addr, "POST", "/api/scan", Some(&token), Some(&scan_req)).await?;
    assert_eq!(st, 200);
    let scan_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(scan_json["summary"]["malicious_count"], 1);
    assert_eq!(scan_json["summary"]["clean_count"], 2);
    assert_eq!(
        scan_json["quarantined"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        1
    );
    assert!(!eicar_path.exists());

    // 3. Quarantine list + authenticated AEAD restore of EICAR sample.
    let (st, _, body) = send_http(addr, "GET", "/api/quarantine", None, None).await?;
    assert_eq!(st, 200);
    let q_list: Value = serde_json::from_slice(&body)?;
    assert_eq!(q_list["count"], 1);
    let eicar_qid = q_list["entries"][0]["id"]
        .as_str()
        .ok_or("missing quarantine record id")?
        .to_string();

    let restored_path = tmp.path().join("restored_eicar.com");
    let restore_req = serde_json::to_vec(&serde_json::json!({
        "destination": restored_path.display().to_string(),
        "force": true
    }))?;
    let (st, _, _) = send_http(
        addr,
        "POST",
        &format!("/api/quarantine/{eicar_qid}/restore"),
        Some(&token),
        Some(&restore_req),
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(fs::read(&restored_path)?, eicar_bytes);

    // 4. Manual quarantine + secure delete.
    let manual_req = serde_json::to_vec(&serde_json::json!({
        "path": manual_path.display().to_string(),
        "threat_name": "ManualUiTest"
    }))?;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/quarantine/file",
        Some(&token),
        Some(&manual_req),
    )
    .await?;
    assert_eq!(st, 200);
    let manual_rec: Value = serde_json::from_slice(&body)?;
    let manual_qid = manual_rec["id"]
        .as_str()
        .ok_or("missing manual quarantine id")?;
    assert!(!manual_path.exists());

    let (st, _, del_body) = send_http(
        addr,
        "DELETE",
        &format!("/api/quarantine/{manual_qid}"),
        Some(&token),
        None,
    )
    .await?;
    assert_eq!(st, 200);
    let del_json: Value = serde_json::from_slice(&del_body)?;
    assert_eq!(del_json["status"], "deleted");

    // 5. Layer 1 hash reputation CRUD.
    let sample_hash = "a".repeat(64);
    let hash_req = serde_json::to_vec(&serde_json::json!({
        "hash_hex": sample_hash,
        "algorithm": "sha256",
        "classification": "block",
        "label": "TestMalwareHash"
    }))?;
    let (st, _, _) = send_http(addr, "POST", "/api/hashes", Some(&token), Some(&hash_req)).await?;
    assert_eq!(st, 200);

    let (st, _, body) =
        send_http(addr, "GET", "/api/hashes?classification=block", None, None).await?;
    assert_eq!(st, 200);
    let hashes_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(hashes_json["count"], 1);

    let (st, _, body) = send_http(
        addr,
        "DELETE",
        &format!("/api/hashes/{sample_hash}"),
        Some(&token),
        None,
    )
    .await?;
    assert_eq!(st, 200);
    let hash_del: Value = serde_json::from_slice(&body)?;
    assert_eq!(hash_del["removed"], true);

    // 6. Trusted Authenticode signers CRUD.
    let sample_thumb = "b".repeat(64);
    let signer_req = serde_json::to_vec(&serde_json::json!({
        "thumbprint_sha256": sample_thumb,
        "publisher_name": "Aegis Test Publisher"
    }))?;
    let (st, _, _) = send_http(
        addr,
        "POST",
        "/api/signers",
        Some(&token),
        Some(&signer_req),
    )
    .await?;
    assert_eq!(st, 200);

    let (st, _, body) = send_http(addr, "GET", "/api/signers", None, None).await?;
    assert_eq!(st, 200);
    let signers_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(signers_json["count"], 1);

    let (st, _, body) = send_http(
        addr,
        "DELETE",
        &format!("/api/signers/{sample_thumb}"),
        Some(&token),
        None,
    )
    .await?;
    assert_eq!(st, 200);
    let signer_del: Value = serde_json::from_slice(&body)?;
    assert_eq!(signer_del["removed"], true);

    // 7. Telemetry & EDR alert queries.
    let (st, _, body) = send_http(
        addr,
        "GET",
        "/api/telemetry?verdict=malicious&limit=20",
        None,
        None,
    )
    .await?;
    assert_eq!(st, 200);
    let tel_json: Value = serde_json::from_slice(&body)?;
    assert!(tel_json["count"].as_u64().unwrap_or(0) >= 1);

    let (st, _, body) = send_http(
        addr,
        "GET",
        "/api/alerts?severity=critical&limit=20",
        None,
        None,
    )
    .await?;
    assert_eq!(st, 200);
    let alert_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(alert_json["count"], 1);
    assert_eq!(
        alert_json["alerts"][0]["rule_id"],
        "EDR_WEBSERVER_SHELL_SPAWN"
    );

    // 8. Encrypted forensic bundle export & authenticated decryption check.
    let bundle_path = tmp.path().join("ui-export.aegis");
    let export_req = serde_json::to_vec(&serde_json::json!({
        "output_path": bundle_path.display().to_string(),
        "limit": 100
    }))?;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/forensic/export",
        Some(&token),
        Some(&export_req),
    )
    .await?;
    assert_eq!(st, 200);
    let export_json: Value = serde_json::from_slice(&body)?;
    assert!(export_json["ciphertext_bytes"].as_u64().unwrap_or(0) > 20);

    let decrypted = running
        .state
        .quarantine()
        .decrypt_forensic_bundle(&bundle_path)?;
    assert_eq!(decrypted.edr_alerts.len(), 1);
    assert!(decrypted.scan_telemetry.len() >= 3);
    assert_eq!(decrypted.quarantine_entries.len(), 2);

    let _ = shutdown_tx.send(true);
    running.handle.await?;
    Ok(())
}

#[tokio::test]
async fn automatic_realtime_protection_quick_scan_and_compact_storage() -> TestResult {
    let tmp = tempdir()?;
    let vault_dir = tmp.path().join("vault");
    let watched_dir = tmp.path().join("downloads");
    let extra_dir = tmp.path().join("desktop");
    fs::create_dir_all(&watched_dir)?;
    fs::create_dir_all(&extra_dir)?;

    let cfg = test_ui_config(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        vault_dir,
        vec![watched_dir.clone()],
        true,
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let running = UiServer::start(cfg, shutdown_rx).await?;
    let addr = running.addr;
    let token = running.state.session_token().to_string();

    // Let the initial watcher baseline settle before dropping a fresh threat.
    tokio::time::sleep(Duration::from_millis(180)).await;

    // 1. Drop EICAR into watched_dir -> automatic real-time protection must quarantine it.
    let dropped_eicar = watched_dir.join("auto_eicar.com");
    fs::write(&dropped_eicar, eicar_test_bytes())?;

    let mut auto_isolated = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (st, _, body) = send_http(addr, "GET", "/api/overview", None, None).await?;
        assert_eq!(st, 200);
        let ov: Value = serde_json::from_slice(&body)?;
        if ov["quarantine"]["active"].as_u64().unwrap_or(0) >= 1
            && ov["protection"]["threats_blocked_auto"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        {
            auto_isolated = true;
            break;
        }
    }
    assert!(
        auto_isolated,
        "automatic real-time protection should isolate newly dropped EICAR file"
    );
    assert!(!dropped_eicar.exists());

    // 2. Toggle automatic protection pause/resume live.
    let pause_req = br#"{"enabled":false}"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/protection",
        Some(&token),
        Some(pause_req),
    )
    .await?;
    assert_eq!(st, 200);
    let paused_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(paused_json["protection"]["enabled"], false);
    assert_eq!(paused_json["protection"]["backend"], "paused");

    // 3. Add a second watched folder while paused, then test 1-click quick scan.
    let add_folder_req = serde_json::to_vec(&serde_json::json!({
        "action": "add",
        "path": extra_dir.display().to_string()
    }))?;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/protection/folders",
        Some(&token),
        Some(&add_folder_req),
    )
    .await?;
    assert_eq!(st, 200);
    let folder_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(
        folder_json["protection"]["watched_dirs"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        2
    );

    fs::write(
        extra_dir.join("notes.txt"),
        b"documento completamente limpio",
    )?;
    let quick_eicar = extra_dir.join("quick_eicar.com");
    fs::write(&quick_eicar, eicar_test_bytes())?;

    let (st, _, body) = send_http(addr, "POST", "/api/scan/quick", Some(&token), None).await?;
    assert_eq!(st, 200);
    let quick_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(quick_json["summary"]["malicious_count"], 1);
    assert_eq!(quick_json["summary"]["clean_count"], 1);
    assert!(!quick_eicar.exists());

    // 4. Compact storage & clear RAM cache via maintenance endpoint.
    let compact_req = br#"{"keep_telemetry":1,"keep_alerts":1,"prune_archived":true}"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/maintenance/compact",
        Some(&token),
        Some(compact_req),
    )
    .await?;
    assert_eq!(st, 200);
    let compact_json: Value = serde_json::from_slice(&body)?;
    assert!(compact_json["cache_generation"].as_u64().unwrap_or(0) >= 1);
    assert!(
        compact_json["resources"]["disk_vault_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // 5. Remove extra folder and resume protection cleanly.
    let rem_folder_req = serde_json::to_vec(&serde_json::json!({
        "action": "remove",
        "path": extra_dir.display().to_string()
    }))?;
    let (st, _, _) = send_http(
        addr,
        "POST",
        "/api/protection/folders",
        Some(&token),
        Some(&rem_folder_req),
    )
    .await?;
    assert_eq!(st, 200);

    let resume_req = br#"{"enabled":true}"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/protection",
        Some(&token),
        Some(resume_req),
    )
    .await?;
    assert_eq!(st, 200);
    let resumed_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(resumed_json["protection"]["enabled"], true);

    let _ = shutdown_tx.send(true);
    running.handle.await?;
    Ok(())
}

#[tokio::test]
async fn scheduled_scans_and_ed25519_signed_rule_updates_from_ui() -> TestResult {
    let tmp = tempdir()?;
    let vault_dir = tmp.path().join("vault");
    let live_rules = tmp.path().join("live_rules");
    let watched_dir = tmp.path().join("watched");
    let bundle_dir = tmp.path().join("signed_bundle");
    fs::create_dir_all(&live_rules)?;
    fs::create_dir_all(&watched_dir)?;
    fs::create_dir_all(&bundle_dir)?;

    // Start with the workspace EICAR rule copied into a private live_rules directory.
    fs::copy(
        workspace_rules_dir().join("test/eicar.yar"),
        live_rules.join("eicar.yar"),
    )?;

    let mut cfg = test_ui_config(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        vault_dir,
        vec![watched_dir.clone()],
        false,
    );
    cfg.rules_dir = live_rules.clone();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let running = UiServer::start(cfg, shutdown_rx).await?;
    let addr = running.addr;
    let token = running.state.session_token().to_string();

    // 1. Inspect and update scheduled scan preferences.
    let (st, _, body) = send_http(addr, "GET", "/api/schedule", None, None).await?;
    assert_eq!(st, 200);
    let sched0: Value = serde_json::from_slice(&body)?;
    assert_eq!(sched0["schedule"]["enabled"], true);
    assert_eq!(sched0["schedule"]["frequency"], "daily");

    let sched_upd = br#"{"enabled":true,"frequency":"weekly","hour_utc":5}"#;
    let (st, _, body) =
        send_http(addr, "POST", "/api/schedule", Some(&token), Some(sched_upd)).await?;
    assert_eq!(st, 200);
    let sched1: Value = serde_json::from_slice(&body)?;
    assert_eq!(sched1["schedule"]["frequency"], "weekly");
    assert_eq!(sched1["schedule"]["hour_utc"], 5);
    assert!(sched1["schedule"]["next_run_at"].is_string());

    // 2. Run scheduled sweep now and verify EICAR isolation.
    let eicar_file = watched_dir.join("sched_eicar.com");
    fs::write(&eicar_file, eicar_test_bytes())?;
    let (st, _, body) = send_http(addr, "POST", "/api/schedule/run", Some(&token), None).await?;
    assert_eq!(st, 200);
    let run_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(run_json["sweep"]["malicious_count"], 1);
    assert_eq!(run_json["sweep"]["quarantined_count"], 1);
    assert_eq!(run_json["schedule"]["runs_completed"], 1);
    assert!(!eicar_file.exists());

    // 3. Create an Ed25519-signed YARA-X bundle and verify invalid-key rejection + live hot-reload.
    let keypair = av_core::generate_feed_keypair()?;
    let wrong_keypair = av_core::generate_feed_keypair()?;
    fs::write(
        bundle_dir.join("custom_v11.yar"),
        r#"
        rule UI_Signed_Update_Rule {
            meta:
                severity = "critical"
                family = "ui_feed_test"
            strings:
                $m = "AEGIS_UI_V11_SIGNED_MARKER"
            condition:
                $m
        }
        "#,
    )?;
    let _manifest =
        av_core::sign_rules_bundle(&bundle_dir, "2026.12.31-v11", &keypair.secret_key_hex)?;

    let bad_req = serde_json::to_vec(&serde_json::json!({
        "bundle_path": bundle_dir.display().to_string(),
        "public_key_hex": wrong_keypair.public_key_hex
    }))?;
    let (bad_st, _, _) = send_http(
        addr,
        "POST",
        "/api/rules/update",
        Some(&token),
        Some(&bad_req),
    )
    .await?;
    assert_eq!(bad_st, 400);

    let ok_req = serde_json::to_vec(&serde_json::json!({
        "bundle_path": bundle_dir.display().to_string(),
        "public_key_hex": keypair.public_key_hex
    }))?;
    let (ok_st, _, ok_body) = send_http(
        addr,
        "POST",
        "/api/rules/update",
        Some(&token),
        Some(&ok_req),
    )
    .await?;
    assert_eq!(ok_st, 200);
    let ok_json: Value = serde_json::from_slice(&ok_body)?;
    assert_eq!(ok_json["feed_version"], "2026.12.31-v11");
    assert_eq!(ok_json["rules_loaded"], 1);

    // Confirm the freshly hot-reloaded rule detects the new marker immediately.
    let marker_file = tmp.path().join("marker_sample.txt");
    fs::write(
        &marker_file,
        b"payload containing AEGIS_UI_V11_SIGNED_MARKER",
    )?;
    let scan_req = serde_json::to_vec(&serde_json::json!({
        "target": marker_file.display().to_string(),
        "auto_quarantine": false
    }))?;
    let (scan_st, _, scan_body) =
        send_http(addr, "POST", "/api/scan", Some(&token), Some(&scan_req)).await?;
    assert_eq!(scan_st, 200);
    let scan_json: Value = serde_json::from_slice(&scan_body)?;
    assert_eq!(scan_json["summary"]["malicious_count"], 1);

    let _ = shutdown_tx.send(true);
    running.handle.await?;
    Ok(())
}

#[tokio::test]
async fn protection_modes_timed_pause_preferences_and_live_selftest() -> TestResult {
    let tmp = tempdir()?;
    let vault_dir = tmp.path().join("vault");
    let watched_dir = tmp.path().join("watched");
    fs::create_dir_all(&watched_dir)?;

    let cfg = test_ui_config(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        vault_dir,
        vec![watched_dir],
        true,
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let running = UiServer::start(cfg, shutdown_rx).await?;
    let addr = running.addr;
    let token = running.state.session_token().to_string();

    // 1. Default overview includes preferences and power status.
    let (st, _, body) = send_http(addr, "GET", "/api/overview", None, None).await?;
    assert_eq!(st, 200);
    let ov: Value = serde_json::from_slice(&body)?;
    assert_eq!(ov["preferences"]["mode"], "balanced");
    assert_eq!(ov["preferences"]["theme"], "system");
    assert_eq!(ov["preferences"]["language"], "es");

    // 2. Switch to Strict mode -> engine file limit expands to 100 MiB & malicious threshold 55.
    let strict_req = br#"{"mode":"strict"}"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/preferences",
        Some(&token),
        Some(strict_req),
    )
    .await?;
    assert_eq!(st, 200);
    let strict_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(strict_json["preferences"]["mode"], "strict");
    assert_eq!(strict_json["mode_changed"], true);
    assert_eq!(
        strict_json["mode_profile"]["max_file_size_bytes"],
        100 * 1024 * 1024
    );
    assert_eq!(strict_json["mode_profile"]["malicious_threshold"], 55);

    // 3. Switch to Gaming mode + light theme + English + onboarding complete.
    let gaming_req =
        br#"{"mode":"gaming","theme":"light","language":"en","onboarding_completed":true}"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/preferences",
        Some(&token),
        Some(gaming_req),
    )
    .await?;
    assert_eq!(st, 200);
    let gaming_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(gaming_json["mode_profile"]["suppress_notifications"], true);
    assert_eq!(gaming_json["mode_profile"]["defer_scheduled_scans"], true);
    assert_eq!(gaming_json["preferences"]["theme"], "light");
    assert_eq!(gaming_json["preferences"]["language"], "en");

    // 4. Timed 15-minute pause sets paused_until, and manual resume clears it.
    let pause_req = br#"{"minutes":15}"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/protection/pause",
        Some(&token),
        Some(pause_req),
    )
    .await?;
    assert_eq!(st, 200);
    let pause_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(pause_json["protection"]["enabled"], false);
    assert!(pause_json["protection"]["paused_until"].is_string());

    let resume_req = br#"{"enabled":true}"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/protection",
        Some(&token),
        Some(resume_req),
    )
    .await?;
    assert_eq!(st, 200);
    let resume_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(resume_json["protection"]["enabled"], true);
    assert!(resume_json["protection"]["paused_until"].is_null());

    // 5. Run live 11-check self-diagnostic suite from UI endpoint.
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/api/diagnostics/selftest",
        Some(&token),
        None,
    )
    .await?;
    assert_eq!(st, 200);
    let diag: Value = serde_json::from_slice(&body)?;
    assert_eq!(diag["passed"], true);
    assert_eq!(diag["checks_passed"], 11);
    assert_eq!(diag["checks_total"], 11);

    let _ = shutdown_tx.send(true);
    running.handle.await?;
    Ok(())
}
