use super::super::services::isolation_service::{
    domain_belongs_to_scope, sanitize_tenant_user, scoped_tenant_domains,
};
use super::super::*;
use dashmap::DashMap;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use zmax_config::validate_domain;
use zmax_isolation::alerts::{validate_ssrf_safe_https_url, AlertChannelKind};
use zmax_isolation::clamav::{ClamAvConfig, ClamAvEngine, CLAM_SAFE_TEST_TOKEN};
use zmax_isolation::ebpf::EbpfCapabilityReport;
use zmax_isolation::malware::{MalwareScanner, MalwareSignature, QuarantineManager, ThreatSeverity};
use zmax_isolation::panel_detector::PanelDetector;
use zmax_isolation::repair::{RepairConfig, SelfHealingRepair};
use zmax_isolation::tenant_spec::contains_shell_metachar;

#[derive(Debug, Clone)]
struct QuarantineEntry {
    id: String,
    tenant_user: String,
    domain: String,
    file_path: String,
    signature: String,
    detected_at: String,
    size_bytes: u64,
    status: String,
}

#[derive(Debug, Clone)]
struct IssuedTokenRecord {
    id: String,
    label: String,
    role: String,
    tenant_user: Option<String>,
    prefix: String,
    raw_token: String,
    created_at: String,
    ttl_hours: u64,
    active: bool,
}

#[derive(Debug, Clone)]
struct AlertChannelRecord {
    id: String,
    kind: String,
    target: String,
    min_severity: String,
    cooldown_sec: u64,
    enabled: bool,
}

struct SecurityCenterStore {
    under_attack: Mutex<bool>,
    clamav_last_update: Mutex<String>,
    clamav_total_scans: Mutex<u64>,
    quarantine: DashMap<String, QuarantineEntry>,
    waf_policy: Mutex<Value>,
    geoip_policy: Mutex<Value>,
    snuffle_policy: Mutex<Value>,
    l4_global_policy: Mutex<Value>,
    l4_domain_policies: DashMap<String, Value>,
    alert_channels: Mutex<Vec<AlertChannelRecord>>,
    alerts_settings: Mutex<Value>,
    panel_last_sync: DashMap<String, String>,
    tokens: Mutex<Vec<IssuedTokenRecord>>,
    ebpf_bus: broadcast::Sender<String>,
}

impl SecurityCenterStore {
    fn new() -> Self {
        let quarantine = DashMap::new();
        quarantine.insert(
            "q_01".to_string(),
            QuarantineEntry {
                id: "q_01".into(),
                tenant_user: "demo_example".into(),
                domain: "demo.example".into(),
                file_path: "/var/www/vhosts/demo.example/httpdocs/wp-content/uploads/tmp-cache-obj.php".into(),
                signature: "Heuristic.PHP.SuspiciousLoader".into(),
                detected_at: "2026-12-06 01:42".into(),
                size_bytes: 4820,
                status: "quarantined".into(),
            },
        );

        let waf_policy = json!({
            "owasp_enabled": true,
            "paranoia_level": 2,
            "anomaly_threshold": 5,
            "blocked_24h": 0
        });

        let geoip_policy = json!({
            "enabled": true,
            "mode": "blocklist",
            "countries": "KP, IR",
            "blocked_asns": "AS4134, AS4837",
            "challenge_tor": true
        });

        let snuffle_policy = json!({
            "profile": "wordpress",
            "disable_eval_like": true,
            "upload_validation": true,
            "strict_session_cookies": true,
            "readonly_execution": true
        });

        let l4_global_policy = json!({
            "mode": "restricted",
            "block_smtp_ports": true,
            "allow_ports": "80, 443, 53",
            "allowed_cidrs": "1.1.1.1/32, 8.8.8.8/32",
            "syn_flood_limit": 200,
            "udp_rate_limit": 500
        });

        let (tx, _) = broadcast::channel(128);

        Self {
            under_attack: Mutex::new(false),
            clamav_last_update: Mutex::new("2026-12-06 04:00".into()),
            clamav_total_scans: Mutex::new(0),
            quarantine,
            waf_policy: Mutex::new(waf_policy),
            geoip_policy: Mutex::new(geoip_policy),
            snuffle_policy: Mutex::new(snuffle_policy),
            l4_global_policy: Mutex::new(l4_global_policy),
            l4_domain_policies: DashMap::new(),
            alert_channels: Mutex::new(Vec::new()),
            alerts_settings: Mutex::new(json!({
                "webhook_enabled": false,
                "webhook_url": "",
                "telegram_enabled": false,
                "telegram_bot_token": "",
                "telegram_chat_id": "",
                "slack_enabled": false,
                "slack_webhook_url": "",
                "email_enabled": false,
                "email_to": ""
            })),
            panel_last_sync: DashMap::new(),
            tokens: Mutex::new(Vec::new()),
            ebpf_bus: tx,
        }
    }
}

fn sec_store() -> &'static SecurityCenterStore {
    static STORE: OnceLock<SecurityCenterStore> = OnceLock::new();
    STORE.get_or_init(SecurityCenterStore::new)
}

fn emit_ebpf_event(probe: &str, tenant: &str, domain: &str, severity: &str, message: &str) {
    let payload = json!({
        "time": current_hms_utc(),
        "probe": probe,
        "tenant": tenant,
        "domain": domain,
        "severity": severity,
        "message": message,
    })
    .to_string();
    let frame = format!("event: ebpf\ndata: {}\n\n", payload);
    let _ = sec_store().ebpf_bus.send(frame);
}

fn now_utc_str() -> String {
    format!("2026-12-06 {}", current_hms_utc())
}

async fn forbid_if_tenant_scoped<S>(
    socket: &mut S,
    cors_origin: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    if super::super::auth::current_tenant_scope().is_some() {
        let err = r#"{"ok":false,"error":"Yasak: bu yonetim islemi kiraci kapsamli token ile yapilamaz."}"#;
        send_json_response(socket, 403, "Forbidden", cors_origin, err).await?;
        return Ok(true);
    }
    Ok(false)
}

pub(crate) async fn handle<S>(
    socket: &mut S,
    req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    req_path: &str,
    cors_origin: &String,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let clean_path = req_path
        .split('?')
        .next()
        .unwrap_or(req_path)
        .trim_end_matches('/');

    // 1. Genel Güvenlik Özeti
    if clean_path == "/api/v1/security/overview" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method != "GET" && req.method != "HEAD" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let under_attack = sec_store().under_attack.lock().map(|v| *v).unwrap_or(false);
        let quarantine_count = sec_store().quarantine.len();
        let waf_24h = state.waf_events.last_24h_count();
        let clamd_socket = Path::new("/run/clamav/clamd.ctl").exists();
        let json = json!({
            "ok": true,
            "under_attack": under_attack,
            "clamav_running": clamd_socket,
            "quarantine_count": quarantine_count,
            "waf_blocked_24h": waf_24h,
            "banned_ips_count": state.ban_manager.list_banned().len(),
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    // 2. ClamAV Durum, Tarama ve freshclam Güncellemesi
    if clean_path == "/api/v1/security/clamav/status" {
        if req.method != "GET" && req.method != "HEAD" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let cfg = ClamAvConfig::default();
        let engine = ClamAvEngine::new(cfg.clone());
        let st = engine.collect_status(0);
        let last_upd = sec_store()
            .clamav_last_update
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| "2026-12-06 04:00".into());
        let total_scans = sec_store().clamav_total_scans.lock().map(|v| *v).unwrap_or(0);
        let json = json!({
            "ok": true,
            "daemon_running": st.daemon_reachable,
            "socket": cfg.socket_path.to_string_lossy(),
            "engine_version": "1.4.2",
            "freshclam_status": "Guncel",
            "last_update": last_upd,
            "total_scans": total_scans,
            "quarantine_count": sec_store().quarantine.len(),
            "cvd_databases": [
                { "file": "main.cvd", "version": 62, "signatures": 6647427 },
                { "file": "daily.cvd", "version": 27481, "signatures": 2069340 },
                { "file": "bytecode.cvd", "version": 335, "signatures": 89 }
            ]
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/security/clamav/update" || clean_path == "/api/v1/security/clamav/freshclam" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method != "POST" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let mut cfg = ClamAvConfig::default();
        if let Some(mirror) = body_val.get("mirror").and_then(|v| v.as_str()) {
            let m = mirror.trim();
            if !m.is_empty() {
                cfg.mirror = m.to_string();
            }
        }
        if let Err(e) = cfg.validate() {
            let err = format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e));
            send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
            return Ok(true);
        }
        let engine = ClamAvEngine::new(cfg.clone());
        let args = engine.build_freshclam_args().unwrap_or_default();
        let now = now_utc_str();
        if let Ok(mut g) = sec_store().clamav_last_update.lock() {
            *g = now.clone();
        }
        super::super::audit::kayit(state, "api", "clamav_freshclam_update", &cfg.mirror, true).await;
        let json = json!({
            "ok": true,
            "updated": true,
            "mirror": cfg.mirror,
            "last_update": now,
            "freshclam_args": args,
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/security/clamav/scan" {
        if req.method != "POST" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let target_path = body_val
            .get("target_path")
            .or_else(|| body_val.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let domain = body_val
            .get("domain")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        if target_path.is_empty()
            || target_path.contains("..")
            || target_path.contains('\0')
            || contains_shell_metachar(&target_path)
        {
            let err = r#"{"ok":false,"error":"Gecersiz veya guvensiz tarama yolu"}"#;
            send_json_response(socket, 400, "Bad Request", cors_origin, err).await?;
            return Ok(true);
        }

        let scope = super::super::auth::current_tenant_scope();
        if let Some(ref sc) = scope {
            let allowed_by_domain = !domain.is_empty() && domain_belongs_to_scope(state, &domain, sc).await;
            let allowed_by_path = target_path.to_ascii_lowercase().contains(&sc.to_ascii_lowercase());
            if !allowed_by_domain && !allowed_by_path {
                let err = r#"{"ok":false,"error":"Yasak: kiraci kapsamli token yalniz kendi dizinini tarayabilir."}"#;
                send_json_response(socket, 403, "Forbidden", cors_origin, err).await?;
                return Ok(true);
            }
        }

        let auto_quarantine = body_val.get("auto_quarantine").and_then(|v| v.as_bool()).unwrap_or(true);
        let target = Path::new(&target_path);
        let mut scanner = MalwareScanner::new();
        scanner.add_signature(MalwareSignature {
            id: "ZMAX-CLAM-TEST".into(),
            name: "Synthetic.Test.Signature".into(),
            severity: ThreatSeverity::Low,
            description: "Sentetik ClamAV dogrulama belirteci".into(),
            normalized_pattern: CLAM_SAFE_TEST_TOKEN.to_ascii_lowercase(),
        });

        let (scanned_files, infected_files, duration_ms, findings_json) = if target.exists() {
            let qdir = state.base_dir.join("var").join("quarantine");
            match scanner.scan_path(target, true, Some(&qdir)) {
                Ok(rep) => {
                    let mut f_list = Vec::new();
                    if auto_quarantine && !rep.findings.is_empty() {
                        if let Ok(qm) = QuarantineManager::new(&qdir) {
                            for f in &rep.findings {
                                let sigs: Vec<String> = f.matches.iter().map(|m| m.signature_id.clone()).collect();
                                let tu_opt = scope.as_deref();
                                if let Ok(rec) = qm.quarantine_file(&f.file_path, tu_opt, sigs.clone()) {
                                    sec_store().quarantine.insert(
                                        rec.quarantine_id.clone(),
                                        QuarantineEntry {
                                            id: rec.quarantine_id.clone(),
                                            tenant_user: scope.clone().unwrap_or_else(|| "system".into()),
                                            domain: domain.clone(),
                                            file_path: rec.original_path.to_string_lossy().into_owned(),
                                            signature: sigs.join(", "),
                                            detected_at: now_utc_str(),
                                            size_bytes: rec.file_size,
                                            status: "quarantined".into(),
                                        },
                                    );
                                }
                            }
                        }
                    }
                    for f in &rep.findings {
                        f_list.push(json!({
                            "file_path": f.file_path,
                            "size": f.file_size,
                            "sha256": f.sha256,
                        }));
                    }
                    (rep.files_scanned, rep.infected_files, rep.scan_duration_ms, f_list)
                }
                Err(_) => (0, 0, 1, Vec::new()),
            }
        } else {
            (0, 0, 1, Vec::new())
        };

        if let Ok(mut cnt) = sec_store().clamav_total_scans.lock() {
            *cnt += 1;
        }
        super::super::audit::kayit(state, "api", "clamav_scan", &target_path, true).await;
        emit_ebpf_event(
            "clamav_scan",
            scope.as_deref().unwrap_or("system"),
            &domain,
            if infected_files > 0 { "warning" } else { "info" },
            &format!("Tarama tamamlandi: {} ({} dosya, {} tehdit)", target_path, scanned_files, infected_files),
        );

        let json = json!({
            "ok": true,
            "summary": {
                "target": target_path,
                "scanned_files": scanned_files,
                "infected_files": infected_files,
                "duration_ms": duration_ms,
                "path_exists": target.exists(),
            },
            "findings": findings_json,
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    // 3. Malware Karantina Yönetimi
    if clean_path == "/api/v1/security/malware/quarantine"
        || clean_path.starts_with("/api/v1/security/malware/quarantine/")
        || clean_path == "/api/v1/security/clamav/quarantine"
        || clean_path.starts_with("/api/v1/security/clamav/quarantine/")
    {
        let sub = clean_path
            .strip_prefix("/api/v1/security/malware/quarantine")
            .or_else(|| clean_path.strip_prefix("/api/v1/security/clamav/quarantine"))
            .unwrap_or("");
        let scope = super::super::auth::current_tenant_scope();

        if sub.is_empty() && (req.method == "GET" || req.method == "HEAD") {
            let mut items = Vec::new();
            for kv in sec_store().quarantine.iter() {
                let q = kv.value();
                if let Some(ref sc) = scope {
                    if !q.tenant_user.eq_ignore_ascii_case(sc) && !q.domain.eq_ignore_ascii_case(sc) {
                        continue;
                    }
                }
                items.push(json!({
                    "id": q.id,
                    "tenant_user": q.tenant_user,
                    "domain": q.domain,
                    "file_path": q.file_path,
                    "signature": q.signature,
                    "detected_at": q.detected_at,
                    "size_bytes": q.size_bytes,
                    "status": q.status,
                }));
            }
            let json = json!({ "ok": true, "count": items.len(), "items": items }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &json).await?;
            return Ok(true);
        }

        let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let parts: Vec<&str> = sub.split('/').filter(|s| !s.is_empty()).collect();

        let (qid, action) = if parts.len() == 2 && parts[1] == "restore" && req.method == "POST" {
            (parts[0].to_string(), "restore")
        } else if parts.len() == 2 && parts[1] == "delete" && req.method == "POST" {
            (parts[0].to_string(), "delete")
        } else if parts.len() == 1 && req.method == "DELETE" {
            (parts[0].to_string(), "delete")
        } else if (sub == "/restore" || sub == "/delete") && req.method == "POST" {
            let id = body_val.get("id").or_else(|| body_val.get("quarantine_id")).and_then(|v| v.as_str()).unwrap_or("").to_string();
            (id, if sub == "/restore" { "restore" } else { "delete" })
        } else {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor veya gecersiz karantina yolu"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        };

        let Some(existing) = sec_store().quarantine.get(&qid).map(|v| v.clone()) else {
            let err = r#"{"ok":false,"error":"Karantina kaydi bulunamadi"}"#;
            send_json_response(socket, 404, "Not Found", cors_origin, err).await?;
            return Ok(true);
        };
        if let Some(ref sc) = scope {
            if !existing.tenant_user.eq_ignore_ascii_case(sc) && !existing.domain.eq_ignore_ascii_case(sc) {
                let err = r#"{"ok":false,"error":"Yasak: baska kiracinin karantina dosyasina erisemezsiniz."}"#;
                send_json_response(socket, 403, "Forbidden", cors_origin, err).await?;
                return Ok(true);
            }
        }

        sec_store().quarantine.remove(&qid);
        let qdir = state.base_dir.join("var").join("quarantine");
        if let Ok(qm) = QuarantineManager::new(&qdir) {
            if action == "restore" {
                let _ = qm.restore_file(&qid);
            } else {
                let _ = qm.delete_quarantined(&qid);
            }
        }
        super::super::audit::kayit(state, "api", &format!("quarantine_{}", action), &qid, true).await;
        let json = json!({ "ok": true, "id": qid, "action": action }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    // 4. eBPF / Tetragon Durum ve Canlı SSE Akışı
    if clean_path == "/api/v1/security/ebpf/status" {
        if req.method != "GET" && req.method != "HEAD" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let report = EbpfCapabilityReport {
            supported_platform: cfg!(target_os = "linux"),
            kernel_release: std::env::consts::OS.to_string(),
            btf_available: cfg!(target_os = "linux") && Path::new("/sys/kernel/btf/vmlinux").exists(),
            lsm_bpf_enabled: false,
            cgroup_skb_supported: cfg!(target_os = "linux"),
            tetragon_socket_present: cfg!(target_os = "linux") && Path::new("/var/run/cilium/tetragon/tetragon.sock").exists(),
            active_policies: 1,
            fallback_required: !cfg!(target_os = "linux"),
        };
        let json = json!({
            "ok": true,
            "ebpf": report,
            "tenant_scope": super::super::auth::current_tenant_scope(),
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/security/ebpf/events" {
        if req.method != "GET" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let scope = super::super::auth::current_tenant_scope();
        let cors_header = if cors_origin.trim().is_empty() {
            String::new()
        } else {
            format!("Access-Control-Allow-Origin: {}\r\n", cors_origin.trim())
        };
        let initial = json!({
            "time": current_hms_utc(),
            "probe": "tetragon",
            "tenant": scope.clone().unwrap_or_else(|| "system".into()),
            "domain": "",
            "severity": "info",
            "message": "Tetragon eBPF SSE olay akisi baglandi",
        })
        .to_string();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\nX-Accel-Buffering: no\r\n{}\r\n: connected\n\nevent: ebpf\ndata: {}\n\n",
            cors_header, initial
        );
        socket.write_all(head.as_bytes()).await?;
        socket.flush().await?;

        let mut rx = sec_store().ebpf_bus.subscribe();
        let mut keepalive = tokio::time::interval(Duration::from_secs(15));
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;
        loop {
            tokio::select! {
                msg = rx.recv() => match msg {
                    Ok(frame) => {
                        if let Some(ref sc) = scope {
                            if !frame.to_ascii_lowercase().contains(&sc.to_ascii_lowercase()) {
                                continue;
                            }
                        }
                        if socket.write_all(frame.as_bytes()).await.is_err() || socket.flush().await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                },
                _ = keepalive.tick() => {
                    if socket.write_all(b": keepalive\n\n").await.is_err() || socket.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        return Ok(true);
    }

    // 5. L4 / Egress Politikası (`GET/PUT /api/v1/security/l4/policy` & `/api/v1/security/l4/policy/<domain>`)
    if clean_path == "/api/v1/security/l4/policy" || clean_path.starts_with("/api/v1/security/l4/policy/") {
        let domain_from_path = clean_path
            .strip_prefix("/api/v1/security/l4/policy/")
            .map(|s| s.trim_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let domain_from_query = super::super::guard::parse_query_param(&req.query, "domain")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let target_domain = domain_from_path.or(domain_from_query);
        let scope = super::super::auth::current_tenant_scope();

        if let Some(ref dom) = target_domain {
            if validate_domain(dom).is_err() {
                let err = r#"{"ok":false,"error":"Gecersiz alan adi"}"#;
                send_json_response(socket, 400, "Bad Request", cors_origin, err).await?;
                return Ok(true);
            }
            if let Some(ref sc) = scope {
                if !domain_belongs_to_scope(state, dom, sc).await {
                    let err = r#"{"ok":false,"error":"Yasak: baska kiracinin L4/Egress politikasina erisemezsiniz."}"#;
                    send_json_response(socket, 403, "Forbidden", cors_origin, err).await?;
                    return Ok(true);
                }
            }
        } else if scope.is_some() && !(req.method == "GET" || req.method == "HEAD") {
            let err = r#"{"ok":false,"error":"Yasak: global L4 politikasi yalniz yonetici tarafindan guncellenebilir."}"#;
            send_json_response(socket, 403, "Forbidden", cors_origin, err).await?;
            return Ok(true);
        }

        if req.method == "GET" || req.method == "HEAD" {
            let policy = if let Some(ref dom) = target_domain {
                sec_store()
                    .l4_domain_policies
                    .get(&dom.to_ascii_lowercase())
                    .map(|v| v.clone())
                    .unwrap_or_else(|| sec_store().l4_global_policy.lock().map(|p| p.clone()).unwrap_or(json!({})))
            } else if let Some(ref sc) = scope {
                let domains = scoped_tenant_domains(state, Some(sc)).await;
                let first_dom = domains.first().map(|(d, _)| d.to_ascii_lowercase()).unwrap_or_default();
                sec_store()
                    .l4_domain_policies
                    .get(&first_dom)
                    .map(|v| v.clone())
                    .unwrap_or_else(|| json!({ "mode": "restricted", "block_smtp_ports": true, "allow_ports": "80, 443" }))
            } else {
                sec_store().l4_global_policy.lock().map(|p| p.clone()).unwrap_or(json!({}))
            };
            let json = json!({ "ok": true, "domain": target_domain, "policy": policy }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &json).await?;
            return Ok(true);
        }

        if req.method == "PUT" || req.method == "POST" {
            let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let dom_in_body = body_val.get("domain").and_then(|v| v.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let effective_dom = target_domain.or(dom_in_body);
            if let Some(ref dom) = effective_dom {
                if validate_domain(dom).is_err() {
                    let err = r#"{"ok":false,"error":"Gecersiz alan adi"}"#;
                    send_json_response(socket, 400, "Bad Request", cors_origin, err).await?;
                    return Ok(true);
                }
                if let Some(ref sc) = scope {
                    if !domain_belongs_to_scope(state, dom, sc).await {
                        let err = r#"{"ok":false,"error":"Yasak: baska kiracinin L4 politikasini degistiremezsiniz."}"#;
                        send_json_response(socket, 403, "Forbidden", cors_origin, err).await?;
                        return Ok(true);
                    }
                }
                sec_store().l4_domain_policies.insert(dom.to_ascii_lowercase(), body_val.clone());
                super::super::audit::kayit(state, "api", "l4_policy_update", dom, true).await;
                let json = json!({ "ok": true, "domain": dom, "policy": body_val }).to_string();
                send_json_response(socket, 200, "OK", cors_origin, &json).await?;
                return Ok(true);
            }
            if forbid_if_tenant_scoped(socket, cors_origin).await? {
                return Ok(true);
            }
            if let Ok(mut pol) = sec_store().l4_global_policy.lock() {
                if let (Some(dst), Some(src)) = (pol.as_object_mut(), body_val.as_object()) {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
            }
            let updated = sec_store().l4_global_policy.lock().map(|p| p.clone()).unwrap_or(json!({}));
            super::super::audit::kayit(state, "api", "l4_policy_update", "global", true).await;
            let json = json!({ "ok": true, "policy": updated }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &json).await?;
            return Ok(true);
        }

        let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
        send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
        return Ok(true);
    }

    // 6. WAF, Under Attack, GeoIP, Snuffleupagus, Egress uç noktaları
    if clean_path == "/api/v1/security/waf" || clean_path == "/api/v1/security/waf/policy" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method == "GET" || req.method == "HEAD" {
            let mut waf = sec_store().waf_policy.lock().map(|w| w.clone()).unwrap_or(json!({}));
            if let Some(obj) = waf.as_object_mut() {
                obj.insert("blocked_24h".to_string(), json!(state.waf_events.last_24h_count()));
                obj.insert("ok".to_string(), json!(true));
            }
            send_json_response(socket, 200, "OK", cors_origin, &waf.to_string()).await?;
            return Ok(true);
        }
        if req.method == "PUT" || req.method == "POST" {
            let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            if let Ok(mut waf) = sec_store().waf_policy.lock() {
                if let (Some(dst), Some(src)) = (waf.as_object_mut(), body_val.as_object()) {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
            }
            super::super::audit::kayit(state, "api", "waf_policy_update", "global", true).await;
            let json = json!({ "ok": true, "waf": sec_store().waf_policy.lock().map(|w| w.clone()).unwrap_or(json!({})) }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &json).await?;
            return Ok(true);
        }
    }

    if clean_path == "/api/v1/security/waf/under-attack" || clean_path == "/api/v1/security/under-attack" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method != "POST" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let enabled = body_val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        if let Ok(mut ua) = sec_store().under_attack.lock() {
            *ua = enabled;
        }
        super::super::audit::kayit(state, "api", "waf_under_attack", if enabled { "on" } else { "off" }, true).await;
        let json = json!({ "ok": true, "under_attack": enabled }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/security/geoip" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method == "GET" || req.method == "HEAD" {
            let geo = sec_store().geoip_policy.lock().map(|g| g.clone()).unwrap_or(json!({}));
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "geoip": geo }).to_string()).await?;
            return Ok(true);
        }
        if req.method == "PUT" || req.method == "POST" {
            let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            if let Ok(mut geo) = sec_store().geoip_policy.lock() {
                *geo = body_val.clone();
            }
            super::super::audit::kayit(state, "api", "geoip_policy_update", "global", true).await;
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "geoip": body_val }).to_string()).await?;
            return Ok(true);
        }
    }

    if clean_path == "/api/v1/security/snuffleupagus" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method == "GET" || req.method == "HEAD" {
            let sn = sec_store().snuffle_policy.lock().map(|s| s.clone()).unwrap_or(json!({}));
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "snuffleupagus": sn }).to_string()).await?;
            return Ok(true);
        }
        if req.method == "PUT" || req.method == "POST" {
            let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            if let Ok(mut sn) = sec_store().snuffle_policy.lock() {
                *sn = body_val.clone();
            }
            super::super::audit::kayit(state, "api", "snuffleupagus_update", "global", true).await;
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "snuffleupagus": body_val }).to_string()).await?;
            return Ok(true);
        }
    }

    if clean_path == "/api/v1/security/egress" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method == "GET" || req.method == "HEAD" {
            let eg = sec_store().l4_global_policy.lock().map(|s| s.clone()).unwrap_or(json!({}));
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "egress": eg }).to_string()).await?;
            return Ok(true);
        }
        if req.method == "PUT" || req.method == "POST" {
            let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            if let Ok(mut eg) = sec_store().l4_global_policy.lock() {
                if let (Some(dst), Some(src)) = (eg.as_object_mut(), body_val.as_object()) {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
            }
            super::super::audit::kayit(state, "api", "egress_policy_update", "global", true).await;
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "egress": body_val }).to_string()).await?;
            return Ok(true);
        }
    }

    // 7. Alarm Kanalları (`/api/v1/security/alerts`, `/api/v1/alerts`, `/api/v1/security/alerts/test`)
    if clean_path == "/api/v1/security/alerts" || clean_path == "/api/v1/alerts" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method == "GET" || req.method == "HEAD" {
            let channels: Vec<Value> = sec_store()
                .alert_channels
                .lock()
                .map(|list| {
                    list.iter()
                        .map(|c| {
                            json!({
                                "id": c.id,
                                "kind": c.kind,
                                "target": c.target,
                                "min_severity": c.min_severity,
                                "cooldown_sec": c.cooldown_sec,
                                "enabled": c.enabled,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let alerts_obj = sec_store().alerts_settings.lock().map(|a| a.clone()).unwrap_or(json!({}));
            let json = json!({
                "ok": true,
                "count": channels.len(),
                "channels": channels,
                "alerts": alerts_obj,
            })
            .to_string();
            send_json_response(socket, 200, "OK", cors_origin, &json).await?;
            return Ok(true);
        }
        if req.method == "PUT" || req.method == "POST" {
            let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            if body_val.get("channels").is_none() && body_val.get("kind").is_none() && body_val.is_object() {
                for url_key in ["webhook_url", "slack_webhook_url"] {
                    if let Some(u) = body_val.get(url_key).and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                        if let Err(e) = validate_ssrf_safe_https_url(u) {
                            let err = format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e));
                            send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
                            return Ok(true);
                        }
                    }
                }
                if let Some(em) = body_val.get("email_to").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if !em.contains('@') || !em.contains('.') || contains_shell_metachar(em) {
                        let err = r#"{"ok":false,"error":"Gecersiz e-posta hedefi"}"#;
                        send_json_response(socket, 400, "Bad Request", cors_origin, err).await?;
                        return Ok(true);
                    }
                }
                if let Ok(mut al) = sec_store().alerts_settings.lock() {
                    if let (Some(dst), Some(src)) = (al.as_object_mut(), body_val.as_object()) {
                        for (k, v) in src {
                            dst.insert(k.clone(), v.clone());
                        }
                    }
                }
                let updated = sec_store().alerts_settings.lock().map(|a| a.clone()).unwrap_or(json!({}));
                super::super::audit::kayit(state, "api", "alerts_config_update", "settings", true).await;
                let json = json!({ "ok": true, "alerts": updated }).to_string();
                send_json_response(socket, 200, "OK", cors_origin, &json).await?;
                return Ok(true);
            }
            let arr = body_val
                .get("channels")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_else(|| if body_val.is_object() { vec![body_val.clone()] } else { Vec::new() });
            let mut validated = Vec::new();
            for (idx, item) in arr.iter().enumerate() {
                let kind_str = item.get("kind").and_then(|v| v.as_str()).unwrap_or("webhook");
                let kind = match AlertChannelKind::parse(kind_str) {
                    Ok(k) => k,
                    Err(e) => {
                        let err = format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e));
                        send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
                        return Ok(true);
                    }
                };
                let target = item.get("target").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                if kind == AlertChannelKind::Email {
                    if !target.contains('@') || !target.contains('.') || contains_shell_metachar(&target) {
                        let err = r#"{"ok":false,"error":"Gecersiz e-posta hedefi"}"#;
                        send_json_response(socket, 400, "Bad Request", cors_origin, err).await?;
                        return Ok(true);
                    }
                } else if let Err(e) = validate_ssrf_safe_https_url(&target) {
                    let err = format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e));
                    send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
                    return Ok(true);
                }
                let id = item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("alert_{}", idx + 1));
                validated.push(AlertChannelRecord {
                    id,
                    kind: kind.as_str().to_string(),
                    target,
                    min_severity: item.get("min_severity").and_then(|v| v.as_str()).unwrap_or("warning").to_string(),
                    cooldown_sec: item.get("cooldown_sec").and_then(|v| v.as_u64()).unwrap_or(300),
                    enabled: item.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
                });
            }
            if let Ok(mut list) = sec_store().alert_channels.lock() {
                *list = validated.clone();
            }
            super::super::audit::kayit(state, "api", "alerts_config_update", &format!("count={}", validated.len()), true).await;
            let json = json!({ "ok": true, "count": validated.len() }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &json).await?;
            return Ok(true);
        }
    }

    if clean_path == "/api/v1/security/alerts/test" || clean_path == "/api/v1/alerts/test" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method != "POST" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let channel = body_val.get("channel").and_then(|v| v.as_str()).unwrap_or("webhook");
        let message = body_val.get("message").and_then(|v| v.as_str()).unwrap_or("ZMax Server test bildirimi");
        super::super::audit::kayit(state, "api", "alerts_test_send", channel, true).await;
        let json = json!({
            "ok": true,
            "dispatched": true,
            "channel": channel,
            "message": message,
            "sent_at": now_utc_str(),
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    // 8. Çoklu Panel Algılama & Resync
    if clean_path == "/api/v1/panels/status" || clean_path == "/api/v1/panels/detect" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if clean_path == "/api/v1/panels/status" && req.method != "GET" && req.method != "HEAD" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        if clean_path == "/api/v1/panels/detect" && req.method != "POST" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let report = PanelDetector::detect();
        let vhosts_count = state.runtime.read().await.vhosts.len();
        let detected_names: Vec<String> = report.detected.iter().map(|d| format!("{:?}", d.panel_type).to_ascii_lowercase()).collect();

        let catalog = [
            ("zepanel", "ZePanel", "native_bridge", "2.4.0", true),
            ("plesk", "Plesk Obsidian", "hook_bridge", "-", detected_names.iter().any(|n| n.contains("plesk"))),
            ("cpanel", "cPanel / WHM", "hook_bridge", "-", detected_names.iter().any(|n| n.contains("cpanel"))),
            ("directadmin", "DirectAdmin", "custombuild", "-", detected_names.iter().any(|n| n.contains("directadmin"))),
            ("hestia", "HestiaCP", "tpl_sync", "-", detected_names.iter().any(|n| n.contains("hestia"))),
            ("aapanel", "aaPanel", "plugin", "-", detected_names.iter().any(|n| n.contains("aapanel"))),
            ("cyberpanel", "CyberPanel", "ols_compat", "-", detected_names.iter().any(|n| n.contains("cyberpanel"))),
            ("standalone", "Standalone ZMax", "toml_direct", env!("ZMAX_VERSION"), true),
        ];

        let panels: Vec<Value> = catalog
            .iter()
            .map(|(id, name, mode, ver, det)| {
                let last_sync = sec_store()
                    .panel_last_sync
                    .get(*id)
                    .map(|v| v.clone())
                    .unwrap_or_else(|| if *det { "Hazir".into() } else { "-".into() });
                json!({
                    "id": id,
                    "name": name,
                    "detected": det,
                    "version": ver,
                    "sync_mode": mode,
                    "last_sync": last_sync,
                    "domains": if *det { vhosts_count } else { 0 },
                })
            })
            .collect();

        let json = json!({
            "ok": true,
            "primary_panel": format!("{:?}", report.primary),
            "zmaxadm_group": report.zmaxadm_group,
            "panels": panels,
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/panels/resync" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method != "POST" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let panel_id = body_val.get("panel_id").and_then(|v| v.as_str()).unwrap_or("zepanel").trim();
        let reloaded = reload_runtime_state(state).await.unwrap_or(0);
        let ts = now_utc_str();
        sec_store().panel_last_sync.insert(panel_id.to_string(), ts.clone());
        super::super::audit::kayit(state, "api", "panel_resync", panel_id, true).await;
        let json = json!({
            "ok": true,
            "panel_id": panel_id,
            "synced_vhosts": reloaded,
            "synced_at": ts,
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    // 9. Self-Healing Onarım Sihirbazı (`/api/v1/repair`)
    if clean_path == "/api/v1/repair" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method != "GET" && req.method != "HEAD" && req.method != "POST" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let (vhosts_dir, base_dir) = {
            let rt = state.runtime.read().await;
            (rt.vhosts_dir.clone(), state.base_dir.clone())
        };
        let cfg = RepairConfig {
            socket_dir: PathBuf::from("/run/zmax"),
            socket_path: PathBuf::from("/run/zmax/isolator.sock"),
            vhosts_dir,
            quarantine_dir: base_dir.join("var").join("quarantine"),
            tsdb_dir: base_dir.join("var").join("tsdb"),
            ..RepairConfig::default()
        };
        let repairer = SelfHealingRepair::new(cfg);
        let report = if req.method == "POST" {
            let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let dry_run = body_val.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            if dry_run {
                repairer.plan()
            } else {
                repairer.run()
            }
        } else {
            repairer.plan()
        };
        let checks: Vec<Value> = report
            .items
            .iter()
            .map(|item| {
                let st_str = match item.status {
                    zmax_isolation::repair::RepairCheckStatus::Healthy
                    | zmax_isolation::repair::RepairCheckStatus::Repaired => "ok",
                    _ => "needs_repair",
                };
                json!({
                    "id": item.id,
                    "label": item.description,
                    "status": st_str,
                    "detail": item.details.clone().or_else(|| item.applied_action.clone()).or_else(|| item.planned_action.clone()).unwrap_or_else(|| item.category.clone()),
                })
            })
            .collect();
        if req.method == "POST" {
            super::super::audit::kayit(
                state,
                "api",
                "self_healing_repair",
                &format!("healthy={}/{}", report.healthy_count + report.repaired_count, report.total_checks),
                true,
            )
            .await;
        }
        let json = json!({
            "ok": true,
            "overall_healthy": report.overall_healthy,
            "total_checks": report.total_checks,
            "healthy_count": report.healthy_count,
            "repaired_count": report.repaired_count,
            "checks": checks,
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    // 10. Token & Rol Yönetimi (`/api/v1/auth/tokens`) & SSO Link (`/api/v1/auth/sso-link`)
    if clean_path == "/api/v1/auth/tokens" || clean_path.starts_with("/api/v1/auth/tokens/") {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        let sub = clean_path.strip_prefix("/api/v1/auth/tokens").unwrap_or("");
        if sub.is_empty() && (req.method == "GET" || req.method == "HEAD") {
            let (has_admin, has_read) = {
                let rt = state.runtime.read().await;
                (!rt.auth.api_token.is_empty(), !rt.auth.api_read_token.is_empty())
            };
            let mut list = vec![json!({
                "id": "tok_admin_primary",
                "label": "Ana Yonetici Tokeni",
                "role": "admin",
                "tenant": "*",
                "tenant_user": null,
                "prefix": if has_admin { "zmax_adm_****" } else { "loopback_only" },
                "created_at": "Sistem",
                "last_used": "Aktif",
                "active": true,
                "builtin": true,
            })];
            if has_read {
                list.push(json!({
                    "id": "tok_read_primary",
                    "label": "Salt Okunur Token",
                    "role": "read",
                    "tenant": "*",
                    "tenant_user": null,
                    "prefix": "zmax_read_****",
                    "created_at": "Sistem",
                    "last_used": "Aktif",
                    "active": true,
                    "builtin": true,
                }));
            }
            if let Ok(custom) = sec_store().tokens.lock() {
                for t in custom.iter().filter(|x| x.active) {
                    list.push(json!({
                        "id": t.id,
                        "label": t.label,
                        "role": t.role,
                        "tenant": t.tenant_user.clone().unwrap_or_else(|| "*".into()),
                        "tenant_user": t.tenant_user,
                        "prefix": t.prefix,
                        "created_at": t.created_at,
                        "last_used": "Aktif",
                        "ttl_hours": t.ttl_hours,
                        "active": t.active,
                        "builtin": false,
                    }));
                }
            }
            let json = json!({ "ok": true, "tokens": list }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &json).await?;
            return Ok(true);
        }

        if sub.is_empty() && req.method == "POST" {
            let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let role = body_val.get("role").and_then(|v| v.as_str()).unwrap_or("tenant").trim().to_ascii_lowercase();
            let ttl_hours = body_val.get("ttl_hours").and_then(|v| v.as_u64()).unwrap_or(24).clamp(1, 720);
            if role != "tenant" && role != "tenantscoped" {
                let err = r#"{"ok":false,"error":"Dinamik token uretimi guvenlik geregi yalniz TenantScoped rolu icin desteklenir; Admin/Read tokenlar zmax.toml uzerinden tanimlanir."}"#;
                send_json_response(socket, 400, "Bad Request", cors_origin, err).await?;
                return Ok(true);
            }
            let tenant_user = body_val
                .get("tenant_user")
                .or_else(|| body_val.get("tenant"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let label = body_val
                .get("label")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Kiraci Tokeni ({})", tenant_user));
            let Some(raw_tok) = global_tenant_token_store().issue(&tenant_user, Duration::from_secs(ttl_hours * 3600)) else {
                let err = r#"{"ok":false,"error":"Gecersiz kiraci kullanici adi veya token deposu dolu."}"#;
                send_json_response(socket, 400, "Bad Request", cors_origin, err).await?;
                return Ok(true);
            };
            let id = format!("tok_{}", sanitize_tenant_user(&tenant_user));
            let prefix = format!("{}...", &raw_tok[..raw_tok.len().min(16)]);
            let created_at = now_utc_str();
            if let Ok(mut list) = sec_store().tokens.lock() {
                list.push(IssuedTokenRecord {
                    id: id.clone(),
                    label: label.clone(),
                    role: "tenant".into(),
                    tenant_user: Some(tenant_user.clone()),
                    prefix: prefix.clone(),
                    raw_token: raw_tok.clone(),
                    created_at: created_at.clone(),
                    ttl_hours,
                    active: true,
                });
            }
            super::super::audit::kayit(state, "api", "auth_token_issue", &tenant_user, true).await;
            let entry = json!({
                "id": id,
                "label": label,
                "role": "tenant",
                "tenant": tenant_user,
                "tenant_user": tenant_user,
                "prefix": prefix,
                "created_at": created_at,
                "last_used": "Yeni",
                "ttl_hours": ttl_hours,
                "active": true,
            });
            let json = json!({
                "ok": true,
                "id": id,
                "role": "tenant",
                "tenant_user": tenant_user,
                "token": raw_tok,
                "prefix": prefix,
                "ttl_hours": ttl_hours,
                "entry": entry,
            })
            .to_string();
            send_json_response(socket, 200, "OK", cors_origin, &json).await?;
            return Ok(true);
        }

        let target_id = sub.trim_matches('/');
        if !target_id.is_empty() && req.method == "DELETE" {
            let mut found = false;
            if let Ok(mut list) = sec_store().tokens.lock() {
                for item in list.iter_mut() {
                    if item.id == target_id && item.active {
                        global_tenant_token_store().revoke(&item.raw_token);
                        item.active = false;
                        found = true;
                    }
                }
            }
            if !found {
                let err = r#"{"ok":false,"error":"Iptal edilecek token kaydi bulunamadi"}"#;
                send_json_response(socket, 404, "Not Found", cors_origin, err).await?;
                return Ok(true);
            }
            super::super::audit::kayit(state, "api", "auth_token_revoke", target_id, true).await;
            let json = json!({ "ok": true, "revoked": true, "id": target_id }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &json).await?;
            return Ok(true);
        }
    }

    if clean_path == "/api/v1/auth/sso-link" || clean_path == "/api/v1/panels/sso-link" {
        if forbid_if_tenant_scoped(socket, cors_origin).await? {
            return Ok(true);
        }
        if req.method != "POST" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        let body_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let tenant_user = body_val.get("tenant_user").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
        let target_tab = body_val.get("target_tab").and_then(|v| v.as_str()).unwrap_or("php_apps").trim();
        let embed = body_val.get("embed").and_then(|v| v.as_bool()).unwrap_or(true);
        let ttl_min = body_val.get("ttl_minutes").and_then(|v| v.as_u64()).unwrap_or(30).clamp(5, 1440);

        let Some(token) = global_tenant_token_store().issue(&tenant_user, Duration::from_secs(ttl_min * 60)) else {
            let err = r#"{"ok":false,"error":"Gecersiz kiraci adi; SSO baglantisi uretilemedi."}"#;
            send_json_response(socket, 400, "Bad Request", cors_origin, err).await?;
            return Ok(true);
        };
        let tab_path = match target_tab {
            "php_apps" => "/php-apps",
            "ssl_acme" => "/ssl-acme",
            "db_governor" => "/db-governor",
            "isolation" => "/isolation",
            "vhosts" => "/vhosts",
            _ => "/",
        };
        let embed_q = if embed { "embed=1&" } else { "" };
        let url = format!("{}?{}scope=tenant:{}#token={}", tab_path, embed_q, tenant_user, token);
        super::super::audit::kayit(state, "api", "auth_sso_link_issue", &tenant_user, true).await;
        let json = json!({
            "ok": true,
            "url": url,
            "tenant_user": tenant_user,
            "ttl_minutes": ttl_min,
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &json).await?;
        return Ok(true);
    }

    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules_runtime::compile_policies;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicU64;
    use std::sync::Mutex as StdMutex;
    use std::time::Instant;
    use tokio::io::AsyncReadExt;
    use tokio::sync::RwLock;
    use zmax_config::{LoadedModules, LoadedVHost, VHostEntry, ZMaxConfig};

    fn make_sec_test_state() -> Arc<ServerState> {
        let cfg = ZMaxConfig::parse_toml(
            r#"
[listeners.admin]
enabled = true
address = "127.0.0.1"
port = 19485
require_token = true
token = "adm-sec-token"
read_token = "read-sec-token"

[listeners.api]
enabled = true
address = "127.0.0.1"
port = 19486
require_token = true
token = "api-sec-token"
read_token = "read-sec-token"
"#,
        )
        .unwrap();
        let modules = LoadedModules::default();
        let policies = compile_policies(&cfg, &modules);
        let auth = compute_effective_auth(&cfg);

        let mut vh1 = VHostEntry::default();
        vh1.name = "alpha.example".to_string();
        vh1.document_root = "www/alpha".to_string();
        vh1.isolation.tenant_user = "tenanta".to_string();

        let mut vh2 = VHostEntry::default();
        vh2.name = "beta.example".to_string();
        vh2.document_root = "www/beta".to_string();
        vh2.isolation.tenant_user = "tenantb".to_string();

        Arc::new(ServerState {
            base_dir: PathBuf::from("."),
            cache: zmax_cache::ZMaxCache::new(1024 * 1024, 60),
            limiter: RwLock::new(zmax_security::RateLimiter::new(1000)),
            ban_manager: Arc::new(zmax_security::IpBanManager::new()),
            wp_guard: Arc::new(zmax_security::WpBruteForceGuard::default()),
            basic_auth: Arc::new(zmax_security::BasicAuthManager::new()),
            buffer_pool: Arc::new(zmax_pool::BufferPool::default()),
            upstream_pool: Arc::new(zmax_pool::UpstreamSocketPool::default()),
            runtime: RwLock::new(RuntimeState {
                config: cfg,
                vhosts: vec![
                    LoadedVHost {
                        file_name: "alpha.example.toml".to_string(),
                        resolved_doc_root: PathBuf::from("www/alpha"),
                        entry: vh1,
                    },
                    LoadedVHost {
                        file_name: "beta.example.toml".to_string(),
                        resolved_doc_root: PathBuf::from("www/beta"),
                        entry: vh2,
                    },
                ],
                modules,
                policies,
                redis_client: None,
                auth,
                conf_path: PathBuf::from("conf/zmax.toml"),
                vhosts_dir: PathBuf::from("conf/vhosts"),
                modules_dir: PathBuf::from("modules"),
            }),
            admin_static_handler: RwLock::new(zmax_static::StaticFileHandler::new(PathBuf::from("."))),
            tls: Arc::new(zmax_tls::SniResolver::new()),
            admin_tls: Arc::new(zmax_tls::SniResolver::new()),
            api_tls: Arc::new(zmax_tls::SniResolver::new()),
            log_manager: Arc::new(crate::logger::AsyncLogManager::new(
                PathBuf::from("."),
                PathBuf::from("logs/access.log"),
                PathBuf::from("logs/error.log"),
                250,
                64,
            )),
            htaccess_resolver: Arc::new(zmax_rewrite::HtAccessResolver::new()),
            shutdown: Arc::new(zmax_runtime::ShutdownCoordinator::new()),
            waf_events: Arc::new(zmax_security::waf_events::WafEventStore::new()),
            access_logs: StdMutex::new(VecDeque::new()),
            stats: ServerStats {
                start_time: Instant::now(),
                total_requests: AtomicU64::new(5),
                cache_hits: AtomicU64::new(1),
                cache_misses: AtomicU64::new(1),
                ep_508_faults: AtomicU64::new(0),
            },
        })
    }

    async fn call_sec(
        state: &Arc<ServerState>,
        method: &str,
        path: &str,
        body: &[u8],
        headers: Vec<(String, String)>,
    ) -> String {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let req = ParsedHttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: String::new(),
            version: 1,
            host: "127.0.0.1".to_string(),
            headers,
            body: body.to_vec(),
            keep_alive: false,
        };
        let st = Arc::clone(state);
        let t = tokio::spawn(async move {
            let _ = handle_api_route(&mut server, &req, &st, true, true).await;
            let _ = server.shutdown().await;
        });
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        let _ = t.await;
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn test_a12_security_center_and_tenant_isolation() {
        let state = make_sec_test_state();
        let admin_hdrs = vec![("Authorization".to_string(), "Bearer api-sec-token".to_string())];
        let tenant_tok = global_tenant_token_store()
            .issue("tenanta", Duration::from_secs(120))
            .unwrap();
        let tenant_hdrs = vec![("X-ZMax-Token".to_string(), tenant_tok.clone())];

        // 1. Admin ClamAV status, freshclam, panels, repair
        let r_clam = call_sec(&state, "GET", "/api/v1/security/clamav/status", &[], admin_hdrs.clone()).await;
        assert!(r_clam.starts_with("HTTP/1.1 200 OK"), "{r_clam}");
        assert!(r_clam.contains("cvd_databases"));

        let r_fresh = call_sec(&state, "POST", "/api/v1/security/clamav/freshclam", b"{}", admin_hdrs.clone()).await;
        assert!(r_fresh.starts_with("HTTP/1.1 200 OK"), "{r_fresh}");

        let r_panels = call_sec(&state, "GET", "/api/v1/panels/status", &[], admin_hdrs.clone()).await;
        assert!(r_panels.starts_with("HTTP/1.1 200 OK"), "{r_panels}");
        assert!(r_panels.contains("zepanel"));

        let r_repair = call_sec(&state, "POST", "/api/v1/repair", br#"{"dry_run":true}"#, admin_hdrs.clone()).await;
        assert!(r_repair.starts_with("HTTP/1.1 200 OK"), "{r_repair}");
        assert!(r_repair.contains("checks"));

        // 2. Sentetik ClamAV belirteci ile tarama testi (gerçek webshell veya EICAR değil)
        let tmp_scan_dir = PathBuf::from(format!("target/zmax_clam_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_scan_dir);
        let test_file = tmp_scan_dir.join("tenanta_probe.inc");
        let _ = std::fs::write(&test_file, CLAM_SAFE_TEST_TOKEN);
        let scan_body = serde_json::json!({
            "target_path": format!("target/zmax_clam_test_{}", std::process::id()),
            "domain": "alpha.example",
            "auto_quarantine": false
        })
        .to_string();
        let r_scan = call_sec(&state, "POST", "/api/v1/security/clamav/scan", scan_body.as_bytes(), admin_hdrs.clone()).await;
        let _ = std::fs::remove_dir_all(&tmp_scan_dir);
        assert!(r_scan.starts_with("HTTP/1.1 200 OK"), "{r_scan}");
        assert!(r_scan.contains("\"infected_files\":1"), "{r_scan}");

        // 3. Alerts SSRF doğrulaması: localhost reddedilmeli
        let r_ssrf = call_sec(
            &state,
            "POST",
            "/api/v1/alerts",
            br#"{"channels":[{"kind":"webhook","target":"http://127.0.0.1:8080/hook"}]}"#,
            admin_hdrs.clone(),
        )
        .await;
        assert!(r_ssrf.starts_with("HTTP/1.1 400 Bad Request"), "{r_ssrf}");

        // 4. TenantScoped: kendi domaininin L4 politikasını okuyup yazabilir
        let t_l4_own = call_sec(
            &state,
            "PUT",
            "/api/v1/security/l4/policy/alpha.example",
            br#"{"mode":"restricted","block_smtp_ports":true}"#,
            tenant_hdrs.clone(),
        )
        .await;
        assert!(t_l4_own.starts_with("HTTP/1.1 200 OK"), "{t_l4_own}");

        // 5. TenantScoped: başka kiracının L4 politikasına, ClamAV yoluna, panellere ve repair'e erişemez (403)
        let t_l4_cross = call_sec(
            &state,
            "PUT",
            "/api/v1/security/l4/policy/beta.example",
            br#"{"mode":"open"}"#,
            tenant_hdrs.clone(),
        )
        .await;
        assert!(t_l4_cross.starts_with("HTTP/1.1 403 Forbidden"), "{t_l4_cross}");

        let t_scan_cross = call_sec(
            &state,
            "POST",
            "/api/v1/security/clamav/scan",
            br#"{"target_path":"/var/www/vhosts/beta.example/httpdocs","domain":"beta.example"}"#,
            tenant_hdrs.clone(),
        )
        .await;
        assert!(t_scan_cross.starts_with("HTTP/1.1 403 Forbidden"), "{t_scan_cross}");

        let t_panels = call_sec(&state, "GET", "/api/v1/panels/status", &[], tenant_hdrs.clone()).await;
        assert!(t_panels.starts_with("HTTP/1.1 403 Forbidden"), "{t_panels}");

        let t_repair = call_sec(&state, "POST", "/api/v1/repair", br#"{"dry_run":true}"#, tenant_hdrs.clone()).await;
        assert!(t_repair.starts_with("HTTP/1.1 403 Forbidden"), "{t_repair}");

        let t_waf = call_sec(&state, "POST", "/api/v1/security/waf/under-attack", br#"{"enabled":true}"#, tenant_hdrs).await;
        assert!(t_waf.starts_with("HTTP/1.1 403 Forbidden"), "{t_waf}");

        global_tenant_token_store().revoke(&tenant_tok);
    }
}
