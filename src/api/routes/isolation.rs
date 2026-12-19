use super::super::services::isolation_service;
use super::super::*;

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

    if !clean_path.starts_with("/api/v1/isolation") {
        return Ok(false);
    }

    if clean_path == "/api/v1/isolation/status" {
        if req.method != "GET" && req.method != "HEAD" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        isolation_service::get_status(socket, req, state, cors_origin).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/isolation/tenants" {
        if req.method != "GET" && req.method != "HEAD" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        isolation_service::get_tenants(socket, req, state, cors_origin).await?;
        return Ok(true);
    }

    if let Some(raw_domain) = clean_path.strip_prefix("/api/v1/isolation/tenants/") {
        let domain_part = raw_domain.trim_matches('/');
        if domain_part.is_empty() || domain_part.contains('/') {
            let err = r#"{"ok":false,"error":"Gecersiz kiraci alan adi yolu"}"#;
            send_json_response(socket, 400, "Bad Request", cors_origin, err).await?;
            return Ok(true);
        }
        if req.method != "GET" && req.method != "HEAD" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        isolation_service::get_tenant_detail(socket, req, state, domain_part, cors_origin).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/isolation/lvetop" {
        if req.method != "GET" && req.method != "HEAD" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        isolation_service::get_lvetop(socket, req, state, cors_origin).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/isolation/db/top" {
        if req.method != "GET" && req.method != "HEAD" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        isolation_service::get_db_top(socket, req, state, cors_origin).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/isolation/sysctl/audit" {
        if req.method != "POST" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        isolation_service::post_sysctl_audit(socket, req, state, cors_origin).await?;
        return Ok(true);
    }

    if clean_path == "/api/v1/isolation/events" {
        if req.method != "GET" {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, err).await?;
            return Ok(true);
        }
        isolation_service::get_events_sse(socket, req, state, cors_origin).await?;
        return Ok(true);
    }

    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules_runtime::compile_policies;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::sync::Mutex;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::RwLock;
    use zmax_config::{LoadedModules, LoadedVHost, VHostEntry, ZMaxConfig};

    fn make_test_state() -> Arc<ServerState> {
        let cfg = ZMaxConfig::parse_toml(
            r#"
[listeners.admin]
enabled = true
address = "127.0.0.1"
port = 19485
require_token = true
token = "adm-iso-token"
read_token = "read-iso-token"

[listeners.api]
enabled = true
address = "127.0.0.1"
port = 19486
require_token = true
token = "api-iso-token"
read_token = "read-iso-token"
"#,
        )
        .unwrap();

        let modules = LoadedModules::default();
        let policies = compile_policies(&cfg, &modules);
        let auth = compute_effective_auth(&cfg);

        let mut vh1 = VHostEntry::default();
        vh1.name = "alpha.example".to_string();
        vh1.document_root = "www/alpha.example".to_string();

        let mut vh2 = VHostEntry::default();
        vh2.name = "beta.example".to_string();
        vh2.document_root = "www/beta.example".to_string();

        let vhosts = vec![
            LoadedVHost {
                file_name: "alpha.example.toml".to_string(),
                resolved_doc_root: PathBuf::from("www/alpha.example"),
                entry: vh1,
            },
            LoadedVHost {
                file_name: "beta.example.toml".to_string(),
                resolved_doc_root: PathBuf::from("www/beta.example"),
                entry: vh2,
            },
        ];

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
                vhosts,
                modules,
                policies,
                redis_client: None,
                auth,
                conf_path: PathBuf::from("conf/zmax.toml"),
                vhosts_dir: PathBuf::from("conf/vhosts"),
                modules_dir: PathBuf::from("modules"),
            }),
            admin_static_handler: RwLock::new(zmax_static::StaticFileHandler::new(PathBuf::from(
                ".",
            ))),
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
            access_logs: Mutex::new(VecDeque::new()),
            stats: ServerStats {
                start_time: Instant::now(),
                total_requests: AtomicU64::new(42),
                cache_hits: AtomicU64::new(10),
                cache_misses: AtomicU64::new(5),
                ep_508_faults: AtomicU64::new(0),
            },
        })
    }

    async fn call_api(
        state: &Arc<ServerState>,
        method: &str,
        path: &str,
        query: &str,
        headers: Vec<(String, String)>,
    ) -> (bool, String) {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let req = ParsedHttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: query.to_string(),
            version: 1,
            host: "127.0.0.1".to_string(),
            headers,
            body: Vec::new(),
            keep_alive: false,
        };
        let st = Arc::clone(state);
        let task = tokio::spawn(async move {
            let handled = handle_api_route(&mut server, &req, &st, true, true)
                .await
                .unwrap();
            let _ = server.shutdown().await;
            handled
        });
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        let handled = task.await.unwrap();
        (handled, String::from_utf8_lossy(&out).into_owned())
    }

    #[tokio::test]
    async fn test_isolation_a10_endpoints_and_roles() {
        let state = make_test_state();
        let admin_headers = vec![(
            "Authorization".to_string(),
            "Bearer api-iso-token".to_string(),
        )];
        let read_headers = vec![("X-ZMax-Token".to_string(), "read-iso-token".to_string())];

        // 1. Yetkisiz erişim 401
        let (handled, resp) = call_api(&state, "GET", "/api/v1/isolation/status", "", vec![]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "{resp}");

        // 2. GET /api/v1/isolation/status (Admin ve Read rolü)
        for hdrs in [&admin_headers, &read_headers] {
            let (h, r) =
                call_api(&state, "GET", "/api/v1/isolation/status", "", hdrs.clone()).await;
            assert!(h);
            assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
            let body = r.split("\r\n\r\n").nth(1).unwrap();
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(v["ok"], true);
            assert_eq!(v["counts"]["total_vhosts"], 2);
            assert_eq!(v["isolatord"]["socket"], "/run/zmax/isolator.sock");
            assert_eq!(v["profiles"].as_array().unwrap().len(), 4);
        }

        // 3. GET /api/v1/isolation/tenants & /tenants/<domain>
        let (_, resp_tenants) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/tenants",
            "",
            admin_headers.clone(),
        )
        .await;
        assert!(resp_tenants.starts_with("HTTP/1.1 200 OK"), "{resp_tenants}");
        let v_tenants: serde_json::Value =
            serde_json::from_str(resp_tenants.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(v_tenants["count"], 2);
        assert_eq!(v_tenants["tenants"][0]["domain"], "alpha.example");

        let (_, resp_detail) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/tenants/beta.example",
            "",
            read_headers.clone(),
        )
        .await;
        assert!(resp_detail.starts_with("HTTP/1.1 200 OK"), "{resp_detail}");
        assert!(resp_detail.contains(r#""domain":"beta.example""#), "{resp_detail}");

        // Geçersiz domain -> 400, bulunamayan -> 404
        let (_, resp_bad_dom) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/tenants/invalid..domain",
            "",
            admin_headers.clone(),
        )
        .await;
        assert!(resp_bad_dom.starts_with("HTTP/1.1 400 Bad Request"), "{resp_bad_dom}");

        let (_, resp_missing) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/tenants/missing.example",
            "",
            admin_headers.clone(),
        )
        .await;
        assert!(resp_missing.starts_with("HTTP/1.1 404 Not Found"), "{resp_missing}");

        // 4. GET /api/v1/isolation/lvetop & /db/top
        let (_, resp_lve) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/lvetop",
            "sort=cpu&limit=10",
            read_headers.clone(),
        )
        .await;
        assert!(resp_lve.starts_with("HTTP/1.1 200 OK"), "{resp_lve}");
        assert!(resp_lve.contains(r#""sort":"cpu""#), "{resp_lve}");
        assert!(resp_lve.contains(r#""count":2"#), "{resp_lve}");

        let (_, resp_db) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/db/top",
            "",
            read_headers.clone(),
        )
        .await;
        assert!(resp_db.starts_with("HTTP/1.1 200 OK"), "{resp_db}");
        assert!(resp_db.contains(r#""windows":["1s","15s","1m","5m"]"#), "{resp_db}");

        // 5. POST /api/v1/isolation/sysctl/audit -> Read rolü 403, Admin rolü 200, GET -> 405
        let (_, resp_audit_read) = call_api(
            &state,
            "POST",
            "/api/v1/isolation/sysctl/audit",
            "",
            read_headers.clone(),
        )
        .await;
        assert!(resp_audit_read.starts_with("HTTP/1.1 403 Forbidden"), "{resp_audit_read}");

        let (_, resp_audit_get) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/sysctl/audit",
            "",
            admin_headers.clone(),
        )
        .await;
        assert!(resp_audit_get.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp_audit_get}");

        let (_, resp_audit_ok) = call_api(
            &state,
            "POST",
            "/api/v1/isolation/sysctl/audit",
            "",
            admin_headers.clone(),
        )
        .await;
        assert!(resp_audit_ok.starts_with("HTTP/1.1 200 OK"), "{resp_audit_ok}");
        let v_audit: serde_json::Value =
            serde_json::from_str(resp_audit_ok.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(v_audit["ok"], true);
        assert!(v_audit["total_count"].as_u64().unwrap() >= 8);

        // 6. TenantScoped izolasyon kontrolü (sadece alpha_example kiracısı kendi kaydını görebilmeli)
        let tenant_tok = global_tenant_token_store()
            .issue("alpha_example", Duration::from_secs(60))
            .unwrap();
        let tenant_headers = vec![("Authorization".to_string(), format!("Bearer {}", tenant_tok))];

        let (_, resp_scoped_list) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/tenants",
            "",
            tenant_headers.clone(),
        )
        .await;
        assert!(resp_scoped_list.starts_with("HTTP/1.1 200 OK"), "{resp_scoped_list}");
        let v_scoped: serde_json::Value =
            serde_json::from_str(resp_scoped_list.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(v_scoped["count"], 1);
        assert_eq!(v_scoped["tenants"][0]["domain"], "alpha.example");

        let (_, resp_scoped_other) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/tenants/beta.example",
            "",
            tenant_headers.clone(),
        )
        .await;
        assert!(resp_scoped_other.starts_with("HTTP/1.1 403 Forbidden"), "{resp_scoped_other}");

        let (_, resp_scoped_cfg) = call_api(
            &state,
            "GET",
            "/api/v1/config",
            "",
            tenant_headers.clone(),
        )
        .await;
        assert!(resp_scoped_cfg.starts_with("HTTP/1.1 403 Forbidden"), "{resp_scoped_cfg}");
        global_tenant_token_store().revoke(&tenant_tok);
    }

    #[tokio::test]
    async fn test_sse_ticket_and_isolation_events_stream() {
        let state = make_test_state();
        let read_headers = vec![("X-ZMax-Token".to_string(), "read-iso-token".to_string())];

        // 1. Read rolü ile POST /api/v1/auth/sse-ticket tek kullanımlık bilet alabilmeli
        let (_, resp_tkt) = call_api(
            &state,
            "POST",
            "/api/v1/auth/sse-ticket",
            "",
            read_headers.clone(),
        )
        .await;
        assert!(resp_tkt.starts_with("HTTP/1.1 200 OK"), "{resp_tkt}");
        let v_tkt: serde_json::Value =
            serde_json::from_str(resp_tkt.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(v_tkt["ok"], true);
        assert_eq!(v_tkt["expires_in"], 30);
        let ticket = v_tkt["ticket"].as_str().unwrap().to_string();
        assert!(ticket.starts_with("ztkt_"));

        // 2. Bilet normal REST ucunda geçersiz olmalı (yalnız SSE akışında tüketilir)
        let (_, resp_non_sse) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/status",
            &format!("ticket={}", ticket),
            vec![],
        )
        .await;
        assert!(resp_non_sse.starts_with("HTTP/1.1 401 Unauthorized"), "{resp_non_sse}");

        // 3. Bilet ile GET /api/v1/isolation/events akışı başlamalı ve ilk snapshot olayı gelmeli
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/v1/isolation/events".to_string(),
            query: format!("ticket={}", ticket),
            version: 1,
            host: "127.0.0.1".to_string(),
            headers: vec![],
            body: Vec::new(),
            keep_alive: false,
        };
        let st = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            let _ = handle_api_route(&mut server, &req, &st, true, true).await;
        });

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("SSE başlangıç verisi zaman aşımına uğradı")
            .unwrap();
        let chunk = String::from_utf8_lossy(&buf[..n]);
        assert!(chunk.starts_with("HTTP/1.1 200 OK"), "{chunk}");
        assert!(chunk.contains("text/event-stream"), "{chunk}");
        assert!(chunk.contains("event: isolation"), "{chunk}");
        assert!(chunk.contains("status_snapshot"), "{chunk}");

        drop(client);
        server_task.abort();

        // 4. Aynı bilet ikinci kez kullanılmak istenirse 401 dönmeli (tek kullanımlık)
        let (_, resp_reuse) = call_api(
            &state,
            "GET",
            "/api/v1/isolation/events",
            &format!("ticket={}", ticket),
            vec![],
        )
        .await;
        assert!(resp_reuse.starts_with("HTTP/1.1 401 Unauthorized"), "{resp_reuse}");
    }
}
