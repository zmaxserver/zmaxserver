//! # ZMax Evrensel Kontrol API Yönlendiricisi
//! Hosting kontrol panelleri (zPanel, cPanel, Plesk, DirectAdmin, CyberPanel, Hestia, aaPanel vb.)
//! ve dahili WebAdmin UI için ortak REST JSON API katmanı (`/api/v1/*` + `/api/*`).

use crate::modules_runtime::{
    build_redis_client, compile_policies,
    module_category_key,
};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use zmax_config::{
    resolve_path, serialize_vhost_toml, validate_domain,
    LoadedVHost, VHostEntry, ZMaxConfig, KNOWN_PANEL_PORTS,
};
use zmax_httpparser::{
    read_http1_request_buffered, HttpReadError, HttpReadLimits, HttpRequestData,
};
use zmax_obfuscate::zpoly;

pub use crate::core::state::{
    current_hms_utc, AccessLogRecord, RuntimeState, ServerState, ServerStats,
};
use crate::core::state::MAX_IN_MEMORY_LOGS;
pub mod admin_static;
pub mod audit;
pub mod bridge;
pub mod routes;
pub mod services;
use services::vhost_service::{format_vhost_json, merge_vhost_json_patch, write_vhost_atomic_with_rollback};

mod auth;
mod guard;
mod http;

pub use auth::*;
pub use guard::*;
pub use http::*;


pub use crate::config::reload::{
    refresh_tls_certs, reload_runtime_state,
};





/// Hem WebAdmin (`/api/*`) hem Kontrol API (`/api/v1/*`) isteklerini tek noktadan işler.
/// Eşleşen bir API yolu varsa `Ok(true)` döner; WebAdmin statik dosyası sunulacaksa `Ok(false)` döner.
pub async fn handle_api_route<S>(
    socket: &mut S,
    req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    strict_api_only: bool,
    local: bool,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let (cors_origin, expected_token, read_token, require_token, proxy_prefix) = {
        let rt = state.runtime.read().await;
        let (tok, rtok, req_tok, prefix) = if strict_api_only {
            (
                rt.auth.api_token.clone(),
                rt.auth.api_read_token.clone(),
                rt.auth.api_require_token,
                rt.config.listeners.api.proxy_prefix.clone(),
            )
        } else {
            (
                rt.auth.admin_token.clone(),
                rt.auth.admin_read_token.clone(),
                rt.auth.admin_require_token,
                rt.config.listeners.admin.proxy_prefix.clone(),
            )
        };
        (
            rt.config.listeners.api.cors_allow_origin.clone(),
            tok,
            rtok,
            req_tok,
            prefix,
        )
    };

    let req_path = normalize_panel_request_path(&req.path, &proxy_prefix);
    let is_api_or_metrics_path = req_path.starts_with("/api/")
        || req_path == "/metrics"
        || req_path == "/healthz"
        || req_path == "/health"
        || req_path == "/version";
    if !is_api_or_metrics_path && !strict_api_only {
        return Ok(false);
    }

    // CORS Preflight
    if req.method == "OPTIONS" {
        let cors_header = if cors_origin.trim().is_empty() {
            String::new()
        } else {
            format!("Access-Control-Allow-Origin: {}\r\n", cors_origin.trim())
        };
        let resp = format!(
            "HTTP/1.1 204 No Content\r\n{}Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-ZMax-Token, X-ZMax-Purge-Key, X-ZMax-SSE-Ticket, X-ZMax-Tenant\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            cors_header
        );
        socket.write_all(resp.as_bytes()).await?;
        return Ok(true);
    }

    if routes::system::health_version(socket, req, state, &req_path, &cors_origin, strict_api_only).await? {
        return Ok(true);
    }


    // Eski (/api/<ad>) yollar kaldırıldı: kimlik doğrulamadan önce 404 (yalnız /api/v1/*, /metrics, /api/server/reload, /api/reload, /api/config ve /api/version geçerli).
    let clean_req_path = req_path.trim_end_matches('/');
    if req_path.starts_with("/api/")
        && !req_path.starts_with("/api/v1/")
        && clean_req_path != "/api/server/reload"
        && clean_req_path != "/api/reload"
        && clean_req_path != "/api/config"
        && clean_req_path != "/api/config/server"
        && clean_req_path != "/api/listeners"
        && !clean_req_path.starts_with("/api/listeners/")
        && clean_req_path != "/api/extapps"
        && !clean_req_path.starts_with("/api/extapps/")
        && clean_req_path != "/api/livestats"
        && clean_req_path != "/api/version"
        && clean_req_path != "/api/health"
    {
        let err = r#"{"ok":false,"error":"Bilinmeyen veya desteklenmeyen API uc noktasi"}"#;
        send_json_response(socket, 404, "Not Found", &cors_origin, err).await?;
        return Ok(true);
    }

    if guard::api_koruma_engelle(socket, state, &cors_origin).await? {
        return Ok(true);
    }

    // Token kontrolü (yapılandırılmışsa veya dinleyici loopback dışındaysa zorunlu)
    // SSE akışlarında tek kullanımlık bilet (X-ZMax-SSE-Ticket veya ?ticket=) desteklenir.
    let auth_ctx = if req.method.eq_ignore_ascii_case("GET") && is_sse_stream_path(&req_path) {
        if let Some(ticket) = extract_sse_ticket(req) {
            match global_sse_ticket_store().consume(&ticket) {
                Some(entry) => Some((entry.role, entry.tenant_scope)),
                None => None,
            }
        } else {
            authorize_role_with_scope(req, &expected_token, &read_token, require_token, local)
        }
    } else {
        authorize_role_with_scope(req, &expected_token, &read_token, require_token, local)
    };

    let (auth_role, tenant_scope) = match auth_ctx {
        None => {
            guard::kaydet_basarisiz(state).await;
            let err = r#"{"ok":false,"error":"Yetkisiz erisim: Gecerli Bearer, X-ZMax-Token veya SSE bileti gerekli."}"#;
            send_json_response(socket, 401, "Unauthorized", &cors_origin, err).await?;
            return Ok(true);
        }
        Some((AuthRole::Read, _))
            if !read_role_allowed(&req.method, &req_path)
                && !is_sse_ticket_issue_request(&req.method, &req_path) =>
        {
            let err = r#"{"ok":false,"error":"Yasak: okuma rolu bu islem icin yetkili degil, yonetim tokeni gerekli."}"#;
            send_json_response(socket, 403, "Forbidden", &cors_origin, err).await?;
            return Ok(true);
        }
        Some((AuthRole::TenantScoped, _))
            if !tenant_scoped_allowed(&req.method, &req_path)
                && !is_sse_ticket_issue_request(&req.method, &req_path) =>
        {
            let err = r#"{"ok":false,"error":"Yasak: kiraci kapsamli token bu uc nokta icin yetkili degil."}"#;
            send_json_response(socket, 403, "Forbidden", &cors_origin, err).await?;
            return Ok(true);
        }
        Some(ctx) => ctx,
    };

    // Tek kullanımlık SSE bileti üretimi (POST /api/v1/auth/sse-ticket)
    if clean_req_path == "/api/v1/auth/sse-ticket" {
        if !req.method.eq_ignore_ascii_case("POST") {
            let err = r#"{"ok":false,"error":"Yonteme izin verilmiyor (Method Not Allowed)"}"#;
            send_json_response(socket, 405, "Method Not Allowed", &cors_origin, err).await?;
            return Ok(true);
        }
        let scope_for_ticket = tenant_scope.clone().or_else(|| extract_tenant_scope(req));
        let Some((ticket, expires_in)) = global_sse_ticket_store().issue(auth_role, scope_for_ticket.clone()) else {
            let err = r#"{"ok":false,"error":"SSE bilet kapasitesi dolu, lutfen tekrar deneyin."}"#;
            send_json_response(socket, 503, "Service Unavailable", &cors_origin, err).await?;
            return Ok(true);
        };
        let role_str = match auth_role {
            AuthRole::Admin => "admin",
            AuthRole::Read => "read",
            AuthRole::TenantScoped => "tenant",
        };
        let payload = serde_json::json!({
            "ok": true,
            "ticket": ticket,
            "expires_in": expires_in,
            "role": role_str,
            "tenant_scope": scope_for_ticket,
        })
        .to_string();
        send_json_response(socket, 200, "OK", &cors_origin, &payload).await?;
        return Ok(true);
    }

    let handled = AKTIF_TENANT_SCOPE
        .scope(tenant_scope, async {
            if bridge::handle(socket, req, state, &req_path, &cors_origin).await? {
                return Ok::<bool, Box<dyn std::error::Error + Send + Sync>>(true);
            }
            if routes::runtime::handle(socket, req, state, &req_path, &cors_origin).await? {
                return Ok(true);
            }
            if routes::security_center::handle(socket, req, state, &req_path, &cors_origin).await? {
                return Ok(true);
            }
            if routes::system::handle(socket, req, state, &req_path, &cors_origin).await? {
                return Ok(true);
            }
            if routes::security_cache::handle(socket, req, state, &req_path, &cors_origin).await? {
                return Ok(true);
            }
            if routes::logs::handle(socket, req, state, &req_path, &cors_origin).await? {
                return Ok(true);
            }
            if routes::isolation::handle(socket, req, state, &req_path, &cors_origin).await? {
                return Ok(true);
            }
            if routes::vhosts::handle(socket, req, state, &req_path, &cors_origin).await? {
                return Ok(true);
            }
            Ok(false)
        })
        .await?;

    if handled {
        return Ok(true);
    }

    // Eşleşmeyen /api/* ucu
    let err = r#"{"ok":false,"error":"Bilinmeyen veya desteklenmeyen API uc noktasi"}"#;
    send_json_response(socket, 404, "Not Found", &cors_origin, err).await?;
    Ok(true)
}

use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};
use zmax_httpparser::resolve_real_ip;

/// Dahili Evrensel Kontrol API Yöneticisi (Varsayılan: 127.0.0.1:19486)
pub async fn handle_api_connection<S>(
    mut socket: S,
    peer_addr: SocketAddr,
    state: Arc<ServerState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut leftover = Vec::with_capacity(4096);
    let (max_body, trusted_proxies) = {
        let rt = state.runtime.read().await;
        (
            rt.config.security.max_body_size_mb.clamp(1, 64) * 1024 * 1024,
            rt.config.listeners.api.trusted_proxies.clone(),
        )
    };
    let limits = HttpReadLimits {
        max_header_bytes: 64 * 1024,
        max_body_bytes: max_body,
        header_timeout: Duration::from_secs(10),
        body_timeout: Duration::from_secs(15),
    };
    let req = match read_http_request_with_limits(&mut socket, &mut leftover, limits).await {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(err) => {
            send_http_read_error(&mut socket, &err).await;
            return Ok(());
        }
    };
    let real_ip = resolve_real_ip(
        peer_addr.ip(),
        &req.headers,
        "x-forwarded-for",
        &trusted_proxies,
        true,
    );
    let is_local_control = peer_addr.ip().is_loopback() && real_ip.is_loopback();
    if !is_local_control
        && (state.ban_manager.is_banned(peer_addr.ip()) || state.ban_manager.is_banned(real_ip))
    {
        crate::web_engine::write_http_response(
            &mut socket,
            403,
            "Forbidden",
            &[("Content-Type".into(), "text/plain; charset=utf-8".into())],
            b"403 Forbidden - IP Blocked",
            None,
            req.method.eq_ignore_ascii_case("HEAD"),
            false,
            false,
            0,
            None,
            None,
        )
        .await?;
        return Ok(());
    }
    let real_ip = resolve_real_ip(peer_addr.ip(), &req.headers, "x-forwarded-for", &trusted_proxies, true);
    let _ = guard::ISTEMCI_IP.scope(real_ip, handle_api_route(&mut socket, &req, &state, true, is_local_control)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::sync::Mutex;
    use std::time::Instant;
    use tokio::sync::RwLock;
    use zmax_config::LoadedModules;

    #[test]
    fn test_json_extractors() {
        let body = r#"{"domain":"site.com","document_root":"www/site","php_enabled":true,"cache_expire":600,"aliases":["www.site.com","m.site.com"]}"#;
        assert_eq!(
            extract_json_string(body, "domain").as_deref(),
            Some("site.com")
        );
        assert_eq!(
            extract_json_string(body, "document_root").as_deref(),
            Some("www/site")
        );
        assert_eq!(extract_json_bool(body, "php_enabled"), Some(true));
        assert_eq!(extract_json_u64(body, "cache_expire"), Some(600));
        assert_eq!(
            extract_json_string_array(body, "aliases"),
            Some(vec!["www.site.com".to_string(), "m.site.com".to_string()])
        );
    }

    #[test]
    fn test_authorization_check() {
        let req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/v1/status".to_string(),
            query: String::new(),
            version: 1,
            host: "127.0.0.1".to_string(),
            headers: vec![("Authorization".to_string(), "Bearer secret-key".to_string())],
            body: Vec::new(),
            keep_alive: false,
        };
        assert!(is_authorized(&req, "secret-key", true, false));
        assert!(!is_authorized(&req, "wrong-key", true, false));
        assert!(is_authorized(&req, "", false, true));
    }

    #[test]
    fn test_normalize_panel_request_path() {
        assert_eq!(
            normalize_panel_request_path("/v1/zmax/console/api/status", "/v1/zmax/console"),
            "/api/status"
        );
        assert_eq!(
            normalize_panel_request_path("/v1/zmax/console/api/status", "/v1/zmax/console/"),
            "/api/status"
        );
        assert_eq!(
            normalize_panel_request_path("/v1/zmax/console", "/v1/zmax/console"),
            "/"
        );
        assert_eq!(
            normalize_panel_request_path("/v1/zmax/console/", "/v1/zmax/console"),
            "/"
        );
        assert_eq!(
            normalize_panel_request_path("/api/status", "/v1/zmax/console"),
            "/api/status"
        );
        assert_eq!(
            normalize_panel_request_path("/v1/zmax/console2/api/status", "/v1/zmax/console"),
            "/v1/zmax/console2/api/status"
        );
        assert_eq!(
            normalize_panel_request_path("/api/status", ""),
            "/api/status"
        );
        assert_eq!(
            normalize_panel_request_path("/api/status", "/"),
            "/api/status"
        );
    }

    #[tokio::test]
    async fn test_prometheus_metrics_config_ports_and_proxy_prefix_routing() {
        use tokio::io::AsyncReadExt;

        let cfg = ZMaxConfig::parse_toml(
            r#"
[listeners.admin]
enabled = true
address = "127.0.0.1"
port = 19485
ssl = true
tls_cert = "certs/admin.pem"
tls_key = "certs/admin.key"
proxy_prefix = "/v1/zmax/console"
require_token = true
token = "adm-secret-token"

[listeners.api]
enabled = true
address = "127.0.0.1"
port = 19486
ssl = false
proxy_prefix = "/v1/zmax/api"
require_token = true
token = "api-secret-token"
"#,
        )
        .unwrap();

        let modules = LoadedModules::default();
        let policies = compile_policies(&cfg, &modules);
        let auth = compute_effective_auth(&cfg);
        let state = Arc::new(ServerState {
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
                vhosts: Vec::new(),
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
                total_requests: AtomicU64::new(17),
                cache_hits: AtomicU64::new(11),
                cache_misses: AtomicU64::new(6),
                ep_508_faults: AtomicU64::new(0),
            },
        });
        state
            .ban_manager
            .ban("203.0.113.10".parse().unwrap(), "rate limit", 60);

        async fn call_route(
            state: &Arc<ServerState>,
            strict_api_only: bool,
            method: &str,
            path: &str,
            headers: Vec<(String, String)>,
        ) -> (bool, String) {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let req = ParsedHttpRequest {
                method: method.to_string(),
                path: path.to_string(),
                query: String::new(),
                version: 1,
                host: "127.0.0.1".to_string(),
                headers,
                body: Vec::new(),
                keep_alive: false,
            };
            let st = Arc::clone(state);
            let task = tokio::spawn(async move {
                let handled = handle_api_route(&mut server, &req, &st, strict_api_only, true)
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

        // Yetkisiz /metrics talebi 401 dönmeli
        let (handled_unauth, resp_unauth) =
            call_route(&state, true, "GET", "/metrics", Vec::new()).await;
        assert!(handled_unauth);
        assert!(
            resp_unauth.starts_with("HTTP/1.1 401 Unauthorized"),
            "{resp_unauth}"
        );

        // Ön ek soyulmuş Prometheus /metrics (API dinleyici)
        let api_auth = vec![(
            "Authorization".to_string(),
            "Bearer api-secret-token".to_string(),
        )];
        let (handled_metrics, resp_metrics) = call_route(
            &state,
            true,
            "GET",
            "/v1/zmax/api/metrics",
            api_auth.clone(),
        )
        .await;
        assert!(handled_metrics);
        assert!(
            resp_metrics.starts_with("HTTP/1.1 200 OK"),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("zmax_uptime_seconds "),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("zmax_requests_total 17\n"),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("zmax_cache_hits_total 11\n"),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("zmax_cache_misses_total 6\n"),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("zmax_vhosts_loaded 0\n"),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("zmax_modules_loaded 0\n"),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("zmax_banned_ips 1\n"),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("zmax_waf_events_total 0\n"),
            "{resp_metrics}"
        );
        assert!(
            resp_metrics.contains("zmax_waf_blocked_24h 0\n"),
            "{resp_metrics}"
        );

        // WAF olayı kaydedildiğinde /metrics ve /api/v1/status sayaçları yansımalı
        state.waf_events.record_violation(
            &zmax_security::WafViolation::SqlInjection("union select".to_string()),
            "site.test",
            "127.0.0.1",
            "GET",
            "/arama?password=Secret&id=1",
        );
        let (handled_waf_metrics, resp_waf_metrics) = call_route(
            &state,
            true,
            "GET",
            "/v1/zmax/api/metrics",
            api_auth.clone(),
        )
        .await;
        assert!(handled_waf_metrics);
        assert!(
            resp_waf_metrics.contains("zmax_waf_events_total 1\n"),
            "{resp_waf_metrics}"
        );
        assert!(
            resp_waf_metrics.contains("zmax_waf_blocked_24h 1\n"),
            "{resp_waf_metrics}"
        );

        let (handled_waf_status, resp_waf_status) = call_route(
            &state,
            true,
            "GET",
            "/v1/zmax/api/api/v1/status",
            api_auth.clone(),
        )
        .await;
        assert!(handled_waf_status);
        assert!(
            resp_waf_status.contains(r#""waf_events_total":1,"waf_blocked_24h":1"#),
            "{resp_waf_status}"
        );
        assert!(!resp_waf_status.contains("Secret"), "{resp_waf_status}");

        // Panel taraması için /api/v1/metrics (Admin dinleyici + ön ek soyma)
        let adm_auth = vec![("X-ZMax-Token".to_string(), "adm-secret-token".to_string())];
        let (handled_panel_metrics, resp_panel_metrics) = call_route(
            &state,
            false,
            "GET",
            "/v1/zmax/console/api/v1/metrics",
            adm_auth.clone(),
        )
        .await;
        assert!(handled_panel_metrics);
        assert!(
            resp_panel_metrics.contains("zmax_requests_total 17\n"),
            "{resp_panel_metrics}"
        );

        // /api/v1/config ssl ve proxy_prefix alanlarını token/key sızdırmadan dönmeli
        let (handled_cfg, resp_cfg) = call_route(
            &state,
            false,
            "GET",
            "/v1/zmax/console/api/v1/config",
            adm_auth.clone(),
        )
        .await;
        assert!(handled_cfg);
        assert!(
            resp_cfg.contains(r#""ssl":true,"proxy_prefix":"/v1/zmax/console""#),
            "{resp_cfg}"
        );
        assert!(
            resp_cfg.contains(r#""ssl":false,"proxy_prefix":"/v1/zmax/api""#),
            "{resp_cfg}"
        );
        assert!(!resp_cfg.contains("adm-secret-token"));
        assert!(!resp_cfg.contains("api-secret-token"));
        assert!(!resp_cfg.contains("admin.key"));

        // /api/v1/ports tls nesnesini dönmeli
        let (handled_ports, resp_ports) =
            call_route(&state, true, "GET", "/v1/zmax/api/api/v1/ports", api_auth).await;
        assert!(handled_ports);
        assert!(
            resp_ports.contains(r#""tls":{"https":true,"admin":true,"api":false}"#),
            "{resp_ports}"
        );

        // Yeni GET /api/v1/config/server kontrolü
        let (handled_cfg_srv, resp_cfg_srv) = call_route(
            &state,
            false,
            "GET",
            "/v1/zmax/console/api/v1/config/server",
            adm_auth.clone(),
        )
        .await;
        assert!(handled_cfg_srv);
        assert!(resp_cfg_srv.contains(r#""tuning":{"max_connections":10000"#), "{resp_cfg_srv}");
        assert!(resp_cfg_srv.contains(r#""ext_apps":["#), "{resp_cfg_srv}");

        // Yeni GET /api/v1/listeners kontrolü
        let (handled_listeners, resp_listeners) = call_route(
            &state,
            false,
            "GET",
            "/v1/zmax/console/api/v1/listeners",
            adm_auth.clone(),
        )
        .await;
        assert!(handled_listeners);
        assert!(resp_listeners.contains(r#""id":"http_default""#), "{resp_listeners}");
        assert!(resp_listeners.contains(r#""id":"admin_listener""#), "{resp_listeners}");

        // Yeni GET /api/v1/livestats kontrolü
        let (handled_livestats, resp_livestats) = call_route(
            &state,
            false,
            "GET",
            "/v1/zmax/console/api/v1/livestats",
            adm_auth.clone(),
        )
        .await;
        assert!(handled_livestats);
        assert!(resp_livestats.contains(r#""metrics":{"req_rate":"#), "{resp_livestats}");
        assert!(resp_livestats.contains(r#""pools":["#), "{resp_livestats}");

        // [D-06] GET /api/v1/extapps kontrolü
        let (handled_extapps, resp_extapps) = call_route(
            &state,
            false,
            "GET",
            "/v1/zmax/console/api/v1/extapps",
            adm_auth.clone(),
        )
        .await;
        assert!(handled_extapps);
        assert!(resp_extapps.contains(r#""ok":true"#), "{resp_extapps}");
        assert!(resp_extapps.contains(r#""extapps":["#), "{resp_extapps}");

        // [D-13] Salt-okunur uç noktalara POST yapıldığında 405 Method Not Allowed dönmeli
        let (_, resp_post_live) = call_route(
            &state,
            false,
            "POST",
            "/v1/zmax/console/api/v1/livestats",
            adm_auth.clone(),
        )
        .await;
        assert!(resp_post_live.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp_post_live}");

        let (_, resp_post_ports) = call_route(
            &state,
            false,
            "POST",
            "/v1/zmax/console/api/v1/ports",
            adm_auth.clone(),
        )
        .await;
        assert!(resp_post_ports.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp_post_ports}");

        let (_, resp_post_status) = call_route(
            &state,
            false,
            "POST",
            "/v1/zmax/console/api/v1/status",
            adm_auth.clone(),
        )
        .await;
        assert!(resp_post_status.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp_post_status}");

        // Admin kök yolu API olarak yakalanmamalı (statik UI düşmeli), API kökü health dönmeli
        let (handled_admin_root, _) =
            call_route(&state, false, "GET", "/v1/zmax/console", Vec::new()).await;
        assert!(!handled_admin_root);

        let (handled_api_root, resp_api_root) =
            call_route(&state, true, "GET", "/v1/zmax/api", Vec::new()).await;
        assert!(handled_api_root);
        assert!(
            resp_api_root.contains(r#""status":"ok""#),
            "{resp_api_root}"
        );
    }

    #[tokio::test]
    async fn test_vhost_api_crud_full_fields_put_get_equality_and_atomic_rollback() {
        use tokio::io::AsyncReadExt;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let test_dir =
            std::env::temp_dir().join(format!("zmax_test_crud_{}_{}", std::process::id(), nanos));
        let conf_dir = test_dir.join("conf");
        let vhosts_dir = conf_dir.join("vhosts");
        let modules_dir = test_dir.join("modules");
        let www_dir = test_dir.join("www");
        std::fs::create_dir_all(&vhosts_dir).unwrap();
        std::fs::create_dir_all(&modules_dir).unwrap();
        std::fs::create_dir_all(&www_dir).unwrap();

        let conf_path = conf_dir.join("zmax.toml");
        std::fs::write(
            &conf_path,
            r#"
[server]
server_name = "ZMax/Test"

[vhosts_dir]
path = "conf/vhosts"
"#,
        )
        .unwrap();

        let cfg = ZMaxConfig::load_or_default(&conf_path).unwrap();
        let modules = LoadedModules::default();
        let policies = compile_policies(&cfg, &modules);
        let auth = compute_effective_auth(&cfg);

        let state = Arc::new(ServerState {
            base_dir: test_dir.clone(),
            cache: zmax_cache::ZMaxCache::new(1024 * 1024, 60),
            limiter: RwLock::new(zmax_security::RateLimiter::new(1000)),
            ban_manager: Arc::new(zmax_security::IpBanManager::new()),
            wp_guard: Arc::new(zmax_security::WpBruteForceGuard::default()),
            basic_auth: Arc::new(zmax_security::BasicAuthManager::new()),
            buffer_pool: Arc::new(zmax_pool::BufferPool::default()),
            upstream_pool: Arc::new(zmax_pool::UpstreamSocketPool::default()),
            runtime: RwLock::new(RuntimeState {
                config: cfg,
                vhosts: Vec::new(),
                modules,
                policies,
                redis_client: None,
                auth,
                conf_path: conf_path.clone(),
                vhosts_dir: vhosts_dir.clone(),
                modules_dir: modules_dir.clone(),
            }),
            admin_static_handler: RwLock::new(zmax_static::StaticFileHandler::new(
                test_dir.clone(),
            )),
            tls: Arc::new(zmax_tls::SniResolver::new()),
            admin_tls: Arc::new(zmax_tls::SniResolver::new()),
            api_tls: Arc::new(zmax_tls::SniResolver::new()),
            log_manager: Arc::new(crate::logger::AsyncLogManager::new(
                test_dir.clone(),
                test_dir.join("logs/access.log"),
                test_dir.join("logs/error.log"),
                250,
                64,
            )),
            htaccess_resolver: Arc::new(zmax_rewrite::HtAccessResolver::new()),
            shutdown: Arc::new(zmax_runtime::ShutdownCoordinator::new()),
            waf_events: Arc::new(zmax_security::waf_events::WafEventStore::new()),
            access_logs: Mutex::new(VecDeque::new()),
            stats: ServerStats {
                start_time: Instant::now(),
                total_requests: AtomicU64::new(0),
                cache_hits: AtomicU64::new(0),
                cache_misses: AtomicU64::new(0),
                ep_508_faults: AtomicU64::new(0),
            },
        });

        async fn run_api_req(
            state: &Arc<ServerState>,
            method: &str,
            path: &str,
            body: &[u8],
        ) -> (bool, String) {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let req = ParsedHttpRequest {
                method: method.to_string(),
                path: path.to_string(),
                query: String::new(),
                version: 1,
                host: "127.0.0.1".to_string(),
                headers: Vec::new(),
                body: body.to_vec(),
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

        let toml_file = vhosts_dir.join("crud.test.toml");

        // 1. PUT /api/v1/vhosts/crud.test - Tüm alanların yazılması
        let put_body = r#"{
            "document_root": "www/crud.test",
            "aliases": ["www.crud.test"],
            "hotlink_protection": true,
            "allow_ips": ["10.0.0.1/32"],
            "deny_ips": ["192.168.1.100"],
            "waf_enabled": true,
            "wp_brute_force": false,
            "waf_exclude_paths": ["/muaf/yol"],
            "security_headers": true,
            "hsts": true,
            "logging_enabled": true,
            "access_log": "logs/crud_access.log",
            "error_log": "logs/crud_error.log",
            "log_format": "%h %l %u %t \"%r\" %>s %b",
            "max_log_size_mb": 42,
            "also_write_global": false,
            "error_docs_enabled": true,
            "error_docs_dir": "errors",
            "error_docs_pages": {
                "404": "404.html",
                "500": "500.html"
            },
            "rewrite_enabled": true,
            "try_files": true,
            "htaccess": false,
            "rewrite_rules": [
                {
                    "pattern": "^/eski$",
                    "target": "/yeni",
                    "status": 301,
                    "flags": ["L"],
                    "last": true
                }
            ],
            "http2": true,
            "strict_sni": true,
            "tls_min_version": "1.3"
        }"#;

        let (handled, resp) = run_api_req(
            &state,
            "PUT",
            "/api/v1/vhosts/crud.test",
            put_body.as_bytes(),
        )
        .await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains(r#""status":"saved""#), "{resp}");
        assert!(
            toml_file.exists(),
            "vHost TOML dosyası diske yazılmış olmalıdır"
        );

        let original_toml = std::fs::read_to_string(&toml_file).unwrap();
        assert!(!original_toml.is_empty());

        // 2. GET /api/v1/vhosts/crud.test - Geri okuma ve birebir eşitlik
        let (handled_get, resp_get) =
            run_api_req(&state, "GET", "/api/v1/vhosts/crud.test", &[]).await;
        assert!(handled_get);
        assert!(resp_get.starts_with("HTTP/1.1 200 OK"), "{resp_get}");

        let body_json = resp_get.split("\r\n\r\n").nth(1).unwrap();
        let v: serde_json::Value = serde_json::from_str(body_json).unwrap();
        assert_eq!(v["ok"], true);
        let vhost = &v["vhost"];

        assert_eq!(vhost["domain"], "crud.test");
        assert_eq!(vhost["document_root"], "www/crud.test");
        assert_eq!(vhost["hotlink_protection"], true);
        assert_eq!(vhost["security"]["hotlink_protection"], true);
        assert_eq!(vhost["allow_ips"], serde_json::json!(["10.0.0.1/32"]));
        assert_eq!(
            vhost["security"]["allow_ips"],
            serde_json::json!(["10.0.0.1/32"])
        );
        assert_eq!(vhost["deny_ips"], serde_json::json!(["192.168.1.100"]));
        assert_eq!(vhost["waf_enabled"], true);
        assert_eq!(vhost["security"]["waf_enabled"], true);
        assert_eq!(vhost["wp_brute_force"], false);
        assert_eq!(vhost["waf_exclude_paths"], serde_json::json!(["/muaf/yol"]));
        assert_eq!(vhost["security_headers"], true);
        assert_eq!(vhost["headers"]["security_headers"], true);
        assert_eq!(vhost["hsts"], true);
        assert_eq!(vhost["logging_enabled"], true);
        assert_eq!(vhost["access_log"], "logs/crud_access.log");
        assert_eq!(vhost["error_log"], "logs/crud_error.log");
        assert_eq!(vhost["log_format"], "%h %l %u %t \"%r\" %>s %b");
        assert_eq!(vhost["max_log_size_mb"], 42);
        assert_eq!(vhost["also_write_global"], false);
        assert_eq!(vhost["error_docs_enabled"], true);
        assert_eq!(vhost["error_docs_dir"], "errors");
        assert_eq!(vhost["error_docs_pages"]["404"], "404.html");
        assert_eq!(vhost["error_docs_pages"]["500"], "500.html");
        assert_eq!(vhost["rewrite_enabled"], true);
        assert_eq!(vhost["rewrite_rules"][0]["pattern"], "^/eski$");
        assert_eq!(vhost["rewrite_rules"][0]["status"], 301);
        assert_eq!(vhost["http2"], true);
        assert_eq!(vhost["tls_min_version"], "1.3");

        // Aktif çalışma zamanındaki nesne eşitliği
        {
            let rt = state.runtime.read().await;
            let loaded = rt
                .vhosts
                .iter()
                .find(|x| x.entry.name == "crud.test")
                .expect("vHost runtime'da bulunmalıdır");
            assert!(loaded.entry.security.hotlink_protection);
            assert_eq!(loaded.entry.security.allow_ips, vec!["10.0.0.1/32"]);
            assert_eq!(loaded.entry.security.waf_exclude_paths, vec!["/muaf/yol"]);
            assert_eq!(loaded.entry.rewrite.rules.len(), 1);
            assert_eq!(
                loaded.entry.error_docs.pages.get(&404).map(String::as_str),
                Some("404.html")
            );
        }

        // 3. Bozuk JSON durumunda 400 Bad Request ve dosyanın DEĞİŞMEMESİ
        let (handled_bad, resp_bad) =
            run_api_req(&state, "PUT", "/api/v1/vhosts/crud.test", b"{bozuk_json:").await;
        assert!(handled_bad);
        assert!(
            resp_bad.starts_with("HTTP/1.1 400 Bad Request"),
            "{resp_bad}"
        );
        let after_bad_toml = std::fs::read_to_string(&toml_file).unwrap();
        assert_eq!(
            after_bad_toml, original_toml,
            "Bozuk JSON sonrası TOML dosyası asla değişmemelidir"
        );

        // 4. Geçersiz alan (geçersiz IP ACL) durumunda 400 Bad Request ve dosyanın DEĞİŞMEMESİ
        let (handled_inv, resp_inv) = run_api_req(
            &state,
            "PUT",
            "/api/v1/vhosts/crud.test",
            br#"{"allow_ips":["gecersiz_ip_degeri"]}"#,
        )
        .await;
        assert!(handled_inv);
        assert!(
            resp_inv.starts_with("HTTP/1.1 400 Bad Request"),
            "{resp_inv}"
        );
        let after_inv_toml = std::fs::read_to_string(&toml_file).unwrap();
        assert_eq!(
            after_inv_toml, original_toml,
            "Geçersiz alan sonrası TOML dosyası asla değişmemelidir"
        );

        // 5. Path traversal durumunda 400 Bad Request ve dosyanın DEĞİŞMEMESİ
        let (handled_trav, resp_trav) = run_api_req(
            &state,
            "PUT",
            "/api/v1/vhosts/crud.test",
            br#"{"document_root":"../../../etc/passwd"}"#,
        )
        .await;
        assert!(handled_trav);
        assert!(
            resp_trav.starts_with("HTTP/1.1 400 Bad Request"),
            "{resp_trav}"
        );
        let after_trav_toml = std::fs::read_to_string(&toml_file).unwrap();
        assert_eq!(
            after_trav_toml, original_toml,
            "Traversal saldırısı sonrası TOML dosyası asla değişmemelidir"
        );

        // 6. Kısmi Alan Güncellemesi (Patch)
        let patch_body = r#"{"hotlink_protection": false, "security": {"waf_enabled": false}}"#;
        let (handled_patch, resp_patch) = run_api_req(
            &state,
            "PUT",
            "/api/v1/vhosts/crud.test",
            patch_body.as_bytes(),
        )
        .await;
        assert!(handled_patch);
        assert!(resp_patch.starts_with("HTTP/1.1 200 OK"), "{resp_patch}");

        let (handled_patch_get, resp_patch_get) =
            run_api_req(&state, "GET", "/api/v1/vhosts/crud.test", &[]).await;
        assert!(handled_patch_get);
        let patch_json: serde_json::Value =
            serde_json::from_str(resp_patch_get.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let patch_vhost = &patch_json["vhost"];
        assert_eq!(patch_vhost["hotlink_protection"], false);
        assert_eq!(patch_vhost["security"]["waf_enabled"], false);
        // Önceki alanlar korunmuş olmalıdır
        assert_eq!(patch_vhost["allow_ips"], serde_json::json!(["10.0.0.1/32"]));
        assert_eq!(patch_vhost["error_docs_pages"]["404"], "404.html");
        assert_eq!(patch_vhost["rewrite_rules"][0]["pattern"], "^/eski$");

        // 7. [D-07] POST /api/v1/vhosts/crud.test/context ve GET / DELETE
        let ctx_body = r#"{
            "uri": "/app",
            "context_type": "proxy",
            "location": "http://127.0.0.1:8080"
        }"#;
        let (handled_ctx_post, resp_ctx_post) = run_api_req(
            &state,
            "POST",
            "/api/v1/vhosts/crud.test/context",
            ctx_body.as_bytes(),
        )
        .await;
        assert!(handled_ctx_post);
        assert!(resp_ctx_post.starts_with("HTTP/1.1 200 OK"), "{resp_ctx_post}");
        assert!(resp_ctx_post.contains(r#""status":"saved""#), "{resp_ctx_post}");

        let (handled_ctx_get, resp_ctx_get) =
            run_api_req(&state, "GET", "/api/v1/vhosts/crud.test/context", &[]).await;
        assert!(handled_ctx_get);
        assert!(resp_ctx_get.starts_with("HTTP/1.1 200 OK"), "{resp_ctx_get}");
        assert!(resp_ctx_get.contains(r#""uri":"/app""#), "{resp_ctx_get}");

        let del_body = r#"{"uri": "/app"}"#;
        let (handled_ctx_del, resp_ctx_del) = run_api_req(
            &state,
            "DELETE",
            "/api/v1/vhosts/crud.test/context",
            del_body.as_bytes(),
        )
        .await;
        assert!(handled_ctx_del);
        assert!(resp_ctx_del.starts_with("HTTP/1.1 200 OK"), "{resp_ctx_del}");
        assert!(resp_ctx_del.contains(r#""status":"deleted""#), "{resp_ctx_del}");

        // Temizlik
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[tokio::test]
    async fn test_ols_api_parity_endpoints_d06_d08_d09_d12_d13() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let test_dir = std::env::temp_dir().join(format!("zmax_test_parity_{}_{}", std::process::id(), nanos));
        let conf_dir = test_dir.join("conf");
        let vhosts_dir = conf_dir.join("vhosts");
        let modules_dir = test_dir.join("modules");
        let www_dir = test_dir.join("www");
        std::fs::create_dir_all(&vhosts_dir).unwrap();
        std::fs::create_dir_all(&modules_dir).unwrap();
        std::fs::create_dir_all(&www_dir).unwrap();

        let conf_path = conf_dir.join("zmax.toml");
        std::fs::write(
            &conf_path,
            r#"
[server]
server_name = "ZMax/ParityTest"

[vhosts_dir]
path = "conf/vhosts"
"#,
        )
        .unwrap();

        let cfg = ZMaxConfig::load_or_default(&conf_path).unwrap();
        let modules = LoadedModules::default();
        let policies = compile_policies(&cfg, &modules);
        let auth = compute_effective_auth(&cfg);

        let state = Arc::new(ServerState {
            base_dir: test_dir.clone(),
            cache: zmax_cache::ZMaxCache::new(1024 * 1024, 60),
            limiter: RwLock::new(zmax_security::RateLimiter::new(1000)),
            ban_manager: Arc::new(zmax_security::IpBanManager::new()),
            wp_guard: Arc::new(zmax_security::WpBruteForceGuard::default()),
            basic_auth: Arc::new(zmax_security::BasicAuthManager::new()),
            buffer_pool: Arc::new(zmax_pool::BufferPool::default()),
            upstream_pool: Arc::new(zmax_pool::UpstreamSocketPool::default()),
            runtime: RwLock::new(RuntimeState {
                config: cfg,
                vhosts: Vec::new(),
                modules,
                policies,
                redis_client: None,
                auth,
                conf_path: conf_path.clone(),
                vhosts_dir: vhosts_dir.clone(),
                modules_dir: modules_dir.clone(),
            }),
            admin_static_handler: RwLock::new(zmax_static::StaticFileHandler::new(test_dir.clone())),
            tls: Arc::new(zmax_tls::SniResolver::new()),
            admin_tls: Arc::new(zmax_tls::SniResolver::new()),
            api_tls: Arc::new(zmax_tls::SniResolver::new()),
            log_manager: Arc::new(crate::logger::AsyncLogManager::new(
                test_dir.clone(),
                test_dir.join("logs/access.log"),
                test_dir.join("logs/error.log"),
                250,
                64,
            )),
            htaccess_resolver: Arc::new(zmax_rewrite::HtAccessResolver::new()),
            shutdown: Arc::new(zmax_runtime::ShutdownCoordinator::new()),
            waf_events: Arc::new(zmax_security::waf_events::WafEventStore::new()),
            access_logs: Mutex::new(VecDeque::new()),
            stats: ServerStats {
                start_time: Instant::now(),
                total_requests: AtomicU64::new(0),
                cache_hits: AtomicU64::new(0),
                cache_misses: AtomicU64::new(0),
                ep_508_faults: AtomicU64::new(0),
            },
        });

        async fn run_req(
            state: &Arc<ServerState>,
            method: &str,
            path: &str,
            body: &[u8],
        ) -> (bool, String) {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let req = ParsedHttpRequest {
                method: method.to_string(),
                path: path.to_string(),
                query: String::new(),
                version: 1,
                host: "127.0.0.1".to_string(),
                headers: Vec::new(),
                body: body.to_vec(),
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

        // 1. D-06: /api/v1/extapps GET (liste)
        let (handled, resp) = run_req(&state, "GET", "/api/v1/extapps", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains(r#""ok":true"#), "{resp}");
        assert!(resp.contains("lsphp83") || resp.contains("extapps"), "{resp}");

        // 2. D-06 & D-12: POST /api/v1/extapps (yeni harici uygulama ekle ve diske yazıldığını doğrula)
        let new_app = r#"{
            "id": "python_fastapi",
            "name": "Python FastAPI Havuzu",
            "type": "Proxy",
            "address": "127.0.0.1:8000",
            "max_conns": 50,
            "instances": 4,
            "init_timeout": 30,
            "retry_timeout": 5,
            "persist_conn": true,
            "enabled": true
        }"#;
        let (handled, resp) = run_req(&state, "POST", "/api/v1/extapps", new_app.as_bytes()).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains(r#""ok":true"#), "{resp}");

        // D-12: Diske yazıldığını doğrudan zmax.toml içeriğinden doğrula
        let toml_disk = tokio::fs::read_to_string(&conf_path).await.unwrap();
        assert!(toml_disk.contains("python_fastapi"), "zmax.toml içinde python_fastapi bulunamadı: {toml_disk}");

        // 3. D-06: GET /api/v1/extapps/python_fastapi (tekil getirme)
        let (handled, resp) = run_req(&state, "GET", "/api/v1/extapps/python_fastapi", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("Python FastAPI Havuzu"), "{resp}");

        // 4. D-06 & D-12: DELETE /api/v1/extapps/python_fastapi (silme ve disk doğrulaması)
        let (handled, resp) = run_req(&state, "DELETE", "/api/v1/extapps/python_fastapi", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("silindi"), "{resp}");

        let toml_disk_after = tokio::fs::read_to_string(&conf_path).await.unwrap();
        assert!(!toml_disk_after.contains("python_fastapi"), "zmax.toml içinden silinmedi: {toml_disk_after}");

        // 5. D-08 & D-12: DELETE /api/v1/listeners/:id
        // Önce özel bir listener ekle
        let listener_body = r#"{
            "id": "listener_custom_9999",
            "name": "Ozel Test Dinleyici",
            "address": "127.0.0.1",
            "port": 9999,
            "secure": false,
            "protocol": "HTTP/1.1",
            "enabled": true
        }"#;
        let (handled, resp) = run_req(&state, "POST", "/api/v1/listeners", listener_body.as_bytes()).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

        let toml_disk_listener = tokio::fs::read_to_string(&conf_path).await.unwrap();
        assert!(toml_disk_listener.contains("listener_custom_9999"), "zmax.toml listener bulunamadı: {toml_disk_listener}");

        // Özel dinleyiciyi DELETE /api/v1/listeners/:id ile sil
        let (handled, resp) = run_req(&state, "DELETE", "/api/v1/listeners/listener_custom_9999", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("silindi"), "{resp}");

        // Sistem dinleyicisinin silinmesi engellenmeli (400 Bad Request)
        let (handled, resp) = run_req(&state, "DELETE", "/api/v1/listeners/http_default", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(resp.contains("Varsayilan sistem dinleyicisi silinemez"), "{resp}");

        // 6. D-09: /api/v1/server/reload & /api/server/reload (POST -> 200 OK)
        let (handled, resp) = run_req(&state, "POST", "/api/v1/server/reload", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains(r#""status":"reloaded""#), "{resp}");

        let (handled, resp) = run_req(&state, "POST", "/api/server/reload", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains(r#""status":"reloaded""#), "{resp}");

        // 7. D-13: 405 Method Not Allowed denetimleri
        // a) GET /api/v1/server/reload -> 405
        let (handled, resp) = run_req(&state, "GET", "/api/v1/server/reload", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp}");

        // b) POST /api/v1/livestats -> 405
        let (handled, resp) = run_req(&state, "POST", "/api/v1/livestats", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp}");

        // c) POST /api/v1/ports -> 405
        let (handled, resp) = run_req(&state, "POST", "/api/v1/ports", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp}");

        // d) POST /api/v1/status -> 405
        let (handled, resp) = run_req(&state, "POST", "/api/v1/status", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp}");

        // e) DELETE /api/v1/config/server -> 405
        let (handled, resp) = run_req(&state, "DELETE", "/api/v1/config/server", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp}");

        // f) POST /api/version -> 405
        let (handled, resp) = run_req(&state, "POST", "/api/version", &[]).await;
        assert!(handled);
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"), "{resp}");

        // Temizlik
        let _ = std::fs::remove_dir_all(&test_dir);
    }
}
