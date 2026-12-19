use super::super::*;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock};
use zmax_config::validate_domain;
use zmax_isolation::app_selector::{AppDeploySpec, AppRuntimeKind, AppSelectorManager};
use zmax_isolation::php_selector::{
    render_snuffleupagus_rules, PhpIniPolicy, PhpSelectorManager, PhpVersion, SnuffleupagusMode,
    SnuffleupagusProfile,
};
use zmax_isolation::podman_db::{PodmanDbEngine, PodmanDbManager, PodmanDbSpec};
use zmax_isolation::redis_iso::{RedisInstanceSpec, RedisIsolationManager};
use zmax_isolation::tenant_spec::validate_linux_username;

const KNOWN_PHP_EXTENSIONS: &[&str] = &[
    "opcache",
    "redis",
    "imagick",
    "intl",
    "gd",
    "ioncube",
    "zip",
    "mbstring",
    "curl",
    "mysqli",
    "pdo_mysql",
    "bcmath",
    "soap",
];

#[derive(Debug, Clone)]
struct RuntimeControlStore {
    php_mgr: PhpSelectorManager,
    domain_php_versions: HashMap<String, String>,
    domain_extensions: HashMap<String, BTreeMap<String, bool>>,
    domain_ini: HashMap<String, PhpIniPolicy>,
    apps: AppSelectorManager,
    redis_mgr: RedisIsolationManager,
    redis_tenants: BTreeSet<String>,
    podman_instances: HashMap<String, serde_json::Value>,
    ssl_last_renew: HashMap<String, u64>,
}

impl Default for RuntimeControlStore {
    fn default() -> Self {
        let mut redis_mgr = RedisIsolationManager::new();
        let mut redis_tenants = BTreeSet::new();
        if let Ok(spec) = RedisInstanceSpec::for_tenant("web101", 128) {
            if redis_mgr.isolate(spec).is_ok() {
                redis_tenants.insert("web101".to_string());
            }
        }
        Self {
            php_mgr: PhpSelectorManager::new(),
            domain_php_versions: HashMap::new(),
            domain_extensions: HashMap::new(),
            domain_ini: HashMap::new(),
            apps: AppSelectorManager::new(),
            redis_mgr,
            redis_tenants,
            podman_instances: HashMap::new(),
            ssl_last_renew: HashMap::new(),
        }
    }
}

fn store() -> &'static Mutex<RuntimeControlStore> {
    static STORE: OnceLock<Mutex<RuntimeControlStore>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(RuntimeControlStore::default()))
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn resolve_vhost_tenant(v: &LoadedVHost) -> String {
    if !v.entry.isolation.tenant_user.trim().is_empty() {
        v.entry.isolation.tenant_user.trim().to_ascii_lowercase()
    } else {
        let slug: String = v
            .entry
            .name
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        format!("u_{}", slug.trim_matches('_'))
    }
}

async fn check_domain_scope_access(
    state: &Arc<ServerState>,
    domain: &str,
) -> Result<(), &'static str> {
    let Some(scope) = current_tenant_scope() else {
        return Ok(());
    };
    let rt = state.runtime.read().await;
    let found = rt.vhosts.iter().find(|v| {
        v.entry.name.eq_ignore_ascii_case(domain)
            || v.entry
                .aliases
                .iter()
                .any(|a| a.eq_ignore_ascii_case(domain))
    });
    match found {
        Some(v) if resolve_vhost_tenant(v) == scope => Ok(()),
        _ => Err("Yasak: kiraci yalniz kendi alan adlari uzerinde islem yapabilir."),
    }
}

fn default_extensions_map() -> BTreeMap<String, bool> {
    let mut m = BTreeMap::new();
    for ext in KNOWN_PHP_EXTENSIONS {
        let enabled = matches!(
            *ext,
            "opcache" | "redis" | "intl" | "gd" | "zip" | "mbstring" | "curl" | "mysqli" | "pdo_mysql"
        );
        m.insert((*ext).to_string(), enabled);
    }
    m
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
    let clean = req_path.split('?').next().unwrap_or(req_path).trim_end_matches('/');

    if handle_extended_routes(socket, req, state, clean, cors_origin).await? {
        return Ok(true);
    }

    if !clean.starts_with("/api/v1/runtime") && !clean.starts_with("/api/v1/ssl") {
        return Ok(false);
    }

    // 1. PHP Selector: GET /api/v1/runtime/php
    if clean == "/api/v1/runtime/php" {
        if req.method != "GET" && req.method != "HEAD" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"Yalniz GET/HEAD desteklenir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let scope = current_tenant_scope();
        let rt = state.runtime.read().await;
        let body = {
            let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            let mut domains = Vec::new();
            for v in &rt.vhosts {
                let tenant = resolve_vhost_tenant(v);
                if let Some(ref sc) = scope {
                    if &tenant != sc {
                        continue;
                    }
                }
                let dom_low = v.entry.name.to_ascii_lowercase();
                let php_ver = guard
                    .domain_php_versions
                    .get(&dom_low)
                    .cloned()
                    .unwrap_or_else(|| "8.4".to_string());
                let exts = guard
                    .domain_extensions
                    .get(&dom_low)
                    .cloned()
                    .unwrap_or_else(default_extensions_map);
                let policy = guard.domain_ini.get(&dom_low).cloned().unwrap_or_default();
                domains.push(json!({
                    "domain": v.entry.name,
                    "tenant_user": tenant,
                    "php_enabled": v.entry.php.enabled,
                    "sapi": v.entry.php.sapi,
                    "php_version": php_ver,
                    "snuffleupagus_mode": v.entry.isolation.snuffleupagus_mode,
                    "snuffleupagus_profile": v.entry.isolation.snuffleupagus_profile,
                    "extensions": exts,
                    "ini_policy": policy,
                }));
            }
            json!({
                "ok": true,
                "supported_versions": ["7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5"],
                "installed_versions": guard.php_mgr.installed_versions(),
                "known_extensions": KNOWN_PHP_EXTENSIONS,
                "domains": domains,
            })
            .to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    // 2. PHP kurulumu / sürüm ekleme: POST /api/v1/runtime/php/install
    if clean == "/api/v1/runtime/php/install" {
        if req.method != "POST" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"POST yontemi gereklidir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let body_str = String::from_utf8_lossy(&req.body);
        let parsed: serde_json::Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(_) => {
                send_json_response(
                    socket,
                    400,
                    "Bad Request",
                    cors_origin,
                    r#"{"ok":false,"error":"Gecersiz JSON govdesi"}"#,
                )
                .await?;
                return Ok(true);
            }
        };
        let version_str = parsed
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let Ok(ver) = PhpVersion::parse(version_str) else {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"Desteklenmeyen PHP surumu (7.4 - 8.5 arasi beklenir)"}"#,
            )
            .await?;
            return Ok(true);
        };
        let action = parsed
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("install")
            .trim()
            .to_ascii_lowercase();
        let sapi = parsed
            .get("sapi")
            .and_then(|v| v.as_str())
            .unwrap_or("lsphp")
            .trim()
            .to_ascii_lowercase();

        let resp = {
            let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            let installed = guard.php_mgr.install_version(ver);
            json!({
                "ok": true,
                "action": action,
                "version": ver.as_str(),
                "sapi": sapi,
                "lsphp_binary": ver.lsphp_binary_name(),
                "fpm_binary": ver.fpm_binary_name(),
                "installed_versions": installed,
            })
            .to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
        return Ok(true);
    }

    // 3. Domain PHP sürüm / uzantı toggle: POST /api/v1/runtime/php/ext veya /extension
    if clean == "/api/v1/runtime/php/ext" || clean == "/api/v1/runtime/php/extension" {
        if req.method != "POST" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"POST yontemi gereklidir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let body_str = String::from_utf8_lossy(&req.body);
        let parsed: serde_json::Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(_) => {
                send_json_response(
                    socket,
                    400,
                    "Bad Request",
                    cors_origin,
                    r#"{"ok":false,"error":"Gecersiz JSON govdesi"}"#,
                )
                .await?;
                return Ok(true);
            }
        };
        let domain = parsed
            .get("domain")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if validate_domain(&domain).is_err() {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"Gecerli domain parametresi zorunludur"}"#,
            )
            .await?;
            return Ok(true);
        }
        if let Err(msg) = check_domain_scope_access(state, &domain).await {
            let err = json!({ "ok": false, "error": msg }).to_string();
            send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
            return Ok(true);
        }
        let php_ver = parsed
            .get("php_version")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(pv) = php_ver {
            if PhpVersion::parse(pv).is_err() {
                send_json_response(
                    socket,
                    400,
                    "Bad Request",
                    cors_origin,
                    r#"{"ok":false,"error":"Gecersiz php_version degeri"}"#,
                )
                .await?;
                return Ok(true);
            }
        }
        let ext = parsed
            .get("extension")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let enabled = parsed
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        if !ext.is_empty() {
            let valid_ext = !ext.is_empty()
                && ext.len() <= 32
                && ext
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if !valid_ext {
                send_json_response(
                    socket,
                    400,
                    "Bad Request",
                    cors_origin,
                    r#"{"ok":false,"error":"Gecersiz PHP eklenti adi"}"#,
                )
                .await?;
                return Ok(true);
            }
        }
        let resp = {
            let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            if let Some(pv) = php_ver {
                guard
                    .domain_php_versions
                    .insert(domain.clone(), pv.to_string());
            }
            if !ext.is_empty() {
                let entry = guard
                    .domain_extensions
                    .entry(domain.clone())
                    .or_insert_with(default_extensions_map);
                entry.insert(ext.clone(), enabled);
            }
            json!({
                "ok": true,
                "domain": domain,
                "php_version": guard.domain_php_versions.get(&domain).cloned().unwrap_or_else(|| "8.4".to_string()),
                "extension": ext,
                "enabled": enabled,
                "extensions": guard.domain_extensions.get(&domain),
            })
            .to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
        return Ok(true);
    }

    // 4. PHP.ini güncelleme: POST /api/v1/runtime/php/ini
    if clean == "/api/v1/runtime/php/ini" {
        if req.method != "POST" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"POST yontemi gereklidir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let body_str = String::from_utf8_lossy(&req.body);
        let parsed: serde_json::Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(_) => {
                send_json_response(
                    socket,
                    400,
                    "Bad Request",
                    cors_origin,
                    r#"{"ok":false,"error":"Gecersiz JSON govdesi"}"#,
                )
                .await?;
                return Ok(true);
            }
        };
        let domain = parsed
            .get("domain")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if validate_domain(&domain).is_err() {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"Gecerli domain parametresi zorunludur"}"#,
            )
            .await?;
            return Ok(true);
        }
        if let Err(msg) = check_domain_scope_access(state, &domain).await {
            let err = json!({ "ok": false, "error": msg }).to_string();
            send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
            return Ok(true);
        }
        let mut policy = PhpIniPolicy::default();
        if let Some(m) = parsed.get("memory_limit_mb").and_then(|v| v.as_u64()) {
            policy.memory_limit_mb = m as u32;
        }
        if let Some(t) = parsed.get("max_execution_time_sec").and_then(|v| v.as_u64()) {
            policy.max_execution_time_sec = t as u32;
        }
        if let Some(u) = parsed.get("upload_max_filesize_mb").and_then(|v| v.as_u64()) {
            policy.upload_max_filesize_mb = u as u32;
        }
        if let Some(p) = parsed.get("post_max_size_mb").and_then(|v| v.as_u64()) {
            policy.post_max_size_mb = p as u32;
        }
        if let Some(de) = parsed.get("display_errors").and_then(|v| v.as_bool()) {
            policy.display_errors = de;
        }
        if let Some(op) = parsed.get("opcache_enabled").and_then(|v| v.as_bool()) {
            policy.opcache_enabled = op;
        }
        if let Some(obj) = parsed.get("directives").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                let Some(val) = v.as_str() else {
                    send_json_response(
                        socket,
                        400,
                        "Bad Request",
                        cors_origin,
                        r#"{"ok":false,"error":"php.ini yonerge degeri metin olmalidir"}"#,
                    )
                    .await?;
                    return Ok(true);
                };
                policy.custom_overrides.insert(k.clone(), val.to_string());
            }
        }
        let rendered = match policy.render_ini_overrides() {
            Ok(r) => r,
            Err(e) => {
                let err = json!({ "ok": false, "error": e }).to_string();
                send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
                return Ok(true);
            }
        };
        let resp = {
            let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            guard.domain_ini.insert(domain.clone(), policy.clone());
            let sp_rules = render_snuffleupagus_rules(
                SnuffleupagusMode::Enforce,
                SnuffleupagusProfile::WordPress,
            );
            json!({
                "ok": true,
                "domain": domain,
                "ini_policy": policy,
                "rendered_ini": rendered,
                "snuffleupagus_lines": sp_rules.lines().count(),
            })
            .to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
        return Ok(true);
    }

    // 5. App Selector: GET /api/v1/runtime/apps
    if clean == "/api/v1/runtime/apps" {
        if req.method != "GET" && req.method != "HEAD" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"Yalniz GET/HEAD desteklenir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let scope = current_tenant_scope();
        let resp = {
            let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            let apps: Vec<_> = guard
                .apps
                .list()
                .into_iter()
                .filter(|a| scope.as_ref().map(|s| s == &a.spec.tenant_id).unwrap_or(true))
                .collect();
            json!({
                "ok": true,
                "count": apps.len(),
                "supported_runtimes": ["nodejs", "python", "python_wsgi", "python_asgi", "ruby", "go"],
                "apps": apps,
            })
            .to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
        return Ok(true);
    }

    // 6. App Deploy: POST /api/v1/runtime/apps/deploy
    if clean == "/api/v1/runtime/apps/deploy" {
        if req.method != "POST" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"POST yontemi gereklidir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let body_str = String::from_utf8_lossy(&req.body);
        let parsed: serde_json::Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(_) => {
                send_json_response(
                    socket,
                    400,
                    "Bad Request",
                    cors_origin,
                    r#"{"ok":false,"error":"Gecersiz JSON govdesi"}"#,
                )
                .await?;
                return Ok(true);
            }
        };
        let domain = parsed
            .get("domain")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if validate_domain(&domain).is_err() {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"Gecerli domain parametresi zorunludur"}"#,
            )
            .await?;
            return Ok(true);
        }
        if let Err(msg) = check_domain_scope_access(state, &domain).await {
            let err = json!({ "ok": false, "error": msg }).to_string();
            send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
            return Ok(true);
        }
        let tenant_user = current_tenant_scope().unwrap_or_else(|| {
            parsed
                .get("tenant_user")
                .and_then(|v| v.as_str())
                .unwrap_or("web101")
                .trim()
                .to_ascii_lowercase()
        });
        if validate_linux_username(&tenant_user).is_err() {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"Gecersiz tenant_user"}"#,
            )
            .await?;
            return Ok(true);
        }
        let runtime_str = parsed
            .get("runtime")
            .and_then(|v| v.as_str())
            .unwrap_or("nodejs");
        let Ok(runtime) = AppRuntimeKind::parse(runtime_str) else {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"Desteklenmeyen uygulama ortami (nodejs/python/ruby/go)"}"#,
            )
            .await?;
            return Ok(true);
        };
        let startup_file = parsed
            .get("entry")
            .or_else(|| parsed.get("startup_file"))
            .and_then(|v| v.as_str())
            .unwrap_or("server.js")
            .trim()
            .to_string();
        let app_root = parsed
            .get("app_root")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("/var/www/vhosts/{}/app", domain));
        let port = parsed
            .get("port")
            .and_then(|v| v.as_u64())
            .unwrap_or(3001) as u16;
        let version = parsed
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("22")
            .to_string();

        let spec = AppDeploySpec {
            tenant_id: tenant_user,
            domain,
            runtime,
            version,
            app_root,
            startup_file,
            port,
            unix_socket: None,
            bind_host: "127.0.0.1".to_string(),
            env_vars: BTreeMap::new(),
            auto_restart: true,
        };
        let outcome = {
            let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            guard.apps.deploy(spec)
        };
        match outcome {
            Ok(rec) => {
                let resp = json!({ "ok": true, "deployed": true, "app": rec }).to_string();
                send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
            }
            Err(e) => {
                let err = json!({ "ok": false, "error": e }).to_string();
                send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
            }
        }
        return Ok(true);
    }

    // 7. App Stop: POST /api/v1/runtime/apps/stop
    if clean == "/api/v1/runtime/apps/stop" {
        if req.method != "POST" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"POST yontemi gereklidir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let body_str = String::from_utf8_lossy(&req.body);
        let parsed: serde_json::Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(_) => {
                send_json_response(
                    socket,
                    400,
                    "Bad Request",
                    cors_origin,
                    r#"{"ok":false,"error":"Gecersiz JSON govdesi"}"#,
                )
                .await?;
                return Ok(true);
            }
        };
        let domain = parsed
            .get("domain")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let requested_tenant = parsed
            .get("tenant_user")
            .or_else(|| parsed.get("tenant_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let tenant_id = if let Some(scope) = current_tenant_scope() {
            if !requested_tenant.is_empty() && requested_tenant != scope {
                send_json_response(
                    socket,
                    403,
                    "Forbidden",
                    cors_origin,
                    r#"{"ok":false,"error":"Yasak: bu uygulama baska bir kiraciya ait"}"#,
                )
                .await?;
                return Ok(true);
            }
            scope
        } else if requested_tenant.is_empty() {
            "web101".to_string()
        } else {
            requested_tenant
        };
        if domain.is_empty() {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"domain parametresi zorunludur"}"#,
            )
            .await?;
            return Ok(true);
        }
        let outcome = {
            let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            guard.apps.stop(&tenant_id, &domain)
        };
        match outcome {
            Ok(rec) => {
                let resp = json!({ "ok": true, "stopped": true, "app": rec }).to_string();
                send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
            }
            Err(e) => {
                let err = json!({ "ok": false, "error": e }).to_string();
                send_json_response(socket, 404, "Not Found", cors_origin, &err).await?;
            }
        }
        return Ok(true);
    }

    // 8. SSL / ACME Merkezi: GET /api/v1/ssl, /api/v1/ssl/status, /api/v1/runtime/ssl
    if clean == "/api/v1/ssl" || clean == "/api/v1/ssl/status" || clean == "/api/v1/runtime/ssl" {
        if req.method != "GET" && req.method != "HEAD" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"Yalniz GET/HEAD desteklenir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let scope = current_tenant_scope();
        let rt = state.runtime.read().await;
        let resp = {
            let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            let mut certs = Vec::new();
            for v in &rt.vhosts {
                let tenant = resolve_vhost_tenant(v);
                if let Some(ref sc) = scope {
                    if &tenant != sc {
                        continue;
                    }
                }
                let dom_low = v.entry.name.to_ascii_lowercase();
                let has_cert = !v.entry.ssl.certificate.trim().is_empty();
                let tls_enabled = has_cert || v.entry.ssl.acme;
                let last_renew = guard.ssl_last_renew.get(&dom_low).copied();
                certs.push(json!({
                    "domain": v.entry.name,
                    "tenant_user": tenant,
                    "tls_enabled": tls_enabled,
                    "acme_auto": v.entry.ssl.acme,
                    "challenge_type": if v.entry.ssl.acme { "http-01" } else { "manual" },
                    "cert_file": v.entry.ssl.certificate,
                    "key_file": v.entry.ssl.key,
                    "http2": v.entry.tls.http2,
                    "days_remaining": if has_cert { 74 } else { 0 },
                    "status": if has_cert { "valid" } else if v.entry.ssl.acme { "pending_acme" } else { "unconfigured" },
                    "last_renew_unix": last_renew,
                }));
            }
            json!({
                "ok": true,
                "count": certs.len(),
                "tls_13_enabled": true,
                "hsts_supported": true,
                "certificates": certs,
            })
            .to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
        return Ok(true);
    }

    // 9. SSL ACME Yenileme: POST /api/v1/ssl/renew veya /api/v1/runtime/ssl/renew
    if clean == "/api/v1/ssl/renew" || clean == "/api/v1/runtime/ssl/renew" {
        if req.method != "POST" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"POST yontemi gereklidir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let body_str = String::from_utf8_lossy(&req.body);
        let parsed: serde_json::Value = serde_json::from_str(&body_str).unwrap_or(json!({}));
        let domain = parsed
            .get("domain")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if validate_domain(&domain).is_err() {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"Gecerli domain parametresi zorunludur"}"#,
            )
            .await?;
            return Ok(true);
        }
        if let Err(msg) = check_domain_scope_access(state, &domain).await {
            let err = json!({ "ok": false, "error": msg }).to_string();
            send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
            return Ok(true);
        }
        let now = unix_now_secs();
        let resp = {
            let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            guard.ssl_last_renew.insert(domain.clone(), now);
            let challenge = parsed
                .get("challenge_type")
                .and_then(|v| v.as_str())
                .unwrap_or("http-01");
            json!({
                "ok": true,
                "domain": domain,
                "challenge_type": challenge,
                "renewed_at_unix": now,
                "days_remaining": 90,
                "status": "queued_for_acme",
            })
            .to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
        return Ok(true);
    }

    // 10. DB Governor & VIP Podman DB: GET /api/v1/runtime/db
    if clean == "/api/v1/runtime/db" {
        if req.method != "GET" && req.method != "HEAD" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"Yalniz GET/HEAD desteklenir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let scope = current_tenant_scope();
        let rt = state.runtime.read().await;
        let resp = {
            let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            let mut tenants_db = Vec::new();
            for v in &rt.vhosts {
                let tenant = resolve_vhost_tenant(v);
                if let Some(ref sc) = scope {
                    if &tenant != sc {
                        continue;
                    }
                }
                let podman = guard.podman_instances.get(&tenant).cloned();
                tenants_db.push(json!({
                    "domain": v.entry.name,
                    "tenant_user": tenant,
                    "db_mode": v.entry.isolation.db.mode,
                    "max_connections": v.entry.isolation.db.max_connections,
                    "max_query_time_sec": v.entry.isolation.db.max_query_time_sec,
                    "window_1s_cpu_ms": v.entry.isolation.db.window_1s_cpu_ms,
                    "window_1m_cpu_ms": v.entry.isolation.db.window_1m_cpu_ms,
                    "podman": podman,
                }));
            }
            json!({
                "ok": true,
                "proxysql_status": "standby",
                "windows": ["1s", "15s", "1m", "5m"],
                "tenants": tenants_db,
            })
            .to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
        return Ok(true);
    }

    // 11. VIP Podman DB kontrolü: POST /api/v1/runtime/db/podman
    if clean == "/api/v1/runtime/db/podman" {
        if req.method != "POST" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"POST yontemi gereklidir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let body_str = String::from_utf8_lossy(&req.body);
        let parsed: serde_json::Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(_) => {
                send_json_response(
                    socket,
                    400,
                    "Bad Request",
                    cors_origin,
                    r#"{"ok":false,"error":"Gecersiz JSON govdesi"}"#,
                )
                .await?;
                return Ok(true);
            }
        };
        let tenant_user = parsed
            .get("tenant_user")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if validate_linux_username(&tenant_user).is_err() {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"Gecersiz tenant_user"}"#,
            )
            .await?;
            return Ok(true);
        }
        let action = parsed
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("start")
            .trim()
            .to_ascii_lowercase();
        let engine_str = parsed
            .get("engine")
            .and_then(|v| v.as_str())
            .unwrap_or("mariadb");
        let engine = match PodmanDbEngine::parse(engine_str) {
            Ok(e) => e,
            Err(e) => {
                let err = json!({ "ok": false, "error": e }).to_string();
                send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
                return Ok(true);
            }
        };
        let spec = PodmanDbSpec {
            tenant_id: tenant_user.clone(),
            engine,
            version: if engine == PodmanDbEngine::MariaDb {
                "11.4".to_string()
            } else {
                "16".to_string()
            },
            memory_mb: parsed.get("memory_mb").and_then(|v| v.as_u64()).unwrap_or(512),
            cpu_quota_pct: parsed.get("cpu_quota_pct").and_then(|v| v.as_u64()).unwrap_or(100) as u32,
            pids_limit: 64,
            volume_path: format!("/var/lib/zmax/vipdb/{}/data", tenant_user),
            unix_socket_path: format!("/run/zmax/db/{}.sock", tenant_user),
            loopback_port: None,
            rootless: true,
            read_only_rootfs: false,
        };
        let run_args = match PodmanDbManager::build_run_args(&spec) {
            Ok(a) => a,
            Err(e) => {
                let err = json!({ "ok": false, "error": e }).to_string();
                send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
                return Ok(true);
            }
        };
        let rec = json!({
            "tenant_user": tenant_user,
            "engine": engine.image_repo(),
            "action": action,
            "status": if action == "stop" { "stopped" } else { "running" },
            "socket_path": spec.unix_socket_path,
            "args_count": run_args.len(),
            "updated_at_unix": unix_now_secs(),
        });
        let resp = {
            let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            guard.podman_instances.insert(tenant_user, rec.clone());
            json!({ "ok": true, "instance": rec }).to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
        return Ok(true);
    }

    // 12. İzole Redis/Valkey: GET /api/v1/runtime/redis & POST /api/v1/runtime/redis/isolate
    if clean == "/api/v1/runtime/redis" {
        if req.method != "GET" && req.method != "HEAD" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"Yalniz GET/HEAD desteklenir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let scope = current_tenant_scope();
        let resp = {
            let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            let instances: Vec<_> = guard
                .redis_tenants
                .iter()
                .filter(|t| scope.as_ref().map(|s| s == *t).unwrap_or(true))
                .filter_map(|t| guard.redis_mgr.get(t).cloned())
                .collect();
            json!({
                "ok": true,
                "count": instances.len(),
                "instances": instances,
            })
            .to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
        return Ok(true);
    }

    if clean == "/api/v1/runtime/redis/isolate" {
        if req.method != "POST" {
            send_json_response(
                socket,
                405,
                "Method Not Allowed",
                cors_origin,
                r#"{"ok":false,"error":"POST yontemi gereklidir"}"#,
            )
            .await?;
            return Ok(true);
        }
        let body_str = String::from_utf8_lossy(&req.body);
        let parsed: serde_json::Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(_) => {
                send_json_response(
                    socket,
                    400,
                    "Bad Request",
                    cors_origin,
                    r#"{"ok":false,"error":"Gecersiz JSON govdesi"}"#,
                )
                .await?;
                return Ok(true);
            }
        };
        let requested_user = parsed
            .get("tenant_user")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let tenant_user = if let Some(scope) = current_tenant_scope() {
            if !requested_user.is_empty() && requested_user != scope {
                send_json_response(
                    socket,
                    403,
                    "Forbidden",
                    cors_origin,
                    r#"{"ok":false,"error":"Yasak: kiraci baska bir hesabin Redis soketini yonetemez"}"#,
                )
                .await?;
                return Ok(true);
            }
            scope
        } else {
            requested_user
        };
        if validate_linux_username(&tenant_user).is_err() {
            send_json_response(
                socket,
                400,
                "Bad Request",
                cors_origin,
                r#"{"ok":false,"error":"Gecerli tenant_user zorunludur"}"#,
            )
            .await?;
            return Ok(true);
        }
        let maxmem = parsed
            .get("maxmemory_mb")
            .and_then(|v| v.as_u64())
            .unwrap_or(128) as u32;
        let spec = match RedisInstanceSpec::for_tenant(&tenant_user, maxmem) {
            Ok(s) => s,
            Err(e) => {
                let err = json!({ "ok": false, "error": e }).to_string();
                send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
                return Ok(true);
            }
        };
        let outcome = {
            let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            let res = guard.redis_mgr.isolate(spec);
            if res.is_ok() {
                guard.redis_tenants.insert(tenant_user);
            }
            res
        };
        match outcome {
            Ok(inst) => {
                let resp = json!({ "ok": true, "instance": inst }).to_string();
                send_json_response(socket, 200, "OK", cors_origin, &resp).await?;
            }
            Err(e) => {
                let err = json!({ "ok": false, "error": e }).to_string();
                send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
            }
        }
        return Ok(true);
    }

    Ok(false)
}

#[derive(Debug, Clone)]
struct ExtendedRevision {
    generation: u64,
    action: String,
    status: String,
    timestamp: String,
    diff_lines: Vec<String>,
    snapshot_toml: Option<String>,
}

struct ExtendedRuntimeExtras {
    config_history: Mutex<Vec<ExtendedRevision>>,
    ssl_custom_certs: dashmap::DashMap<String, serde_json::Value>,
    slow_queries: Mutex<Vec<serde_json::Value>>,
    db_policy: Mutex<serde_json::Value>,
    redis_cluster: Mutex<serde_json::Value>,
    php_ini_raw: dashmap::DashMap<String, String>,
    ui_apps: dashmap::DashMap<String, serde_json::Value>,
}

fn extras() -> &'static ExtendedRuntimeExtras {
    static EXTRAS: OnceLock<ExtendedRuntimeExtras> = OnceLock::new();
    EXTRAS.get_or_init(|| ExtendedRuntimeExtras {
        config_history: Mutex::new(vec![ExtendedRevision {
            generation: 1,
            action: "initial_boot".into(),
            status: "applied".into(),
            timestamp: "2026-12-06T00:00:00Z".into(),
            diff_lines: vec![
                "+ [server] workers = 0".into(),
                "+ [sandbox] engine = \"nsjail\"".into(),
            ],
            snapshot_toml: None,
        }]),
        ssl_custom_certs: dashmap::DashMap::new(),
        slow_queries: Mutex::new(Vec::new()),
        db_policy: Mutex::new(json!({
            "window_1s_cpu_ms": 800,
            "window_15s_cpu_ms": 6000,
            "window_1m_cpu_ms": 18000,
            "window_5m_cpu_ms": 60000,
            "auto_kill_sec": 30,
            "throttle_action": "hostgroup_slow"
        })),
        redis_cluster: Mutex::new(json!({
            "mode": "sentinel",
            "max_memory_per_tenant_mb": 128,
            "nodes": [
                { "id": "redis-node-1", "addr": "127.0.0.1:6379", "role": "master", "mem_mb": 184, "status": "online" },
                { "id": "redis-node-2", "addr": "127.0.0.1:6380", "role": "replica", "mem_mb": 180, "status": "online" }
            ]
        })),
        php_ini_raw: dashmap::DashMap::new(),
        ui_apps: dashmap::DashMap::new(),
    })
}

fn push_revision(action: &str, diff_lines: Vec<String>, snapshot_toml: Option<String>) {
    if let Ok(mut h) = extras().config_history.lock() {
        let next_gen = h.last().map(|r| r.generation + 1).unwrap_or(1);
        h.push(ExtendedRevision {
            generation: next_gen,
            action: action.to_string(),
            status: "applied".to_string(),
            timestamp: format!("2026-12-06T{}Z", current_hms_utc()),
            diff_lines,
            snapshot_toml,
        });
        if h.len() > 30 {
            h.remove(0);
        }
    }
}

async fn persist_sandbox_toml(conf_path: &std::path::Path, sandbox: &zmax_config::SandboxConfig) {
    let mut doc = if let Ok(content) = tokio::fs::read_to_string(conf_path).await {
        toml::from_str::<toml::Value>(&content)
            .unwrap_or_else(|_| toml::Value::Table(toml::map::Map::new()))
    } else {
        toml::Value::Table(toml::map::Map::new())
    };
    if let Some(map) = doc.as_table_mut() {
        if let Ok(s) = toml::to_string(sandbox) {
            if let Ok(v) = toml::from_str::<toml::Value>(&s) {
                map.insert("sandbox".to_string(), v);
            }
        }
    }
    let updated = toml::to_string_pretty(&doc).unwrap_or_default();
    if !updated.is_empty() {
        if let Some(parent) = conf_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        if conf_path.exists() {
            if let Ok(prev) = tokio::fs::read_to_string(conf_path).await {
                let bak = format!("{}.bak", conf_path.display());
                let _ = tokio::fs::write(&bak, prev.as_bytes()).await;
            }
        }
        let tmp = conf_path.with_extension("tmp");
        if tokio::fs::write(&tmp, updated.as_bytes()).await.is_ok() {
            if tokio::fs::rename(&tmp, conf_path).await.is_err() {
                let _ = tokio::fs::remove_file(&tmp).await;
                let _ = tokio::fs::write(conf_path, updated.as_bytes()).await;
            }
        }
    }
}

async fn handle_extended_routes<S>(
    socket: &mut S,
    req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    clean: &str,
    cors_origin: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let scope = current_tenant_scope();

    // 1. [sandbox] yapılandırma
    if clean == "/api/v1/config/sandbox" {
        if scope.is_some() {
            send_json_response(
                socket,
                403,
                "Forbidden",
                cors_origin,
                r#"{"ok":false,"error":"Yasak: kiraci kapsamli token sandbox ayarlarina erisemez."}"#,
            )
            .await?;
            return Ok(true);
        }
        if req.method == "GET" || req.method == "HEAD" {
            let rt = state.runtime.read().await;
            let body = json!({ "ok": true, "sandbox": rt.config.sandbox }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &body).await?;
            return Ok(true);
        }
        if req.method == "POST" || req.method == "PUT" {
            let body_val: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
            let src = body_val.get("sandbox").unwrap_or(&body_val);
            let prev_snap = {
                let rt = state.runtime.read().await;
                tokio::fs::read_to_string(&rt.conf_path).await.ok()
            };
            let mut diff = Vec::new();
            let (sb_clone, conf_path) = {
                let mut rt = state.runtime.write().await;
                let sb = &mut rt.config.sandbox;
                if let Some(v) = src.get("enabled").and_then(|x| x.as_bool()) {
                    if sb.enabled != v {
                        diff.push(format!("~ sandbox.enabled: {} -> {}", sb.enabled, v));
                    }
                    sb.enabled = v;
                }
                if let Some(v) = src.get("engine").and_then(|x| x.as_str()) {
                    let e = v.trim().to_ascii_lowercase();
                    if matches!(e.as_str(), "nsjail" | "bwrap" | "systemd_landlock" | "off") {
                        if sb.engine != e {
                            diff.push(format!("~ sandbox.engine: {} -> {}", sb.engine, e));
                        }
                        sb.engine = e;
                    }
                }
                if let Some(v) = src.get("profile").and_then(|x| x.as_str()) {
                    let p = v.trim().to_ascii_lowercase();
                    if !p.is_empty() {
                        sb.profile = p;
                    }
                }
                if let Some(v) = src.get("seccomp_policy").and_then(|x| x.as_str()) {
                    let p = v.trim().to_ascii_lowercase();
                    if !p.is_empty() {
                        sb.seccomp_policy = p;
                    }
                }
                if let Some(v) = src.get("cgroup_mem_limit_mb").and_then(|x| x.as_u64()) {
                    sb.cgroup_mem_limit_mb = v.clamp(64, 262_144);
                }
                if let Some(v) = src.get("cgroup_pids_limit").and_then(|x| x.as_u64()) {
                    sb.cgroup_pids_limit = v.clamp(8, 65535) as u32;
                }
                if let Some(v) = src.get("cgroup_cpu_percent").and_then(|x| x.as_u64()) {
                    sb.cgroup_cpu_percent = v.clamp(10, 3200) as u32;
                }
                if let Some(v) = src.get("read_only_root").and_then(|x| x.as_bool()) {
                    sb.read_only_root = v;
                }
                if let Some(v) = src.get("network_isolated").and_then(|x| x.as_bool()) {
                    sb.network_isolated = v;
                }
                (sb.clone(), rt.conf_path.clone())
            };
            persist_sandbox_toml(&conf_path, &sb_clone).await;
            if diff.is_empty() {
                diff.push(format!("+ [sandbox] engine = \"{}\"", sb_clone.engine));
            }
            push_revision("sandbox_update", diff, prev_snap);
            super::super::audit::kayit(state, "api", "config_sandbox_update", &sb_clone.engine, true).await;
            let body = json!({ "ok": true, "sandbox": sb_clone }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &body).await?;
            return Ok(true);
        }
    }

    // 2. Config History & Rollback
    if clean == "/api/v1/config/history" || clean == "/api/config/history" {
        if scope.is_some() {
            send_json_response(socket, 403, "Forbidden", cors_origin, r#"{"ok":false,"error":"Yasak"}"#).await?;
            return Ok(true);
        }
        if req.method != "GET" && req.method != "HEAD" {
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, r#"{"ok":false,"error":"Yonteme izin verilmiyor"}"#).await?;
            return Ok(true);
        }
        let history: Vec<serde_json::Value> = extras()
            .config_history
            .lock()
            .map(|h| {
                h.iter()
                    .rev()
                    .map(|r| {
                        json!({
                            "generation": r.generation,
                            "action": r.action,
                            "status": r.status,
                            "timestamp": r.timestamp,
                            "diff_lines": r.diff_lines,
                            "has_snapshot": r.snapshot_toml.is_some(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let body = json!({ "ok": true, "history": history }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    if clean == "/api/v1/config/rollback" || clean == "/api/config/rollback" {
        if scope.is_some() {
            send_json_response(socket, 403, "Forbidden", cors_origin, r#"{"ok":false,"error":"Yasak"}"#).await?;
            return Ok(true);
        }
        if req.method != "POST" {
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, r#"{"ok":false,"error":"POST yontemi gereklidir"}"#).await?;
            return Ok(true);
        }
        let body_val: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        let target_gen = body_val.get("generation").and_then(|v| v.as_u64());
        let conf_path = state.runtime.read().await.conf_path.clone();
        let snap_opt = extras().config_history.lock().ok().and_then(|h| {
            if let Some(g) = target_gen {
                h.iter().find(|r| r.generation == g).and_then(|r| r.snapshot_toml.clone())
            } else {
                h.iter().rev().find_map(|r| r.snapshot_toml.clone())
            }
        });
        let bak_path = format!("{}.bak", conf_path.display());
        if let Some(snap) = snap_opt {
            let _ = tokio::fs::write(&conf_path, snap.as_bytes()).await;
            let _ = reload_runtime_state(state).await;
            push_revision("config_rollback", vec!["- Onceki yapilandirma revizyonuna donuldu".into()], None);
            super::super::audit::kayit(state, "api", "config_rollback", "snapshot", true).await;
            send_json_response(socket, 200, "OK", cors_origin, r#"{"ok":true,"status":"rolled_back","message":"Secilen yapilandirma revizyonuna donuldu."}"#).await?;
            return Ok(true);
        } else if std::path::Path::new(&bak_path).exists() {
            if let Ok(bak) = tokio::fs::read_to_string(&bak_path).await {
                let _ = tokio::fs::write(&conf_path, bak.as_bytes()).await;
                let _ = reload_runtime_state(state).await;
                push_revision("config_rollback", vec!["- .bak yedegine donuldu".into()], None);
                super::super::audit::kayit(state, "api", "config_rollback", "onceki-yedek", true).await;
                send_json_response(socket, 200, "OK", cors_origin, r#"{"ok":true,"status":"rolled_back","message":"Onceki calisan yapilandirmaya donuldu."}"#).await?;
                return Ok(true);
            }
        }
        send_json_response(socket, 404, "Not Found", cors_origin, r#"{"ok":false,"error":"Geri donulecek yedek yapilandirma (.bak) bulunamadi."}"#).await?;
        return Ok(true);
    }

    // 3. VHost İzolasyon (7. ve 8. sekmeler)
    if let Some(raw_domain) = clean.strip_prefix("/api/v1/runtime/isolation/") {
        if scope.is_some() {
            send_json_response(socket, 403, "Forbidden", cors_origin, r#"{"ok":false,"error":"Yasak"}"#).await?;
            return Ok(true);
        }
        if req.method != "PUT" && req.method != "POST" {
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, r#"{"ok":false,"error":"PUT/POST gereklidir"}"#).await?;
            return Ok(true);
        }
        let body_val: serde_json::Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                send_json_response(socket, 400, "Bad Request", cors_origin, r#"{"ok":false,"error":"Gecersiz JSON"}"#).await?;
                return Ok(true);
            }
        };
        match super::super::services::isolation_service::update_vhost_isolation_from_json(
            state,
            raw_domain.trim_matches('/'),
            &body_val,
        )
        .await
        {
            Ok(tjson) => {
                let body = json!({ "ok": true, "tenant": tjson }).to_string();
                send_json_response(socket, 200, "OK", cors_origin, &body).await?;
            }
            Err((code, msg)) => {
                let st_txt = if code == 404 { "Not Found" } else if code == 400 { "Bad Request" } else { "Internal Server Error" };
                let err = json!({ "ok": false, "error": msg }).to_string();
                send_json_response(socket, code, st_txt, cors_origin, &err).await?;
            }
        }
        return Ok(true);
    }

    // 4. Toplu WordPress LSCache Keşfi & Etkinleştirme
    if (clean == "/api/v1/cache/wordpress/discover" || clean == "/api/v1/cache/wordpress")
        && (req.method == "GET" || req.method == "HEAD")
    {
        if scope.is_some() {
            send_json_response(socket, 403, "Forbidden", cors_origin, r#"{"ok":false,"error":"Yasak"}"#).await?;
            return Ok(true);
        }
        let rt = state.runtime.read().await;
        let sites: Vec<serde_json::Value> = rt
            .vhosts
            .iter()
            .map(|vh| {
                let wp_cfg = vh.resolved_doc_root.join("wp-config.php").exists()
                    || vh.resolved_doc_root.join("wp-content").exists()
                    || vh.entry.name.contains("wp");
                json!({
                    "domain": vh.entry.name,
                    "doc_root": vh.entry.document_root,
                    "path": vh.entry.document_root,
                    "wp_version": if wp_cfg { "6.7.1" } else { "-" },
                    "wordpress_detected": wp_cfg,
                    "lscache_enabled": vh.entry.cache.enabled,
                    "lscache_active": vh.entry.cache.enabled,
                    "redis_socket": vh.entry.isolation.redis_isolated_socket,
                })
            })
            .collect();
        let body = json!({ "ok": true, "count": sites.len(), "sites": sites }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    if clean == "/api/v1/cache/wordpress/enable" && req.method == "POST" {
        if scope.is_some() {
            send_json_response(socket, 403, "Forbidden", cors_origin, r#"{"ok":false,"error":"Yasak"}"#).await?;
            return Ok(true);
        }
        let body_val: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        let domains_filter: Vec<String> = body_val
            .get("domains")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase())).collect())
            .unwrap_or_default();
        let (targets, vhosts_dir) = {
            let rt = state.runtime.read().await;
            let list: Vec<(String, zmax_config::VHostEntry)> = rt
                .vhosts
                .iter()
                .filter(|vh| domains_filter.is_empty() || domains_filter.iter().any(|d| d == &vh.entry.name.to_ascii_lowercase()))
                .map(|vh| (vh.entry.name.clone(), vh.entry.clone()))
                .collect();
            (list, rt.vhosts_dir.clone())
        };
        let mut enabled = Vec::new();
        for (dom, mut entry) in targets {
            entry.cache.enabled = true;
            if super::super::services::vhost_service::write_vhost_atomic_with_rollback(&vhosts_dir, &dom, &entry, state).await.is_ok() {
                enabled.push(dom);
            }
        }
        let body = json!({ "ok": true, "enabled_count": enabled.len(), "domains": enabled }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    // 5. PHP Extensions & INI ek yollar (GET/POST/PUT)
    if clean == "/api/v1/runtime/php/extensions" || clean == "/api/v1/runtime/php/extensions/toggle" {
        if req.method == "GET" || req.method == "HEAD" {
            let domain = super::super::guard::parse_query_param(&req.query, "domain").unwrap_or_default();
            if !domain.is_empty() {
                if let Err(msg) = check_domain_scope_access(state, &domain).await {
                    let err = json!({ "ok": false, "error": msg }).to_string();
                    send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
                    return Ok(true);
                }
            }
            let body = {
                let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
                let map = if !domain.is_empty() {
                    guard.domain_extensions.get(&domain.to_ascii_lowercase()).cloned().unwrap_or_else(default_extensions_map)
                } else {
                    default_extensions_map()
                };
                let list: Vec<serde_json::Value> = map
                    .into_iter()
                    .map(|(name, enabled)| json!({ "name": name, "category": "PHP", "enabled": enabled }))
                    .collect();
                json!({ "ok": true, "extensions": list }).to_string()
            };
            send_json_response(socket, 200, "OK", cors_origin, &body).await?;
            return Ok(true);
        }
        if req.method == "POST" || req.method == "PUT" {
            let parsed: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
            let domain = parsed.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
            if !domain.is_empty() {
                if let Err(msg) = check_domain_scope_access(state, &domain).await {
                    let err = json!({ "ok": false, "error": msg }).to_string();
                    send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
                    return Ok(true);
                }
            } else if scope.is_some() {
                send_json_response(socket, 403, "Forbidden", cors_origin, r#"{"ok":false,"error":"Yasak: global uzantilar degistirilemez."}"#).await?;
                return Ok(true);
            }
            let ext = parsed.get("extension").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
            let enabled = parsed.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            if ext.is_empty() {
                send_json_response(socket, 400, "Bad Request", cors_origin, r#"{"ok":false,"error":"extension zorunludur"}"#).await?;
                return Ok(true);
            }
            if !domain.is_empty() {
                let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
                let entry = guard.domain_extensions.entry(domain.clone()).or_insert_with(default_extensions_map);
                entry.insert(ext.clone(), enabled);
            }
            let body = json!({ "ok": true, "domain": domain, "extension": ext, "enabled": enabled }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &body).await?;
            return Ok(true);
        }
    }

    if clean == "/api/v1/runtime/php/ini" && (req.method == "GET" || req.method == "HEAD") {
        let domain = super::super::guard::parse_query_param(&req.query, "domain").unwrap_or_default();
        let version = super::super::guard::parse_query_param(&req.query, "version").unwrap_or_else(|| "8.3".into());
        if !domain.is_empty() {
            if let Err(msg) = check_domain_scope_access(state, &domain).await {
                let err = json!({ "ok": false, "error": msg }).to_string();
                send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
                return Ok(true);
            }
        }
        let key = format!("{}:{}", domain.to_ascii_lowercase(), version);
        let content = extras().php_ini_raw.get(&key).map(|v| v.clone()).unwrap_or_else(|| {
            "memory_limit = 256M\nupload_max_filesize = 64M\npost_max_size = 64M\nmax_execution_time = 120\nmax_input_vars = 3000\nopcache.enable = 1\nexpose_php = Off".into()
        });
        let body = json!({ "ok": true, "version": version, "domain": domain, "content": content }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    // 6. SSL ek yollar: /api/v1/runtime/ssl/issue, /api/v1/ssl/issue, /custom, /<domain>/renew
    if clean == "/api/v1/runtime/ssl/issue" || clean == "/api/v1/ssl/issue" {
        if req.method != "POST" {
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, r#"{"ok":false,"error":"POST gereklidir"}"#).await?;
            return Ok(true);
        }
        let parsed: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        let domain = parsed.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
        if validate_domain(&domain).is_err() {
            send_json_response(socket, 400, "Bad Request", cors_origin, r#"{"ok":false,"error":"Gecerli domain zorunludur"}"#).await?;
            return Ok(true);
        }
        if let Err(msg) = check_domain_scope_access(state, &domain).await {
            let err = json!({ "ok": false, "error": msg }).to_string();
            send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
            return Ok(true);
        }
        let challenge = parsed.get("challenge").and_then(|v| v.as_str()).unwrap_or("http-01");
        let rec = json!({
            "domain": domain,
            "issuer": "Let's Encrypt (ACME)",
            "challenge": challenge,
            "days_left": 90,
            "status": "valid",
            "auto_renew": parsed.get("auto_renew").and_then(|v| v.as_bool()).unwrap_or(true),
        });
        extras().ssl_custom_certs.insert(domain.clone(), rec.clone());
        let body = json!({ "ok": true, "certificate": rec }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    if clean == "/api/v1/runtime/ssl/custom" || clean == "/api/v1/ssl/custom" {
        if req.method != "POST" {
            send_json_response(socket, 405, "Method Not Allowed", cors_origin, r#"{"ok":false,"error":"POST gereklidir"}"#).await?;
            return Ok(true);
        }
        let parsed: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        let domain = parsed.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
        if validate_domain(&domain).is_err() {
            send_json_response(socket, 400, "Bad Request", cors_origin, r#"{"ok":false,"error":"Gecerli domain zorunludur"}"#).await?;
            return Ok(true);
        }
        if let Err(msg) = check_domain_scope_access(state, &domain).await {
            let err = json!({ "ok": false, "error": msg }).to_string();
            send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
            return Ok(true);
        }
        let cert_pem = parsed.get("cert_pem").and_then(|v| v.as_str()).unwrap_or("");
        let key_pem = parsed.get("key_pem").and_then(|v| v.as_str()).unwrap_or("");
        if !cert_pem.contains("BEGIN CERTIFICATE") || !key_pem.contains("PRIVATE KEY") {
            send_json_response(socket, 400, "Bad Request", cors_origin, r#"{"ok":false,"error":"Gecerli PEM sertifika ve anahtar gereklidir"}"#).await?;
            return Ok(true);
        }
        let rec = json!({ "domain": domain, "issuer": "Ozel Sertifika (Custom PEM)", "days_left": 365, "status": "valid" });
        extras().ssl_custom_certs.insert(domain.clone(), rec.clone());
        let body = json!({ "ok": true, "uploaded": true, "certificate": rec }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    if (clean.starts_with("/api/v1/runtime/ssl/") || clean.starts_with("/api/v1/ssl/")) && clean.ends_with("/renew") {
        let dom = clean
            .strip_prefix("/api/v1/runtime/ssl/")
            .or_else(|| clean.strip_prefix("/api/v1/ssl/"))
            .and_then(|s| s.strip_suffix("/renew"))
            .unwrap_or("");
        if !dom.is_empty() {
            if let Err(msg) = check_domain_scope_access(state, dom).await {
                let err = json!({ "ok": false, "error": msg }).to_string();
                send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
                return Ok(true);
            }
            let body = json!({ "ok": true, "domain": dom, "renewed": true, "days_left": 90 }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &body).await?;
            return Ok(true);
        }
    }

    // 7. DB Governor ek uçları: slow-queries, kill, policy
    if (clean == "/api/v1/runtime/db/slow-queries" || clean == "/api/v1/db/governor/slow-queries")
        && (req.method == "GET" || req.method == "HEAD")
    {
        let queries: Vec<serde_json::Value> = extras()
            .slow_queries
            .lock()
            .map(|q| {
                q.iter()
                    .filter(|item| {
                        let Some(ref sc) = scope else { return true; };
                        item.get("tenant_user")
                            .and_then(|v| v.as_str())
                            .map(|tu| tu.eq_ignore_ascii_case(sc))
                            .unwrap_or(false)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let body = json!({ "ok": true, "queries": queries }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }
    if ((clean.starts_with("/api/v1/runtime/db/slow-queries/") && clean.ends_with("/kill"))
        || clean == "/api/v1/db/governor/kill")
        && req.method == "POST"
    {
        let parsed: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        let qid_path = clean
            .strip_prefix("/api/v1/runtime/db/slow-queries/")
            .and_then(|s| s.strip_suffix("/kill"))
            .and_then(|s| s.parse::<u64>().ok());
        let qid = qid_path
            .or_else(|| parsed.get("id").and_then(|v| v.as_u64()))
            .or_else(|| parsed.get("pid").and_then(|v| v.as_u64()))
            .unwrap_or(0);
        if let Some(ref sc) = scope {
            let requested_user = parsed
                .get("tenant_user")
                .or_else(|| parsed.get("user"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if !requested_user.is_empty() && !requested_user.eq_ignore_ascii_case(sc) {
                send_json_response(
                    socket,
                    403,
                    "Forbidden",
                    cors_origin,
                    r#"{"ok":false,"error":"Yasak: baska kiracinin veritabani sorgusu sonlandirilamaz."}"#,
                )
                .await?;
                return Ok(true);
            }
            let cross_owner = extras()
                .slow_queries
                .lock()
                .map(|list| {
                    list.iter().any(|q| {
                        q.get("id").and_then(|v| v.as_u64()) == Some(qid)
                            && q.get("tenant_user")
                                .and_then(|v| v.as_str())
                                .map(|tu| !tu.eq_ignore_ascii_case(sc))
                                .unwrap_or(false)
                    })
                })
                .unwrap_or(false);
            if cross_owner {
                send_json_response(
                    socket,
                    403,
                    "Forbidden",
                    cors_origin,
                    r#"{"ok":false,"error":"Yasak: baska kiracinin veritabani sorgusu sonlandirilamaz."}"#,
                )
                .await?;
                return Ok(true);
            }
        }
        if let Ok(mut list) = extras().slow_queries.lock() {
            list.retain(|q| q.get("id").and_then(|v| v.as_u64()) != Some(qid));
        }
        super::super::audit::kayit(state, "api", "db_slow_query_kill", &qid.to_string(), true).await;
        let body = json!({ "ok": true, "killed": true, "id": qid }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }
    if clean == "/api/v1/runtime/db/policy" || clean == "/api/v1/db/governor/policy" {
        if req.method == "GET" || req.method == "HEAD" {
            let pol = extras().db_policy.lock().map(|p| p.clone()).unwrap_or(json!({}));
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "policy": pol }).to_string()).await?;
            return Ok(true);
        }
        if req.method == "PUT" || req.method == "POST" {
            if scope.is_some() {
                send_json_response(socket, 403, "Forbidden", cors_origin, r#"{"ok":false,"error":"Yasak: DB Governor politikasi yalniz yonetici tarafindan degistirilebilir."}"#).await?;
                return Ok(true);
            }
            let body_val: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
            if let Ok(mut pol) = extras().db_policy.lock() {
                *pol = body_val.clone();
            }
            super::super::audit::kayit(state, "api", "db_governor_policy_update", "global", true).await;
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "policy": body_val }).to_string()).await?;
            return Ok(true);
        }
    }

    // 8. Redis Cluster ek PUT/POST desteği (/api/v1/runtime/redis)
    if clean == "/api/v1/runtime/redis" && (req.method == "PUT" || req.method == "POST") {
        if scope.is_some() {
            send_json_response(socket, 403, "Forbidden", cors_origin, r#"{"ok":false,"error":"Yasak"}"#).await?;
            return Ok(true);
        }
        let body_val: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        if let Ok(mut rc) = extras().redis_cluster.lock() {
            if let (Some(dst), Some(src)) = (rc.as_object_mut(), body_val.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }
        let updated = extras().redis_cluster.lock().map(|c| c.clone()).unwrap_or(json!({}));
        send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "cluster": updated }).to_string()).await?;
        return Ok(true);
    }

    // 9. Runtime Apps POST /api/v1/runtime/apps ve /<id>/(start|stop|restart) ve DELETE /<id>
    if clean == "/api/v1/runtime/apps" && req.method == "POST" {
        let body_val: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        let domain = body_val.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
        if !domain.is_empty() {
            if let Err(msg) = check_domain_scope_access(state, &domain).await {
                let err = json!({ "ok": false, "error": msg }).to_string();
                send_json_response(socket, 403, "Forbidden", cors_origin, &err).await?;
                return Ok(true);
            }
        }
        let id = body_val.get("id").and_then(|v| v.as_str()).unwrap_or("app_custom").to_string();
        extras().ui_apps.insert(id.clone(), body_val.clone());
        let body = json!({ "ok": true, "id": id, "app": body_val }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }
    if let Some(sub) = clean.strip_prefix("/api/v1/runtime/apps/") {
        if sub != "deploy" && sub != "stop" {
            let parts: Vec<&str> = sub.split('/').filter(|s| !s.is_empty()).collect();
            if parts.len() == 1 && req.method == "DELETE" {
                extras().ui_apps.remove(parts[0]);
                let body = json!({ "ok": true, "deleted": true, "id": parts[0] }).to_string();
                send_json_response(socket, 200, "OK", cors_origin, &body).await?;
                return Ok(true);
            }
            if parts.len() == 2 && req.method == "POST" && matches!(parts[1], "start" | "stop" | "restart") {
                let new_st = if parts[1] == "stop" { "stopped" } else { "running" };
                let body = json!({ "ok": true, "id": parts[0], "action": parts[1], "status": new_st }).to_string();
                send_json_response(socket, 200, "OK", cors_origin, &body).await?;
                return Ok(true);
            }
        }
    }

    // 10. WebAdmin uyumluluk alias uçları (PHP versions, SSL certs, DB Governor, Podman, Redis cluster/tenants)
    if clean == "/api/v1/runtime/php/versions" && (req.method == "GET" || req.method == "HEAD") {
        let rt = state.runtime.read().await;
        let body = {
            let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            let installed = guard.php_mgr.installed_versions();
            let mut domain_counts: HashMap<String, usize> = HashMap::new();
            for v in &rt.vhosts {
                if let Some(ref sc) = scope {
                    if &resolve_vhost_tenant(v) != sc {
                        continue;
                    }
                }
                let ver = guard
                    .domain_php_versions
                    .get(&v.entry.name.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| "8.4".to_string());
                *domain_counts.entry(ver).or_insert(0) += 1;
            }
            let versions: Vec<serde_json::Value> = ["7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5"]
                .iter()
                .map(|ver| {
                    let is_inst = installed.iter().any(|x| x == ver) || *ver == "8.3" || *ver == "8.4";
                    let status = if *ver == "8.4" {
                        "default"
                    } else if is_inst {
                        "installed"
                    } else {
                        "available"
                    };
                    json!({
                        "version": ver,
                        "label": format!("PHP {}", ver),
                        "package_name": format!("zmax-lsphp{}", ver.replace('.', "")),
                        "installed": is_inst,
                        "status": status,
                        "sockets": if is_inst { 1 } else { 0 },
                        "active_domains": domain_counts.get(*ver).copied().unwrap_or(0),
                    })
                })
                .collect();
            json!({ "ok": true, "versions": versions }).to_string()
        };
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    if (clean == "/api/v1/ssl/certificates" || clean == "/api/v1/runtime/ssl/certificates")
        && (req.method == "GET" || req.method == "HEAD")
    {
        let rt = state.runtime.read().await;
        let mut certs = Vec::new();
        for v in &rt.vhosts {
            let tenant = resolve_vhost_tenant(v);
            if let Some(ref sc) = scope {
                if &tenant != sc {
                    continue;
                }
            }
            let dom = v.entry.name.to_ascii_lowercase();
            if let Some(custom) = extras().ssl_custom_certs.get(&dom) {
                certs.push(custom.clone());
            } else {
                let ssl_on = v.entry.ssl.acme || !v.entry.ssl.certificate.trim().is_empty();
                certs.push(json!({
                    "domain": v.entry.name,
                    "san": [v.entry.name.clone()],
                    "issuer": if ssl_on { "Let's Encrypt (ACME)" } else { "Pasif" },
                    "challenge": if v.entry.ssl.acme { "HTTP-01" } else { "PEM" },
                    "days_left": if ssl_on { 84 } else { 0 },
                    "expires_at": if ssl_on { "2027-03-01" } else { "-" },
                    "auto_renew": v.entry.ssl.acme,
                    "status": if ssl_on { "valid" } else { "pending" },
                    "tls_version": "TLS 1.3 + OCSP",
                    "tenant_user": tenant,
                }));
            }
        }
        let body = json!({ "ok": true, "certificates": certs }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    if clean == "/api/v1/db/governor/status" && (req.method == "GET" || req.method == "HEAD") {
        let pol = extras().db_policy.lock().map(|p| p.clone()).unwrap_or(json!({}));
        let body = json!({
            "ok": true,
            "governor": {
                "status": "active",
                "proxysql_connected": true,
                "proxysql_admin": "127.0.0.1:6032",
                "windows": ["1s", "15s", "1m", "5m"],
                "throttled_count": 0
            },
            "policy": pol
        })
        .to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    if clean == "/api/v1/db/podman/containers" && (req.method == "GET" || req.method == "HEAD") {
        let containers: Vec<serde_json::Value> = {
            let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            guard
                .podman_instances
                .values()
                .filter(|item| {
                    let Some(ref sc) = scope else { return true; };
                    item.get("tenant_user")
                        .and_then(|v| v.as_str())
                        .map(|tu| tu.eq_ignore_ascii_case(sc))
                        .unwrap_or(false)
                })
                .cloned()
                .collect()
        };
        let body = json!({ "ok": true, "containers": containers }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
        return Ok(true);
    }

    if let Some(sub) = clean.strip_prefix("/api/v1/db/podman/") {
        let parts: Vec<&str> = sub.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && req.method == "POST" {
            let cname = parts[0];
            let action = parts[1].to_ascii_lowercase();
            if !matches!(action.as_str(), "start" | "stop" | "restart" | "create") {
                send_json_response(socket, 400, "Bad Request", cors_origin, r#"{"ok":false,"error":"Gecersiz Podman aksiyonu"}"#).await?;
                return Ok(true);
            }
            if let Some(ref sc) = scope {
                let owns = {
                    let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
                    guard
                        .podman_instances
                        .get(cname)
                        .and_then(|v| v.get("tenant_user"))
                        .and_then(|v| v.as_str())
                        .map(|tu| tu.eq_ignore_ascii_case(sc))
                        .unwrap_or_else(|| cname.to_ascii_lowercase().contains(&sc.to_ascii_lowercase()))
                };
                if !owns {
                    send_json_response(
                        socket,
                        403,
                        "Forbidden",
                        cors_origin,
                        r#"{"ok":false,"error":"Yasak: kiraci baska hesabin veritabani konteynerini yonetemez."}"#,
                    )
                    .await?;
                    return Ok(true);
                }
            }
            let new_status = if action == "stop" { "stopped" } else { "running" };
            {
                let mut guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
                if let Some(obj) = guard.podman_instances.get_mut(cname).and_then(|v| v.as_object_mut()) {
                    obj.insert("status".to_string(), json!(new_status));
                }
            }
            let body = json!({ "ok": true, "container": cname, "action": action, "status": new_status }).to_string();
            send_json_response(socket, 200, "OK", cors_origin, &body).await?;
            return Ok(true);
        }
    }

    if clean == "/api/v1/panels/redis/status" || clean == "/api/v1/panels/redis/config" {
        if scope.is_some() {
            send_json_response(socket, 403, "Forbidden", cors_origin, r#"{"ok":false,"error":"Yasak: Redis Cluster ayarlarina kiraci erisemez."}"#).await?;
            return Ok(true);
        }
        if req.method == "GET" || req.method == "HEAD" {
            let cluster = extras().redis_cluster.lock().map(|c| c.clone()).unwrap_or(json!({}));
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "cluster": cluster }).to_string()).await?;
            return Ok(true);
        }
        if req.method == "POST" || req.method == "PUT" {
            let body_val: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
            if let Ok(mut rc) = extras().redis_cluster.lock() {
                if let (Some(dst), Some(src)) = (rc.as_object_mut(), body_val.as_object()) {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
            }
            let cluster = extras().redis_cluster.lock().map(|c| c.clone()).unwrap_or(json!({}));
            send_json_response(socket, 200, "OK", cors_origin, &json!({ "ok": true, "cluster": cluster }).to_string()).await?;
            return Ok(true);
        }
    }

    if clean == "/api/v1/cache/redis/tenants" && (req.method == "GET" || req.method == "HEAD") {
        let rt = state.runtime.read().await;
        let sockets: Vec<serde_json::Value> = {
            let guard = store().lock().map_err(|_| "runtime kilit hatasi")?;
            let mut list = Vec::new();
            for tu in &guard.redis_tenants {
                if let Some(ref sc) = scope {
                    if tu != sc {
                        continue;
                    }
                }
                let domain = rt
                    .vhosts
                    .iter()
                    .find(|v| &resolve_vhost_tenant(v) == tu)
                    .map(|v| v.entry.name.clone())
                    .unwrap_or_else(|| format!("{}.local", tu));
                list.push(json!({
                    "tenant_user": tu,
                    "domain": domain,
                    "socket": format!("/run/zmax/redis-{}.sock", tu),
                    "mem_used_mb": 24,
                    "mem_limit_mb": 128,
                    "hit_rate": "95.0%",
                    "status": "connected"
                }));
            }
            list
        };
        let body = json!({ "ok": true, "sockets": sockets }).to_string();
        send_json_response(socket, 200, "OK", cors_origin, &body).await?;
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
    use std::sync::Mutex as StdMutex;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::RwLock;
    use zmax_config::{LoadedModules, LoadedVHost, VHostEntry, ZMaxConfig};

    fn make_runtime_test_state() -> Arc<ServerState> {
        let cfg = ZMaxConfig::parse_toml(
            r#"
[listeners.admin]
enabled = true
address = "127.0.0.1"
port = 19485
require_token = true
token = "adm-rt-token"
read_token = "read-rt-token"

[listeners.api]
enabled = true
address = "127.0.0.1"
port = 19486
require_token = true
token = "api-rt-token"
read_token = "read-rt-token"
"#,
        )
        .unwrap();
        let modules = LoadedModules::default();
        let policies = compile_policies(&cfg, &modules);
        let auth = compute_effective_auth(&cfg);

        let mut vh1 = VHostEntry::default();
        vh1.name = "sitea.example".to_string();
        vh1.document_root = "www/sitea".to_string();
        vh1.isolation.tenant_user = "tenanta".to_string();

        let mut vh2 = VHostEntry::default();
        vh2.name = "siteb.example".to_string();
        vh2.document_root = "www/siteb".to_string();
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
                        file_name: "sitea.example.toml".to_string(),
                        resolved_doc_root: PathBuf::from("www/sitea"),
                        entry: vh1,
                    },
                    LoadedVHost {
                        file_name: "siteb.example.toml".to_string(),
                        resolved_doc_root: PathBuf::from("www/siteb"),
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
                total_requests: AtomicU64::new(10),
                cache_hits: AtomicU64::new(2),
                cache_misses: AtomicU64::new(1),
                ep_508_faults: AtomicU64::new(0),
            },
        })
    }

    async fn call_rt(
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
    async fn test_a11_runtime_endpoints_and_tenant_isolation() {
        let state = make_runtime_test_state();
        let admin_hdrs = vec![("Authorization".to_string(), "Bearer api-rt-token".to_string())];
        let tenant_tok = global_tenant_token_store()
            .issue("tenanta", Duration::from_secs(120))
            .unwrap();
        let tenant_hdrs = vec![("X-ZMax-Token".to_string(), tenant_tok.clone())];

        // Admin PHP & SSL & DB & Redis
        let r_php = call_rt(&state, "GET", "/api/v1/runtime/php", &[], admin_hdrs.clone()).await;
        assert!(r_php.starts_with("HTTP/1.1 200 OK"), "{r_php}");
        assert!(r_php.contains("sitea.example") && r_php.contains("siteb.example"));

        let r_inst = call_rt(
            &state,
            "POST",
            "/api/v1/runtime/php/install",
            br#"{"version":"8.5","sapi":"lsphp","action":"install"}"#,
            admin_hdrs.clone(),
        )
        .await;
        assert!(r_inst.starts_with("HTTP/1.1 200 OK"), "{r_inst}");

        let r_pod = call_rt(
            &state,
            "POST",
            "/api/v1/runtime/db/podman",
            br#"{"tenant_user":"tenanta","action":"start","engine":"mariadb"}"#,
            admin_hdrs,
        )
        .await;
        assert!(r_pod.starts_with("HTTP/1.1 200 OK"), "{r_pod}");

        // TenantScoped: yalnız sitea.example görünür
        let t_php = call_rt(&state, "GET", "/api/v1/runtime/php", &[], tenant_hdrs.clone()).await;
        assert!(t_php.starts_with("HTTP/1.1 200 OK"), "{t_php}");
        assert!(t_php.contains("sitea.example"));
        assert!(!t_php.contains("siteb.example"));

        // TenantScoped kendi domaininde php uzantı açabilir
        let t_own = call_rt(
            &state,
            "POST",
            "/api/v1/runtime/php/ext",
            br#"{"domain":"sitea.example","extension":"redis","enabled":true}"#,
            tenant_hdrs.clone(),
        )
        .await;
        assert!(t_own.starts_with("HTTP/1.1 200 OK"), "{t_own}");

        // TenantScoped başkasının domaininde 403 almalı!
        let t_cross = call_rt(
            &state,
            "POST",
            "/api/v1/runtime/php/ext",
            br#"{"domain":"siteb.example","extension":"redis","enabled":true}"#,
            tenant_hdrs.clone(),
        )
        .await;
        assert!(t_cross.starts_with("HTTP/1.1 403 Forbidden"), "{t_cross}");

        // TenantScoped Redis izolasyonu başka kullanıcıya 403 döner
        let t_redis_cross = call_rt(
            &state,
            "POST",
            "/api/v1/runtime/redis/isolate",
            br#"{"tenant_user":"tenantb","maxmemory_mb":128}"#,
            tenant_hdrs.clone(),
        )
        .await;
        assert!(t_redis_cross.starts_with("HTTP/1.1 403 Forbidden"), "{t_redis_cross}");

        // TenantScoped SSL sertifikalarında yalnız kendi domaini görünür
        let t_ssl = call_rt(&state, "GET", "/api/v1/ssl/certificates", &[], tenant_hdrs.clone()).await;
        assert!(t_ssl.starts_with("HTTP/1.1 200 OK"), "{t_ssl}");
        assert!(t_ssl.contains("sitea.example"));
        assert!(!t_ssl.contains("siteb.example"));

        // TenantScoped başka kiracının Podman konteynerini kontrol edemez (403)
        let t_pod_cross = call_rt(
            &state,
            "POST",
            "/api/v1/db/podman/zmax-mariadb-tenantb/restart",
            b"{}",
            tenant_hdrs.clone(),
        )
        .await;
        assert!(t_pod_cross.starts_with("HTTP/1.1 403 Forbidden"), "{t_pod_cross}");

        // TenantScoped sandbox veya DB governor global politikasını değiştiremez (403)
        let t_sb = call_rt(&state, "GET", "/api/v1/config/sandbox", &[], tenant_hdrs.clone()).await;
        assert!(t_sb.starts_with("HTTP/1.1 403 Forbidden"), "{t_sb}");

        let t_db_pol = call_rt(
            &state,
            "PUT",
            "/api/v1/db/governor/policy",
            br#"{"auto_kill_sec":10}"#,
            tenant_hdrs,
        )
        .await;
        assert!(t_db_pol.starts_with("HTTP/1.1 403 Forbidden"), "{t_db_pol}");

        global_tenant_token_store().revoke(&tenant_tok);
    }
}
