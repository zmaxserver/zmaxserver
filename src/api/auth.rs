//! Token doğrulama ve etkin auth token hesabı.

use super::*;
use dashmap::DashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use zmax_config::{is_loopback_bind, ZMaxConfig};

pub const SSE_TICKET_TTL_SECS: u64 = 30;
const MAX_SSE_TICKETS: usize = 4096;

tokio::task_local! {
    /// Kiracı kapsamlı token/ticket kullanıldığında etkin kiracı adı.
    pub static AKTIF_TENANT_SCOPE: Option<String>;
}

/// Geçerli istek bağlamında etkin kiracı kapsamını döndürür (`None` = tam yetkili).
pub fn current_tenant_scope() -> Option<String> {
    AKTIF_TENANT_SCOPE.try_with(|s| s.clone()).ok().flatten()
}

pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Istek rolu: `Admin` = yonetim tokeni, `Read` = yalniz okuma tokeni, `TenantScoped` = kiraciya ozel kisitli token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRole {
    Admin,
    Read,
    TenantScoped,
}

fn is_valid_tenant_scope_name(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 || s.contains("..") {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// İstek başlığı (`X-ZMax-Tenant`) veya sorgu parametresinden (`?scope=tenant:<user>`) kiracı adını çıkarır.
pub fn extract_tenant_scope(req: &ParsedHttpRequest) -> Option<String> {
    for (name, val) in &req.headers {
        if name.eq_ignore_ascii_case("x-zmax-tenant") {
            let trimmed = val.trim();
            if is_valid_tenant_scope_name(trimmed) {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
    }
    if let Some(scope) = super::guard::parse_query_param(&req.query, "scope") {
        let trimmed = scope.trim();
        if let Some(user) = trimmed.strip_prefix("tenant:") {
            if is_valid_tenant_scope_name(user) {
                return Some(user.to_ascii_lowercase());
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct TenantTokenEntry {
    tenant_user: String,
    expires_at: Instant,
}

/// Kiracı kapsamlı kısa ömürlü belirteç deposu (`AuthRole::TenantScoped`).
#[derive(Debug, Default)]
pub struct TenantScopedTokenStore {
    tokens: DashMap<String, TenantTokenEntry>,
}

impl TenantScopedTokenStore {
    pub fn new() -> Self {
        Self {
            tokens: DashMap::new(),
        }
    }

    pub fn issue(&self, tenant_user: &str, ttl: Duration) -> Option<String> {
        let user = tenant_user.trim().to_ascii_lowercase();
        if !is_valid_tenant_scope_name(&user) {
            return None;
        }
        let now = Instant::now();
        if self.tokens.len() >= MAX_SSE_TICKETS {
            self.tokens.retain(|_, v| v.expires_at > now);
            if self.tokens.len() >= MAX_SSE_TICKETS {
                return None;
            }
        }
        let raw = generate_secure_token();
        let token = format!("zmax_tenant_{}", raw.trim_start_matches("zmax_"));
        self.tokens.insert(
            token.clone(),
            TenantTokenEntry {
                tenant_user: user,
                expires_at: now + ttl,
            },
        );
        Some(token)
    }

    pub fn verify(&self, token: &str) -> Option<String> {
        let key = token.trim();
        if key.is_empty() {
            return None;
        }
        let entry = self.tokens.get(key)?;
        if entry.expires_at > Instant::now() {
            Some(entry.tenant_user.clone())
        } else {
            drop(entry);
            self.tokens.remove(key);
            None
        }
    }

    pub fn revoke(&self, token: &str) {
        self.tokens.remove(token.trim());
    }
}

pub fn global_tenant_token_store() -> &'static TenantScopedTokenStore {
    static STORE: OnceLock<TenantScopedTokenStore> = OnceLock::new();
    STORE.get_or_init(TenantScopedTokenStore::new)
}

#[derive(Debug, Clone)]
pub struct SseTicketEntry {
    pub role: AuthRole,
    pub tenant_scope: Option<String>,
    pub expires_at: Instant,
}

/// 30 saniyelik tek kullanımlık bellek içi SSE bilet deposu.
/// Kalıcı API token'ının URL `?token=` ile sızdırılmasını önler.
#[derive(Debug, Default)]
pub struct SseTicketStore {
    tickets: DashMap<String, SseTicketEntry>,
}

impl SseTicketStore {
    pub fn new() -> Self {
        Self {
            tickets: DashMap::new(),
        }
    }

    pub fn issue(&self, role: AuthRole, tenant_scope: Option<String>) -> Option<(String, u64)> {
        self.issue_with_ttl(
            role,
            tenant_scope,
            Duration::from_secs(SSE_TICKET_TTL_SECS),
        )
    }

    pub fn issue_with_ttl(
        &self,
        role: AuthRole,
        tenant_scope: Option<String>,
        ttl: Duration,
    ) -> Option<(String, u64)> {
        let now = Instant::now();
        if self.tickets.len() >= MAX_SSE_TICKETS {
            self.tickets.retain(|_, v| v.expires_at > now);
            if self.tickets.len() >= MAX_SSE_TICKETS {
                return None;
            }
        }
        let raw = generate_secure_token();
        let ticket = format!("ztkt_{}", raw.trim_start_matches("zmax_"));
        self.tickets.insert(
            ticket.clone(),
            SseTicketEntry {
                role,
                tenant_scope,
                expires_at: now + ttl,
            },
        );
        Some((ticket, ttl.as_secs().max(1)))
    }

    /// Bileti atomik olarak tüketir (tek kullanımlık). Süresi dolmuşsa `None` döner.
    pub fn consume(&self, ticket: &str) -> Option<SseTicketEntry> {
        let key = ticket.trim();
        if key.is_empty() {
            return None;
        }
        let (_, entry) = self.tickets.remove(key)?;
        if entry.expires_at > Instant::now() {
            Some(entry)
        } else {
            None
        }
    }

    pub fn len(&self) -> usize {
        self.tickets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tickets.is_empty()
    }
}

pub fn global_sse_ticket_store() -> &'static SseTicketStore {
    static STORE: OnceLock<SseTicketStore> = OnceLock::new();
    STORE.get_or_init(SseTicketStore::new)
}

pub fn extract_sse_ticket(req: &ParsedHttpRequest) -> Option<String> {
    for (name, val) in &req.headers {
        if name.eq_ignore_ascii_case("x-zmax-sse-ticket") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    super::guard::parse_query_param(&req.query, "ticket")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn is_sse_stream_path(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    matches!(
        p,
        "/api/v1/logs/stream"
            | "/api/v1/isolation/events"
            | "/api/v1/events"
            | "/api/v1/security/ebpf/events"
    )
}

pub fn is_sse_ticket_issue_request(method: &str, path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    method.eq_ignore_ascii_case("POST") && p == "/api/v1/auth/sse-ticket"
}

/// Token doğrulama sonucu rol ve varsa kiracı kapsamı; `None` = 401.
pub fn authorize_role_with_scope(
    req: &ParsedHttpRequest,
    expected_token: &str,
    read_token: &str,
    require_token: bool,
    local: bool,
) -> Option<(AuthRole, Option<String>)> {
    let mut resolved: Option<(AuthRole, Option<String>)> = None;
    let mut check = |cand: &str| {
        if !expected_token.is_empty() && constant_time_eq(cand, expected_token) {
            resolved = Some((AuthRole::Admin, None));
        } else if !read_token.is_empty() && constant_time_eq(cand, read_token) {
            if resolved.is_none() {
                resolved = Some((AuthRole::Read, None));
            }
        } else if resolved.is_none() {
            if let Some(tenant_user) = global_tenant_token_store().verify(cand) {
                resolved = Some((AuthRole::TenantScoped, Some(tenant_user)));
            }
        }
    };

    for (name, val) in &req.headers {
        if name.eq_ignore_ascii_case("authorization") {
            if let Some(bearer) = val
                .strip_prefix("Bearer ")
                .or_else(|| val.strip_prefix("bearer "))
            {
                check(bearer.trim());
            }
        } else if name.eq_ignore_ascii_case("x-zmax-token") {
            check(val.trim());
        }
    }

    if resolved.is_some() {
        return resolved;
    }

    if expected_token.is_empty() {
        // Token yok: yalniz loopback kaynakli istek gecer; require_token aciksa hic gecmez.
        return if local && !require_token {
            Some((AuthRole::Admin, None))
        } else {
            None
        };
    }

    None
}

/// Token dogrulama sonucu rol; `None` = 401 (token yok/yanlis). 403 cagiran tarafta verilir.
pub fn authorize_role(
    req: &ParsedHttpRequest,
    expected_token: &str,
    read_token: &str,
    require_token: bool,
    local: bool,
) -> Option<AuthRole> {
    authorize_role_with_scope(req, expected_token, read_token, require_token, local)
        .map(|(role, _)| role)
}

/// `[listeners.api]` / `[listeners.admin]` yonetim rolu dogrulamasi; token bossa yalniz loopback gecer.
pub fn is_authorized(
    req: &ParsedHttpRequest,
    expected_token: &str,
    require_token: bool,
    local: bool,
) -> bool {
    authorize_role(req, expected_token, "", require_token, local) == Some(AuthRole::Admin)
}

/// Okuma rolunun erisebildigi uclar: yalniz GET/HEAD ve salt-okunur yollar.
pub fn read_role_allowed(method: &str, path: &str) -> bool {
    if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")) {
        return false;
    }
    let p = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    let p = p.strip_prefix("/api/v1").or_else(|| p.strip_prefix("/api")).unwrap_or(p);
    if matches!(
        p,
        "/status"
            | "/metrics"
            | "/health"
            | "/logs"
            | "/logs/stream"
            | "/vhosts"
            | "/ports"
            | "/config"
            | "/config/server"
            | "/config/validate"
            | "/config/rollback"
            | "/config/history"
            | "/session/verify"
            | "/listeners"
            | "/extapps"
            | "/livestats"
            | "/version"
            | "/isolation/status"
            | "/isolation/tenants"
            | "/isolation/lvetop"
            | "/isolation/db/top"
            | "/isolation/events"
            | "/config/sandbox"
            | "/runtime/php"
            | "/runtime/apps"
            | "/runtime/ssl"
            | "/ssl"
            | "/ssl/status"
            | "/ssl/certificates"
            | "/runtime/db"
            | "/runtime/redis"
            | "/db/governor/status"
            | "/db/governor/slow-queries"
            | "/db/governor/policy"
            | "/db/podman/containers"
            | "/cache/wordpress"
            | "/cache/wordpress/discover"
            | "/cache/redis/tenants"
            | "/security/overview"
            | "/security/clamav/status"
            | "/security/clamav/quarantine"
            | "/security/malware/quarantine"
            | "/security/ebpf/status"
            | "/security/ebpf/events"
            | "/security/l4/policy"
            | "/security/waf"
            | "/security/waf/policy"
            | "/security/geoip"
            | "/security/snuffleupagus"
            | "/security/egress"
            | "/security/alerts"
            | "/alerts"
            | "/panels/status"
            | "/panels/redis/status"
            | "/repair"
    ) {
        return true;
    }
    if p.starts_with("/vhosts/")
        || p.starts_with("/listeners/")
        || p.starts_with("/extapps/")
        || p.starts_with("/isolation/tenants/")
        || p.starts_with("/runtime/isolation/")
        || p.starts_with("/runtime/php/")
        || p.starts_with("/runtime/apps/")
        || p.starts_with("/runtime/ssl/")
        || p.starts_with("/ssl/")
        || p.starts_with("/runtime/db/")
        || p.starts_with("/security/l4/policy/")
    {
        return true;
    }
    false
}

/// Kiracı kapsamlı rolün (`AuthRole::TenantScoped`) erişebildiği uç noktalar.
/// Yazma işlemlerinde hedef domain/tenant sahipliği ayrıca route içinde doğrulanır.
pub fn tenant_scoped_allowed(method: &str, path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    let p = p.strip_prefix("/api/v1").or_else(|| p.strip_prefix("/api")).unwrap_or(p);

    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        if matches!(
            p,
            "/status"
                | "/health"
                | "/version"
                | "/session/verify"
                | "/logs"
                | "/logs/stream"
                | "/isolation/status"
                | "/isolation/tenants"
                | "/isolation/lvetop"
                | "/isolation/db/top"
                | "/isolation/events"
                | "/runtime/php"
                | "/runtime/apps"
                | "/runtime/ssl"
                | "/ssl"
                | "/ssl/status"
                | "/ssl/certificates"
                | "/runtime/db"
                | "/runtime/db/slow-queries"
                | "/runtime/redis"
                | "/db/governor/status"
                | "/db/governor/slow-queries"
                | "/db/governor/policy"
                | "/db/podman/containers"
                | "/cache/redis/tenants"
                | "/security/clamav/status"
                | "/security/clamav/quarantine"
                | "/security/malware/quarantine"
                | "/security/ebpf/events"
        ) {
            return true;
        }
        return p.starts_with("/isolation/tenants/")
            || p.starts_with("/runtime/isolation/")
            || p.starts_with("/runtime/php/")
            || p.starts_with("/security/l4/policy/");
    }

    if method.eq_ignore_ascii_case("POST")
        || method.eq_ignore_ascii_case("PUT")
        || method.eq_ignore_ascii_case("DELETE")
    {
        if matches!(
            p,
            "/runtime/php/ext"
                | "/runtime/php/extension"
                | "/runtime/php/extensions"
                | "/runtime/php/extensions/toggle"
                | "/runtime/php/ini"
                | "/runtime/apps"
                | "/runtime/apps/deploy"
                | "/runtime/apps/stop"
                | "/runtime/ssl/issue"
                | "/runtime/ssl/renew"
                | "/runtime/ssl/custom"
                | "/ssl/issue"
                | "/ssl/renew"
                | "/ssl/custom"
                | "/runtime/db/kill"
                | "/db/governor/kill"
                | "/runtime/redis"
                | "/runtime/redis/isolate"
                | "/security/clamav/scan"
                | "/security/clamav/quarantine"
                | "/security/malware/quarantine"
                | "/security/malware/quarantine/restore"
                | "/security/malware/quarantine/delete"
                | "/cache/purge"
        ) {
            return true;
        }
        if p.starts_with("/runtime/php/")
            && (p.ends_with("/extensions") || p.ends_with("/ini"))
        {
            return true;
        }
        return p.starts_with("/runtime/apps/")
            || p.starts_with("/runtime/ssl/")
            || p.starts_with("/ssl/")
            || p.starts_with("/runtime/isolation/")
            || p.starts_with("/runtime/db/slow-queries/")
            || p.starts_with("/db/podman/")
            || p.starts_with("/security/clamav/quarantine/")
            || p.starts_with("/security/malware/quarantine/")
            || p.starts_with("/security/l4/policy/");
    }

    false
}

/// OS CSPRNG ve yüksek çözünürlüklü entropi tabanlı 256-bit rastgele API/Admin token üretir (ZMX-004).
pub fn generate_secure_token() -> String {
    use std::time::SystemTime;
    let mut hex = String::with_capacity(53);
    hex.push_str("zmax_");
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let nanos = now.as_nanos();
    for round in 0..3u64 {
        let state = RandomState::new();
        let mut hasher = state.build_hasher();
        hasher.write_u64(round);
        hasher.write_u32(std::process::id());
        hasher.write_u128(nanos);
        hasher.write_usize(&round as *const _ as usize);
        let val = hasher.finish();
        hex.push_str(&format!("{:016x}", val));
    }
    hex
}

#[derive(Debug, Clone)]
pub struct EffectiveAuthTokens {
    pub api_token: String,
    pub api_require_token: bool,
    pub api_read_token: String,
    pub admin_read_token: String,
    pub admin_token: String,
    pub admin_require_token: bool,
    pub auto_generated_notices: Vec<String>,
}

/// `Admin` veya `API` loopback dışına (`0.0.0.0` vb.) bağlanıyorsa ve token tanımlı değilse
/// otomatik güçlü token üreterek yetkisiz erişimi engeller.
pub fn compute_effective_auth(config: &ZMaxConfig) -> EffectiveAuthTokens {
    let mut notices = Vec::new();

    let api_non_loopback = config.listeners.api.enabled && !is_loopback_bind(&config.listeners.api.address);
    let admin_non_loopback =
        config.listeners.admin.enabled && !is_loopback_bind(&config.listeners.admin.address);

    let configured_api_token = config.listeners.api.token.trim().to_string();
    let configured_admin_token = config.listeners.admin.token.trim().to_string();

    let mut api_token = configured_api_token.clone();
    let mut api_require_token = config.listeners.api.require_token || !api_token.is_empty();

    if api_non_loopback && (api_token.is_empty() || !api_require_token) {
        if api_token.is_empty() {
            api_token = generate_secure_token();
            notices.push(format!(
                "[GUVENLIK] API dinleyicisi loopback disi ({}) acildigi icin otomatik API token uretildi (guvenlik icin degeri gunluge yazilmaz; kalici token icin zmax.toml [listeners.api] token tanimlayin).",
                config.listeners.api.address
            ));
        } else {
            notices.push(format!(
                "[GUVENLIK] API dinleyicisi loopback disi ({}) acildigi icin token dogrulamasi zorunlu kilindi.",
                config.listeners.api.address
            ));
        }
        api_require_token = true;
    }

    let mut admin_token = if !configured_admin_token.is_empty() {
        configured_admin_token
    } else if !api_token.is_empty() {
        api_token.clone()
    } else {
        String::new()
    };
    let mut admin_require_token = config.listeners.admin.require_token || !admin_token.is_empty();

    if admin_non_loopback && (admin_token.is_empty() || !admin_require_token) {
        if admin_token.is_empty() {
            admin_token = generate_secure_token();
            notices.push(format!(
                "[GUVENLIK] WebAdmin dinleyicisi loopback disi ({}) acildigi icin otomatik Admin token uretildi (degeri gunluge yazilmaz; kalici token icin zmax.toml [listeners.admin] token tanimlayin).",
                config.listeners.admin.address
            ));
        } else {
            notices.push(format!(
                "[GUVENLIK] WebAdmin dinleyicisi loopback disi ({}) acildigi icin token dogrulamasi zorunlu kilindi.",
                config.listeners.admin.address
            ));
        }
        admin_require_token = true;
    }

    EffectiveAuthTokens {
        api_token,
        api_require_token,
        api_read_token: config.listeners.api.read_token.trim().to_string(),
        admin_read_token: {
            let r = config.listeners.admin.read_token.trim();
            if r.is_empty() { config.listeners.api.read_token.trim().to_string() } else { r.to_string() }
        },
        admin_token,
        admin_require_token,
        auto_generated_notices: notices,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq("secret123", "secret123"));
        assert!(!constant_time_eq("secret123", "secret124"));
        assert!(!constant_time_eq("secret", "secret123"));
    }

    #[test]
    fn test_is_authorized() {
        let req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/v1/status".to_string(),
            query: String::new(),
            version: 1,
            host: "127.0.0.1".to_string(),
            headers: vec![("Authorization".to_string(), "Bearer my-secret-token".to_string())],
            body: Vec::new(),
            keep_alive: false,
        };
        assert!(is_authorized(&req, "my-secret-token", true, false));
        assert!(!is_authorized(&req, "wrong-token", true, false));
        assert!(is_authorized(&req, "", false, true));
        assert!(!is_authorized(&req, "", false, false));
    }

    #[test]
    fn test_compute_effective_auth_preserves_tokens_and_auto_generates() {
        // 1. Yapılandırılmış token korunmalı
        let mut cfg = ZMaxConfig::default();
        cfg.listeners.api.token = "my-custom-api-token".to_string();
        cfg.listeners.admin.token = "my-custom-admin-token".to_string();
        let auth = compute_effective_auth(&cfg);
        assert_eq!(auth.api_token, "my-custom-api-token");
        assert_eq!(auth.admin_token, "my-custom-admin-token");
        assert!(auth.api_require_token);
        assert!(auth.admin_require_token);

        // 2. Loopback dışı bağlandığında token boşsa otomatik güvenli token üretilmeli
        let mut cfg_remote = ZMaxConfig::default();
        cfg_remote.listeners.api.enabled = true;
        cfg_remote.listeners.api.address = "0.0.0.0".to_string();
        cfg_remote.listeners.api.token = "".to_string();
        let auth_remote = compute_effective_auth(&cfg_remote);
        assert!(!auth_remote.api_token.is_empty());
        assert!(auth_remote.api_token.starts_with("zmax_"));
        assert!(auth_remote.api_require_token);
        assert!(!auth_remote.auto_generated_notices.is_empty());
    }

    #[test]
    fn test_read_role_allowed() {
        assert!(read_role_allowed("GET", "/api/v1/extapps"));
        assert!(read_role_allowed("GET", "/api/extapps"));
        assert!(read_role_allowed("GET", "/api/v1/extapps/lsphp83"));
        assert!(read_role_allowed("HEAD", "/api/v1/extapps"));
        assert!(!read_role_allowed("POST", "/api/v1/extapps"));
        assert!(!read_role_allowed("DELETE", "/api/v1/extapps/lsphp83"));

        assert!(read_role_allowed("GET", "/api/v1/listeners"));
        assert!(read_role_allowed("GET", "/api/v1/listeners/http_default"));
        assert!(!read_role_allowed("POST", "/api/v1/listeners"));
        assert!(!read_role_allowed("DELETE", "/api/v1/listeners/custom1"));

        assert!(read_role_allowed("GET", "/api/v1/vhosts/test.com"));
        assert!(read_role_allowed("GET", "/api/v1/vhosts/test.com/context"));
        assert!(!read_role_allowed("POST", "/api/v1/vhosts/test.com/context"));

        // A10 İzolasyon salt-okunur yolları
        assert!(read_role_allowed("GET", "/api/v1/isolation/status"));
        assert!(read_role_allowed("GET", "/api/v1/isolation/tenants"));
        assert!(read_role_allowed("GET", "/api/v1/isolation/tenants/site.com"));
        assert!(read_role_allowed("GET", "/api/v1/isolation/lvetop"));
        assert!(read_role_allowed("GET", "/api/v1/isolation/db/top"));
        assert!(read_role_allowed("GET", "/api/v1/isolation/events"));
        assert!(!read_role_allowed("POST", "/api/v1/isolation/sysctl/audit"));
        assert!(!read_role_allowed("GET", "/api/v1/isolation/sysctl/audit"));
    }

    #[test]
    fn test_tenant_scoped_allowed_and_token_store() {
        assert!(tenant_scoped_allowed("GET", "/api/v1/isolation/status"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/isolation/tenants"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/isolation/tenants/site.com"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/isolation/lvetop"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/isolation/db/top"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/isolation/events"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/config"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/security/bans"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/security/ebpf/status"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/security/l4/policy"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/panels/status"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/auth/tokens"));
        assert!(!tenant_scoped_allowed("POST", "/api/v1/isolation/sysctl/audit"));
        assert!(!tenant_scoped_allowed("POST", "/api/v1/runtime/php/install"));
        assert!(!tenant_scoped_allowed("POST", "/api/v1/runtime/db/podman"));
        assert!(!tenant_scoped_allowed("POST", "/api/v1/repair"));

        // A11/A12 kiracı kapsamlı izinli yollar
        assert!(tenant_scoped_allowed("GET", "/api/v1/runtime/php"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/runtime/apps"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/ssl/status"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/security/clamav/status"));
        assert!(tenant_scoped_allowed("POST", "/api/v1/runtime/php/ext"));
        assert!(tenant_scoped_allowed("POST", "/api/v1/ssl/renew"));

        let tok = global_tenant_token_store()
            .issue("web101", Duration::from_secs(60))
            .expect("Kiracı token üretilmeli");
        assert!(tok.starts_with("zmax_tenant_"));

        let req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/v1/isolation/tenants".to_string(),
            query: String::new(),
            version: 1,
            host: "127.0.0.1".to_string(),
            headers: vec![("Authorization".to_string(), format!("Bearer {}", tok))],
            body: Vec::new(),
            keep_alive: false,
        };
        assert_eq!(
            authorize_role_with_scope(&req, "admin-tok", "read-tok", true, false),
            Some((AuthRole::TenantScoped, Some("web101".to_string())))
        );
        global_tenant_token_store().revoke(&tok);
        assert_eq!(
            authorize_role_with_scope(&req, "admin-tok", "read-tok", true, false),
            None
        );

        // A11 & A12 kiracı kapsamlı izin matrisi
        assert!(tenant_scoped_allowed("GET", "/api/v1/runtime/php"));
        assert!(tenant_scoped_allowed("POST", "/api/v1/runtime/php/extensions/toggle"));
        assert!(tenant_scoped_allowed("PUT", "/api/v1/runtime/php/ini"));
        assert!(!tenant_scoped_allowed("POST", "/api/v1/runtime/php/install"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/runtime/apps"));
        assert!(tenant_scoped_allowed("POST", "/api/v1/runtime/apps/deploy"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/runtime/ssl"));
        assert!(tenant_scoped_allowed("POST", "/api/v1/ssl/issue"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/runtime/db"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/runtime/redis"));
        assert!(tenant_scoped_allowed("POST", "/api/v1/runtime/redis"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/security/clamav/status"));
        assert!(tenant_scoped_allowed("POST", "/api/v1/security/clamav/scan"));
        assert!(!tenant_scoped_allowed("POST", "/api/v1/security/clamav/update"));
        assert!(!tenant_scoped_allowed("POST", "/api/v1/security/clamav/freshclam"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/security/clamav/quarantine"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/security/malware/quarantine"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/db/governor/status"));
        assert!(tenant_scoped_allowed("POST", "/api/v1/db/governor/kill"));
        assert!(tenant_scoped_allowed("POST", "/api/v1/db/podman/zmax-mariadb-web101/restart"));
        assert!(tenant_scoped_allowed("PUT", "/api/v1/security/l4/policy/site.com"));
        assert!(tenant_scoped_allowed("GET", "/api/v1/security/ebpf/events"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/security/alerts"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/panels/status"));
        assert!(!tenant_scoped_allowed("POST", "/api/v1/repair"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/auth/tokens"));
        assert!(!tenant_scoped_allowed("POST", "/api/v1/config/rollback"));
        assert!(!tenant_scoped_allowed("GET", "/api/v1/config/sandbox"));
    }

    #[test]
    fn test_sse_ticket_store_single_use_and_expiry() {
        let store = SseTicketStore::new();
        let (ticket, ttl) = store
            .issue(AuthRole::Read, None)
            .expect("SSE bileti üretilmeli");
        assert!(ticket.starts_with("ztkt_"));
        assert_eq!(ttl, 30);

        // İlk tüketim başarılı
        let first = store.consume(&ticket).expect("İlk tüketim geçerli olmalı");
        assert_eq!(first.role, AuthRole::Read);
        assert_eq!(first.tenant_scope, None);

        // İkinci tüketim tek kullanımlık olduğu için reddedilmeli
        assert!(store.consume(&ticket).is_none());

        // Süresi dolmuş bilet reddedilmeli
        let (expired_tkt, _) = store
            .issue_with_ttl(
                AuthRole::TenantScoped,
                Some("web202".to_string()),
                Duration::from_nanos(1),
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert!(store.consume(&expired_tkt).is_none());
    }

    #[test]
    fn test_extract_sse_ticket_and_tenant_scope() {
        let req_header = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/v1/isolation/events".to_string(),
            query: String::new(),
            version: 1,
            host: "127.0.0.1".to_string(),
            headers: vec![
                ("X-ZMax-SSE-Ticket".to_string(), "ztkt_abc".to_string()),
                ("X-ZMax-Tenant".to_string(), "Web101".to_string()),
            ],
            body: Vec::new(),
            keep_alive: false,
        };
        assert_eq!(extract_sse_ticket(&req_header).as_deref(), Some("ztkt_abc"));
        assert_eq!(extract_tenant_scope(&req_header).as_deref(), Some("web101"));

        let req_query = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/v1/logs/stream".to_string(),
            query: "ticket=ztkt_xyz&scope=tenant%3Aweb303".to_string(),
            version: 1,
            host: "127.0.0.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            keep_alive: false,
        };
        assert_eq!(extract_sse_ticket(&req_query).as_deref(), Some("ztkt_xyz"));
        assert_eq!(extract_tenant_scope(&req_query).as_deref(), Some("web303"));
    }
}
