//! L4: ACL, WAF, kaba kuvvet ve HTTPS zorlama kararlari (H1/H2/ek dinleyici icin tek yol).

use crate::web_engine::{is_acme_challenge, ResolvedVHostContext};
use std::net::IpAddr;
use zmax_config::{VHostSecuritySection, VhostAclConfig};
use zmax_security::{IpBanManager, VHostWafPolicy, VhostAcl, WafInspector, WafViolation, WpBruteForceGuard};

/// `[vhost.security]` ve `[vhost.acl]` bölümlerindeki allow/deny kurallarını
/// sırayı koruyup yinelenenleri ayıklayarak tek `VhostAcl` motorunda birleştirir.
pub fn build_merged_vhost_acl(security: &VHostSecuritySection, acl: &VhostAclConfig) -> VhostAcl {
    let mut allow_ips = Vec::with_capacity(security.allow_ips.len() + acl.allow_ips.len());
    for ip in security.allow_ips.iter().chain(acl.allow_ips.iter()) {
        let trimmed = ip.trim();
        if !trimmed.is_empty()
            && !allow_ips
                .iter()
                .any(|existing: &String| existing == trimmed)
        {
            allow_ips.push(trimmed.to_string());
        }
    }

    let mut deny_ips = Vec::with_capacity(security.deny_ips.len() + acl.deny_ips.len());
    for ip in security.deny_ips.iter().chain(acl.deny_ips.iter()) {
        let trimmed = ip.trim();
        if !trimmed.is_empty() && !deny_ips.iter().any(|existing: &String| existing == trimmed) {
            deny_ips.push(trimmed.to_string());
        }
    }

    VhostAcl::new(allow_ips, deny_ips)
}

/// Güvenlik denetimi sonuç kararı.
#[derive(Debug, PartialEq, Eq)]
pub enum SecurityVerdict {
    /// İstek tüm güvenlik denetimlerinden geçti, boru hattına devam edebilir.
    Allowed,
    /// İstek HTTP üzerinden geldi ve HTTPS'e yönlendirilmeli (301 Moved Permanently).
    RedirectHttps { location: String },
    /// İstek IP engeli, ACL veya kaba kuvvet nedeniyle reddedildi (403 Forbidden).
    Blocked { reason: &'static str },
    /// İstek WAF kural ihlali nedeniyle engellendi (403 Forbidden).
    WafBlocked { violation: WafViolation },
}

/// HTTP/1.1 ve HTTP/2 boru hatlarında istek gövdesi işlenmeden ÖNCE çalıştırılan ortak güvenlik kapısı.
pub fn evaluate_request_security(
    vhost_ctx: &ResolvedVHostContext,
    real_ip: IpAddr,
    peer_ip: IpAddr,
    method: &str,
    path: &str,
    query: &str,
    host: &str,
    headers: &[(String, String)],
    body: &[u8],
    is_https: bool,
    https_port: u16,
    ban_manager: &IpBanManager,
    waf_inspector: &WafInspector,
    wp_guard: &WpBruteForceGuard,
    wp_brute_force_enabled: bool,
) -> SecurityVerdict {
    // 0. OLS B5 Denkliği: Korunan hassas kaynaklar, gizli dizinler (.git, .env) ve vhost yapılandırmasına göre tehlikeli dosyalar
    if zmax_rewrite::is_protected_or_dangerous_path(path, vhost_ctx.block_dangerous_files) {
        return SecurityVerdict::Blocked {
            reason: "403 Forbidden - Protected Resource",
        };
    }

    // 0.1 [P0 GUVENLIK]: Uploads ve statik yukleme dizinlerinde PHP/webshell calistirma engeli (RCE savunmasi)
    let path_lower = path.to_ascii_lowercase();
    if (path_lower.contains("/uploads/") || path_lower.contains("/wp-content/uploads/") || path_lower.contains("/upload/"))
        && (path_lower.ends_with(".php")
            || path_lower.ends_with(".phtml")
            || path_lower.ends_with(".phar")
            || path_lower.ends_with(".php5")
            || path_lower.ends_with(".php7")
            || path_lower.ends_with(".php8")
            || path_lower.contains(".php.")
            || path_lower.contains(".phtml."))
    {
        return SecurityVerdict::Blocked {
            reason: "403 Forbidden - Executable scripts disabled in upload directories (Webshell Protection)",
        };
    }
    // 1. Yasaklı IP Denetimi (IpBanManager)
    if ban_manager.is_banned(peer_ip) || ban_manager.is_banned(real_ip) {
        return SecurityVerdict::Blocked {
            reason: "403 Forbidden - IP Blocked",
        };
    }

    // 2. IP ve CIDR Erişim Denetim Listesi (Global ACL ve vHost ACL)
    if !vhost_ctx.global_acl.is_empty() && !vhost_ctx.global_acl.is_allowed(real_ip) {
        return SecurityVerdict::Blocked {
            reason: "403 Forbidden - IP Access Denied",
        };
    }

    if !vhost_ctx.vhost_acl_engine.is_empty() {
        if !vhost_ctx.vhost_acl_engine.is_allowed(real_ip) {
            return SecurityVerdict::Blocked {
                reason: "403 Forbidden - IP Access Denied",
            };
        }
    } else if !vhost_ctx.vhost_acl.is_empty() && !vhost_ctx.vhost_acl.is_allowed(real_ip) {
        return SecurityVerdict::Blocked {
            reason: "403 Forbidden - IP Access Denied",
        };
    }

    // 3. WAF / Alan Adına Özel WAF Politikası
    let vhost_waf_policy = VHostWafPolicy {
        waf_enabled: vhost_ctx.waf_enabled,
        exclude_paths: &vhost_ctx.waf_exclude_paths,
    };
    if let Err(violation) = waf_inspector.inspect_with_policy(
        method,
        path,
        query,
        headers,
        body,
        &vhost_waf_policy,
    ) {
        return SecurityVerdict::WafBlocked { violation };
    }

    // 4. WordPress Kaba Kuvvet Koruması (/wp-login.php, /xmlrpc.php)
    if wp_brute_force_enabled && !wp_guard.check_and_ban(real_ip, method, path, ban_manager) {
        return SecurityVerdict::Blocked {
            reason: "403 Forbidden - Brute Force Protection",
        };
    }

    // 5. force_https: HTTP isteğini HTTPS'e yönlendir (ACME HTTP-01 muaf)
    if !is_https && vhost_ctx.force_https && !is_acme_challenge(path) {
        if let Some(location) =
            crate::web_engine::https_redirect_location(host, path, query, https_port)
        {
            return SecurityVerdict::RedirectHttps { location };
        }
    }

    SecurityVerdict::Allowed
}

/// WAF engelleme olayını 24 saatlik sayaca ve asenkron WAF olay günlüğüne tek çağrıyla kaydeder.
pub fn record_waf_block(
    state: &crate::api::ServerState,
    vhost_ctx: &ResolvedVHostContext,
    client_ip: &str,
    method: &str,
    path: &str,
    violation: &WafViolation,
) {
    let record = state.waf_events.record_violation(
        violation,
        &vhost_ctx.vhost_name,
        client_ip,
        method,
        path,
    );
    let ok = state
        .log_manager
        .log_waf_event(record, None, vhost_ctx.max_log_size_bytes, true);
    if !ok {
        state.waf_events.record_dropped();
    }
}

/// WAF paranoya seviyesi (1 = temel kritik imzalar, 4 = en sıkı anomali denetimi).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum WafParanoiaLevel {
    #[default]
    Level1 = 1,
    Level2 = 2,
    Level3 = 3,
    Level4 = 4,
}

impl WafParanoiaLevel {
    /// Sayısal paranoya değerini (1..=4) `WafParanoiaLevel` değerine dönüştürür.
    pub fn from_u8(level: u8) -> Self {
        match level {
            0 | 1 => Self::Level1,
            2 => Self::Level2,
            3 => Self::Level3,
            _ => Self::Level4,
        }
    }

    /// Paranoya seviyesinin sayısal karşılığını (1..=4) döndürür.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// L4 saldırı altında koruma (Under Attack) modu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnderAttackMode {
    /// Koruma kapalı; ek JS meydan okuması uygulanmaz.
    #[default]
    Off,
    /// Geçerli `zmax_ua_clearance` çerezi yoksa JS doğrulama meydan okuması ister.
    JsChallenge,
    /// Sıkı mod: geçerli `zmax_ua_clearance` çerezi olmayan istekleri doğrudan engeller.
    Strict,
}

/// Ülke (ISO-3166 alpha-2) ve ASN tabanlı erişim denetim politikası.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoIpAsnPolicy {
    /// Engellenecek ülke kodları (örn. `["XX", "YY"]`).
    pub blocked_countries: Vec<String>,
    /// Boş değilse yalnızca bu listedeki ülke kodlarına izin verilir.
    pub allowed_countries: Vec<String>,
    /// Engellenecek otonom sistem numaraları (ASN).
    pub blocked_asns: Vec<u32>,
}

impl GeoIpAsnPolicy {
    /// Verilen ülke kodunun politikaya göre engellenip engellenmeyeceğini denetler.
    pub fn is_country_blocked(&self, country: Option<&str>) -> bool {
        let normalized = country
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty());

        if !self.allowed_countries.is_empty() {
            match normalized.as_deref() {
                Some(code) => {
                    let allowed = self
                        .allowed_countries
                        .iter()
                        .any(|a| a.trim().eq_ignore_ascii_case(code));
                    if !allowed {
                        return true;
                    }
                }
                None => return true,
            }
        }

        if let Some(code) = normalized.as_deref() {
            if self
                .blocked_countries
                .iter()
                .any(|b| b.trim().eq_ignore_ascii_case(code))
            {
                return true;
            }
        }

        false
    }

    /// Verilen ASN numarasının engelli listede olup olmadığını denetler.
    pub fn is_asn_blocked(&self, asn: Option<u32>) -> bool {
        match asn {
            Some(num) => self.blocked_asns.contains(&num),
            None => false,
        }
    }
}

/// L4 gelişmiş savunma politikası (WAF Paranoya, Under Attack, GeoIP/ASN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L4AdvancedPolicy {
    pub waf_paranoia: WafParanoiaLevel,
    pub under_attack: UnderAttackMode,
    pub geo_asn: GeoIpAsnPolicy,
    pub challenge_cookie_name: String,
    pub challenge_ttl_secs: u64,
}

impl Default for L4AdvancedPolicy {
    fn default() -> Self {
        Self {
            waf_paranoia: WafParanoiaLevel::Level1,
            under_attack: UnderAttackMode::Off,
            geo_asn: GeoIpAsnPolicy::default(),
            challenge_cookie_name: "zmax_ua_clearance".to_string(),
            challenge_ttl_secs: 1800,
        }
    }
}

/// Gelişmiş L4 güvenlik değerlendirme sonucu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvancedSecurityVerdict {
    /// İstek gelişmiş L4 denetimlerinden geçti.
    Allowed,
    /// İstek GeoIP, ASN veya sıkı saldırı modu nedeniyle engellendi (403 Forbidden).
    Blocked { reason: &'static str },
    /// İstek JS doğrulama çerezi taşımadığı için meydan okuma yanıtı gerektiriyor.
    JsChallengeRequired { cookie_name: String, ttl_secs: u64 },
    /// İstek seçilen WAF paranoya seviyesindeki bir kurala takıldı (403 Forbidden).
    WafParanoiaBlocked {
        level: WafParanoiaLevel,
        rule_id: &'static str,
    },
}

fn effective_challenge_cookie_name(policy: &L4AdvancedPolicy) -> &str {
    let trimmed = policy.challenge_cookie_name.trim();
    if trimmed.is_empty() {
        "zmax_ua_clearance"
    } else {
        trimmed
    }
}

fn has_valid_clearance_cookie(headers: &[(String, String)], cookie_name: &str) -> bool {
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in value.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == cookie_name && !v.trim().is_empty() {
                    return true;
                }
            }
        }
    }
    false
}

fn decode_percent_ascii_once(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let b = (hi << 4) | lo;
                out.push(b as char);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn inspect_paranoia_rules(
    level: WafParanoiaLevel,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Option<(WafParanoiaLevel, &'static str)> {
    let raw_path_lower = path.to_ascii_lowercase();
    let raw_query_lower = query.to_ascii_lowercase();
    let decoded_path_once = decode_percent_ascii_once(path, false).to_ascii_lowercase();
    let decoded_path_twice =
        decode_percent_ascii_once(&decoded_path_once, false).to_ascii_lowercase();
    let decoded_query_once = decode_percent_ascii_once(query, true).to_ascii_lowercase();
    let decoded_query_twice =
        decode_percent_ascii_once(&decoded_query_once, true).to_ascii_lowercase();

    let body_slice = &body[..body.len().min(64 * 1024)];
    let body_lower = String::from_utf8_lossy(body_slice).to_ascii_lowercase();
    let decoded_body = decode_percent_ascii_once(&body_lower, true).to_ascii_lowercase();

    let mut header_buf = String::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            continue;
        }
        header_buf.push(' ');
        header_buf.push_str(&v.to_ascii_lowercase());
    }

    let targets = [
        raw_path_lower.as_str(),
        raw_query_lower.as_str(),
        decoded_path_once.as_str(),
        decoded_query_once.as_str(),
        body_lower.as_str(),
        decoded_body.as_str(),
        header_buf.as_str(),
    ];

    let contains_any = |needles: &[&str]| -> bool {
        targets
            .iter()
            .any(|hay| needles.iter().any(|n| hay.contains(n)))
    };

    // Seviye 1: Temel kritik SQL enjeksiyonu ve tek-kat yol geçişi kalıpları
    let l1_sqli = [
        "union select",
        "union all select",
        "or 1=1",
        "' or '1'='1",
        "waitfor delay",
        "sleep(",
    ];
    if contains_any(&l1_sqli) {
        return Some((WafParanoiaLevel::Level1, "PARANOIA-L1-SQLI"));
    }

    let raw_traversal_targets = [
        raw_path_lower.as_str(),
        raw_query_lower.as_str(),
        body_lower.as_str(),
        header_buf.as_str(),
    ];
    let l1_encoded_traversal = ["%2e%2e%2f", "%2e%2e/", "..%2f", "%2e%2e%5c"];
    if contains_any(&["../", "..\\"])
        || raw_traversal_targets
            .iter()
            .any(|hay| l1_encoded_traversal.iter().any(|n| hay.contains(n)))
    {
        return Some((WafParanoiaLevel::Level1, "PARANOIA-L1-TRAVERSAL"));
    }

    if level < WafParanoiaLevel::Level2 {
        return None;
    }

    // Seviye 2: SSRF/metadata hedefleri, çift kodlanmış yol geçişi ve ileri SQLi
    let l2_ssrf = [
        "169.254.169.254",
        "metadata.google.internal",
        "100.100.100.200",
        "file://",
        "gopher://",
        "dict://",
    ];
    if contains_any(&l2_ssrf) {
        return Some((WafParanoiaLevel::Level2, "PARANOIA-L2-SSRF"));
    }

    if raw_path_lower.contains("%252e%252e")
        || raw_query_lower.contains("%252e%252e")
        || raw_path_lower.contains("..%c0%af")
        || raw_query_lower.contains("..%c0%af")
        || raw_path_lower.contains("..%ef%bc%8f")
        || raw_query_lower.contains("..%ef%bc%8f")
        || decoded_path_twice.contains("../")
        || decoded_path_twice.contains("..\\")
        || decoded_query_twice.contains("../")
        || decoded_query_twice.contains("..\\")
    {
        return Some((WafParanoiaLevel::Level2, "PARANOIA-L2-TRAVERSAL-ENC"));
    }

    let l2_sqli_adv = [
        "information_schema",
        "load_file(",
        "into outfile",
        "benchmark(",
    ];
    if contains_any(&l2_sqli_adv) {
        return Some((WafParanoiaLevel::Level2, "PARANOIA-L2-SQLI-ADV"));
    }

    if level < WafParanoiaLevel::Level3 {
        return None;
    }

    // Seviye 3: Şablon enjeksiyonu (SSTI / JNDI), XXE ve kör SQL enjeksiyonu
    let l3_ssti = ["{{", "${jndi:", "<%=", "#{"];
    if contains_any(&l3_ssti) {
        return Some((WafParanoiaLevel::Level3, "PARANOIA-L3-SSTI"));
    }

    if contains_any(&["<!entity"])
        || (contains_any(&["<!doctype"]) && contains_any(&["system"]))
    {
        return Some((WafParanoiaLevel::Level3, "PARANOIA-L3-XXE"));
    }

    let l3_sqli_blind = ["pg_sleep(", "extractvalue(", "updatexml(", "char("];
    if contains_any(&l3_sqli_blind) {
        return Some((WafParanoiaLevel::Level3, "PARANOIA-L3-SQLI-BLIND"));
    }

    if level < WafParanoiaLevel::Level4 {
        return None;
    }

    // Seviye 4: En sıkı anomali kuralları (SQL yorumları, komut ayırıcıları, protokol anomalisi)
    let l4_sql_comments = ["/*", "*/", "-- ", ";--"];
    if contains_any(&l4_sql_comments) {
        return Some((WafParanoiaLevel::Level4, "PARANOIA-L4-SQL-COMMENT"));
    }

    let path_query_targets = [
        raw_path_lower.as_str(),
        raw_query_lower.as_str(),
        decoded_path_once.as_str(),
        decoded_query_once.as_str(),
    ];
    let cmd_seps = ["$(", "`", "||", "&&"];
    if path_query_targets
        .iter()
        .any(|hay| cmd_seps.iter().any(|sep| hay.contains(sep)))
    {
        return Some((WafParanoiaLevel::Level4, "PARANOIA-L4-CMD-SEPARATORS"));
    }

    if raw_path_lower.contains("%2f%2f")
        || raw_path_lower.contains("%5c")
        || raw_query_lower.contains("%5c")
        || method.eq_ignore_ascii_case("TRACE")
    {
        return Some((WafParanoiaLevel::Level4, "PARANOIA-L4-PROTOCOL-ANOMALY"));
    }

    None
}

/// L4 gelişmiş güvenlik politikasını (ACME muafiyeti, GeoIP/ASN, Under Attack, WAF Paranoya 1..4) değerlendirir.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_advanced_l4(
    policy: &L4AdvancedPolicy,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &[u8],
    country_code: Option<&str>,
    asn: Option<u32>,
) -> AdvancedSecurityVerdict {
    // 0. ACME HTTP-01 doğrulama yolları HER ZAMAN tüm L4 gelişmiş engellerden muaftır.
    if is_acme_challenge(path) {
        return AdvancedSecurityVerdict::Allowed;
    }

    // 1. GeoIP / ASN erişim politikası
    if policy.geo_asn.is_country_blocked(country_code) {
        return AdvancedSecurityVerdict::Blocked {
            reason: "403 Forbidden - GeoIP Country Blocked",
        };
    }

    if policy.geo_asn.is_asn_blocked(asn) {
        return AdvancedSecurityVerdict::Blocked {
            reason: "403 Forbidden - ASN Blocked",
        };
    }

    // 2. Saldırı Altında (Under Attack) modu ve `zmax_ua_clearance` çerez doğrulaması
    let cookie_name = effective_challenge_cookie_name(policy);
    let has_clearance = has_valid_clearance_cookie(headers, cookie_name);
    match policy.under_attack {
        UnderAttackMode::Off => {}
        UnderAttackMode::JsChallenge => {
            if !has_clearance {
                return AdvancedSecurityVerdict::JsChallengeRequired {
                    cookie_name: cookie_name.to_string(),
                    ttl_secs: policy.challenge_ttl_secs,
                };
            }
        }
        UnderAttackMode::Strict => {
            if !has_clearance {
                return AdvancedSecurityVerdict::Blocked {
                    reason: "403 Forbidden - Under Attack Strict Mode",
                };
            }
        }
    }

    // 3. WAF Paranoya 1..4 artan hassasiyet kuralları
    if let Some((level, rule_id)) =
        inspect_paranoia_rules(policy.waf_paranoia, method, path, query, headers, body)
    {
        return AdvancedSecurityVerdict::WafParanoiaBlocked { level, rule_id };
    }

    AdvancedSecurityVerdict::Allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acme_challenge_is_always_exempt_from_advanced_l4() {
        let policy = L4AdvancedPolicy {
            waf_paranoia: WafParanoiaLevel::Level4,
            under_attack: UnderAttackMode::Strict,
            geo_asn: GeoIpAsnPolicy {
                blocked_countries: vec!["TR".to_string()],
                allowed_countries: vec!["US".to_string()],
                blocked_asns: vec![64512],
            },
            ..Default::default()
        };

        let verdict = evaluate_advanced_l4(
            &policy,
            "GET",
            "/.well-known/acme-challenge/token-12345",
            "",
            &[],
            b"",
            Some("TR"),
            Some(64512),
        );
        assert_eq!(verdict, AdvancedSecurityVerdict::Allowed);

        let encoded_verdict = evaluate_advanced_l4(
            &policy,
            "GET",
            "/.well-known/acme-challenge/%2e%2e/token",
            "",
            &[],
            b"",
            Some("TR"),
            Some(64512),
        );
        assert_eq!(encoded_verdict, AdvancedSecurityVerdict::Allowed);
    }

    #[test]
    fn geoip_and_asn_policy_blocks_and_allows_correctly() {
        let policy = L4AdvancedPolicy {
            geo_asn: GeoIpAsnPolicy {
                blocked_countries: vec!["KP".to_string()],
                allowed_countries: vec!["TR".to_string(), "DE".to_string()],
                blocked_asns: vec![12345, 54321],
            },
            ..Default::default()
        };

        // İzinli ülke ve temiz ASN geçmeli
        assert_eq!(
            evaluate_advanced_l4(
                &policy,
                "GET",
                "/index.html",
                "",
                &[],
                b"",
                Some("tr"),
                Some(9121)
            ),
            AdvancedSecurityVerdict::Allowed
        );

        // Allowed listesi tanımlıyken listede olmayan veya bilinmeyen ülke engellenmeli
        assert_eq!(
            evaluate_advanced_l4(
                &policy,
                "GET",
                "/index.html",
                "",
                &[],
                b"",
                Some("FR"),
                Some(9121)
            ),
            AdvancedSecurityVerdict::Blocked {
                reason: "403 Forbidden - GeoIP Country Blocked"
            }
        );
        assert_eq!(
            evaluate_advanced_l4(&policy, "GET", "/index.html", "", &[], b"", None, Some(9121)),
            AdvancedSecurityVerdict::Blocked {
                reason: "403 Forbidden - GeoIP Country Blocked"
            }
        );

        // Engelli ASN reddedilmeli
        assert_eq!(
            evaluate_advanced_l4(
                &policy,
                "GET",
                "/index.html",
                "",
                &[],
                b"",
                Some("DE"),
                Some(12345)
            ),
            AdvancedSecurityVerdict::Blocked {
                reason: "403 Forbidden - ASN Blocked"
            }
        );
    }

    #[test]
    fn under_attack_js_challenge_and_clearance_cookie() {
        let policy = L4AdvancedPolicy {
            under_attack: UnderAttackMode::JsChallenge,
            challenge_ttl_secs: 900,
            ..Default::default()
        };

        // Çerez yokken JS meydan okuması istemeli
        let no_cookie =
            evaluate_advanced_l4(&policy, "GET", "/shop", "", &[], b"", None, None);
        assert_eq!(
            no_cookie,
            AdvancedSecurityVerdict::JsChallengeRequired {
                cookie_name: "zmax_ua_clearance".to_string(),
                ttl_secs: 900,
            }
        );

        // `zmax_ua_clearance` çerezi varsa geçmeli
        let headers = vec![(
            "Cookie".to_string(),
            "session=abc; zmax_ua_clearance=verified-token-1".to_string(),
        )];
        let with_cookie =
            evaluate_advanced_l4(&policy, "GET", "/shop", "", &headers, b"", None, None);
        assert_eq!(with_cookie, AdvancedSecurityVerdict::Allowed);

        // Strict mod çerezsiz isteği doğrudan engellemeli, çerezliyi geçirmeli
        let strict_policy = L4AdvancedPolicy {
            under_attack: UnderAttackMode::Strict,
            ..Default::default()
        };
        assert_eq!(
            evaluate_advanced_l4(&strict_policy, "GET", "/shop", "", &[], b"", None, None),
            AdvancedSecurityVerdict::Blocked {
                reason: "403 Forbidden - Under Attack Strict Mode"
            }
        );
        assert_eq!(
            evaluate_advanced_l4(&strict_policy, "GET", "/shop", "", &headers, b"", None, None),
            AdvancedSecurityVerdict::Allowed
        );
    }

    #[test]
    fn waf_paranoia_levels_1_to_4_escalate_sensitivity() {
        let make_policy = |lvl| L4AdvancedPolicy {
            waf_paranoia: lvl,
            ..Default::default()
        };

        // Seviye 1: Temel SQLi ve yol geçişi engellenir
        assert_eq!(
            evaluate_advanced_l4(
                &make_policy(WafParanoiaLevel::Level1),
                "GET",
                "/search",
                "q=1%20union%20select%201,2",
                &[],
                b"",
                None,
                None,
            ),
            AdvancedSecurityVerdict::WafParanoiaBlocked {
                level: WafParanoiaLevel::Level1,
                rule_id: "PARANOIA-L1-SQLI",
            }
        );

        // Seviye 1, SSRF metadata ve SSTI/SQL-yorum kalıplarını geçirir
        assert_eq!(
            evaluate_advanced_l4(
                &make_policy(WafParanoiaLevel::Level1),
                "GET",
                "/fetch",
                "url=http://169.254.169.254/latest/meta-data",
                &[],
                b"",
                None,
                None,
            ),
            AdvancedSecurityVerdict::Allowed
        );

        // Seviye 2: SSRF metadata ve çift kodlu traversal engellenir
        assert_eq!(
            evaluate_advanced_l4(
                &make_policy(WafParanoiaLevel::Level2),
                "GET",
                "/fetch",
                "url=http://169.254.169.254/latest/meta-data",
                &[],
                b"",
                None,
                None,
            ),
            AdvancedSecurityVerdict::WafParanoiaBlocked {
                level: WafParanoiaLevel::Level2,
                rule_id: "PARANOIA-L2-SSRF",
            }
        );
        assert_eq!(
            evaluate_advanced_l4(
                &make_policy(WafParanoiaLevel::Level2),
                "GET",
                "/files/%252e%252e/config.toml",
                "",
                &[],
                b"",
                None,
                None,
            ),
            AdvancedSecurityVerdict::WafParanoiaBlocked {
                level: WafParanoiaLevel::Level2,
                rule_id: "PARANOIA-L2-TRAVERSAL-ENC",
            }
        );

        // Seviye 2, SSTI kalıbını geçirir; Seviye 3 engeller
        assert_eq!(
            evaluate_advanced_l4(
                &make_policy(WafParanoiaLevel::Level2),
                "POST",
                "/render",
                "",
                &[],
                b"tpl={{7*7}}",
                None,
                None,
            ),
            AdvancedSecurityVerdict::Allowed
        );
        assert_eq!(
            evaluate_advanced_l4(
                &make_policy(WafParanoiaLevel::Level3),
                "POST",
                "/render",
                "",
                &[],
                b"tpl={{7*7}}",
                None,
                None,
            ),
            AdvancedSecurityVerdict::WafParanoiaBlocked {
                level: WafParanoiaLevel::Level3,
                rule_id: "PARANOIA-L3-SSTI",
            }
        );

        // Seviye 3, SQL yorumlarını geçirir; Seviye 4 engeller
        assert_eq!(
            evaluate_advanced_l4(
                &make_policy(WafParanoiaLevel::Level3),
                "GET",
                "/item",
                "note=/*comment*/",
                &[],
                b"",
                None,
                None,
            ),
            AdvancedSecurityVerdict::Allowed
        );
        assert_eq!(
            evaluate_advanced_l4(
                &make_policy(WafParanoiaLevel::Level4),
                "GET",
                "/item",
                "note=/*comment*/",
                &[],
                b"",
                None,
                None,
            ),
            AdvancedSecurityVerdict::WafParanoiaBlocked {
                level: WafParanoiaLevel::Level4,
                rule_id: "PARANOIA-L4-SQL-COMMENT",
            }
        );
    }

    #[test]
    fn paranoia_level_conversion_clamps_bounds() {
        assert_eq!(WafParanoiaLevel::from_u8(0), WafParanoiaLevel::Level1);
        assert_eq!(WafParanoiaLevel::from_u8(1), WafParanoiaLevel::Level1);
        assert_eq!(WafParanoiaLevel::from_u8(2), WafParanoiaLevel::Level2);
        assert_eq!(WafParanoiaLevel::from_u8(3), WafParanoiaLevel::Level3);
        assert_eq!(WafParanoiaLevel::from_u8(4), WafParanoiaLevel::Level4);
        assert_eq!(WafParanoiaLevel::from_u8(99), WafParanoiaLevel::Level4);
        assert_eq!(WafParanoiaLevel::Level3.as_u8(), 3);
    }
}
