//! # zmax-header
//! HTTP başlık haritası, normalizasyon ve kurumsal güvenlik başlıkları (HSTS, CSP, X-Frame).

use http::header::{HeaderMap, HeaderName, HeaderValue};
use std::collections::HashSet;

pub struct SecurityHeaders;

impl SecurityHeaders {
    /// Kurumsal standart güvenlik başlıklarını yanıta enjekte eder
    pub fn apply(headers: &mut HeaderMap) {
        headers.insert(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("SAMEORIGIN"),
        );
        headers.insert(
            HeaderName::from_static("x-xss-protection"),
            HeaderValue::from_static("1; mode=block"),
        );
        headers.insert(
            HeaderName::from_static("server"),
            HeaderValue::from_static("zmaxserver"),
        );
    }
}

/// Yapılandırılabilir HTTP güvenlik başlığı politikası.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityHeadersPolicy {
    pub hsts_enabled: bool,
    pub hsts_max_age: u64,
    pub hsts_include_subdomains: bool,
    pub x_frame_options: Option<String>,
    pub x_content_type_options: bool,
    pub referrer_policy: Option<String>,
    pub content_security_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub hide_server_tokens: bool,
}

impl Default for SecurityHeadersPolicy {
    fn default() -> Self {
        Self {
            hsts_enabled: true,
            hsts_max_age: 31_536_000,
            hsts_include_subdomains: false,
            x_frame_options: Some("SAMEORIGIN".to_string()),
            x_content_type_options: true,
            referrer_policy: Some("strict-origin-when-cross-origin".to_string()),
            content_security_policy: None,
            permissions_policy: None,
            hide_server_tokens: true,
        }
    }
}

impl SecurityHeadersPolicy {
    /// Ham HTTP yanıt başlık bloğuna (`out`) politika başlıklarını enjekte eder.
    /// Halihazırda bulunan başlıkları ezmez ve mükerrer yazmaz.
    pub fn append_headers(&self, out: &mut String, is_https: bool) {
        let had_terminator = out.ends_with("\r\n\r\n");
        if had_terminator {
            out.truncate(out.len() - 2);
        } else if !out.is_empty() && !out.ends_with("\r\n") {
            out.push_str("\r\n");
        }

        if self.hide_server_tokens {
            strip_leaky_tokens(out);
        }

        let existing = collect_existing_header_names(out);
        self.for_each_missing(&existing, is_https, |name, value| {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        });

        if had_terminator {
            out.push_str("\r\n");
        }
    }

    /// HTTP/2 yanıt başlık listesine (`headers`) `append_headers` ile AYNI ilkeyi uygular:
    /// HSTS yalnız `is_https` iken eklenir, mevcut başlıklar (büyük/küçük harf fark etmez)
    /// ezilmez ve mükerrer yazılmaz, `hide_server_tokens` iken sürüm sızdıran başlıklar çıkarılır.
    /// Eklenen başlık adları küçük harflidir (h2 gereği). Değeri h2 için geçersiz olan
    /// (satır sonu veya görünür ASCII dışı karakter içeren) politika başlığı atlanır; aksi halde
    /// h2 yanıt kurulamaz ve tüm akış düşerdi.
    pub fn append_header_pairs(&self, headers: &mut Vec<(String, String)>, is_https: bool) {
        if self.hide_server_tokens {
            headers.retain(|(name, _)| !is_leaky_header_name(&name.trim().to_ascii_lowercase()));
        }
        let existing: HashSet<String> = headers
            .iter()
            .map(|(name, _)| name.trim().to_ascii_lowercase())
            .collect();
        self.for_each_missing(&existing, is_https, |name, value| {
            if HeaderValue::from_str(value).is_ok() {
                headers.push((name.to_ascii_lowercase(), value.to_string()));
            }
        });
    }

    /// Mevcut başlıklarda (`existing`, küçük harfli ad) bulunmayan politika başlıklarını sırayla
    /// bildirir. HTTP/1.1 metin bloğu ve HTTP/2 listesi aynı kümeyi bu tek yerden alır.
    fn for_each_missing(
        &self,
        existing: &HashSet<String>,
        is_https: bool,
        mut emit: impl FnMut(&'static str, &str),
    ) {
        if is_https && self.hsts_enabled && !existing.contains("strict-transport-security") {
            let value = if self.hsts_include_subdomains {
                format!("max-age={}; includeSubDomains", self.hsts_max_age)
            } else {
                format!("max-age={}", self.hsts_max_age)
            };
            emit("Strict-Transport-Security", &value);
        }

        if self.x_content_type_options && !existing.contains("x-content-type-options") {
            emit("X-Content-Type-Options", "nosniff");
        }

        for (name, key, value) in [
            ("X-Frame-Options", "x-frame-options", &self.x_frame_options),
            ("Referrer-Policy", "referrer-policy", &self.referrer_policy),
            (
                "Content-Security-Policy",
                "content-security-policy",
                &self.content_security_policy,
            ),
            (
                "Permissions-Policy",
                "permissions-policy",
                &self.permissions_policy,
            ),
        ] {
            if let Some(val) = value {
                let trimmed = val.trim();
                if !trimmed.is_empty() && !existing.contains(key) {
                    emit(name, trimmed);
                }
            }
        }

        if self.hide_server_tokens && !existing.contains("server") {
            emit("Server", "zmaxserver");
        }
    }
}

fn collect_existing_header_names(raw: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    for (idx, line) in raw.split("\r\n").enumerate() {
        // İlk satır durum satırıdır (HTTP/1.1 200 OK)
        if idx == 0 && line.starts_with("HTTP/") {
            continue;
        }
        if let Some((name, _)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if !lower.is_empty() {
                names.insert(lower);
            }
        }
    }
    names
}

/// Sunucu/uygulama sürümünü sızdıran başlıklar (`lower` küçük harfli başlık adı olmalıdır).
fn is_leaky_header_name(lower: &str) -> bool {
    matches!(
        lower,
        "x-powered-by" | "x-aspnet-version" | "x-aspnetmvc-version"
    )
}

fn strip_leaky_tokens(raw: &mut String) {
    let mut filtered = String::with_capacity(raw.len());
    let trailing_crlf = raw.ends_with("\r\n");
    for (idx, line) in raw.split("\r\n").enumerate() {
        if line.is_empty() {
            continue;
        }
        if idx > 0 {
            if let Some((name, _)) = line.split_once(':') {
                let lower = name.trim().to_ascii_lowercase();
                if is_leaky_header_name(&lower) {
                    continue;
                }
            }
        }
        filtered.push_str(line);
        filtered.push_str("\r\n");
    }
    if !trailing_crlf && filtered.ends_with("\r\n") {
        filtered.truncate(filtered.len() - 2);
    }
    *raw = filtered;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_legacy_security_headers_apply() {
        let mut map = HeaderMap::new();
        SecurityHeaders::apply(&mut map);
        assert_eq!(map.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(map.get("x-frame-options").unwrap(), "SAMEORIGIN");
        assert_eq!(map.get("x-xss-protection").unwrap(), "1; mode=block");
        assert_eq!(map.get("server").unwrap(), "zmaxserver");
    }

    #[test]
    fn test_policy_append_headers_http_vs_https() {
        let policy = SecurityHeadersPolicy {
            hsts_enabled: true,
            hsts_max_age: 63_072_000,
            hsts_include_subdomains: true,
            content_security_policy: Some("default-src 'self'".to_string()),
            permissions_policy: Some("geolocation=()".to_string()),
            ..Default::default()
        };

        let mut http_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_string();
        policy.append_headers(&mut http_resp, false);
        assert!(!http_resp.contains("Strict-Transport-Security"));
        assert!(http_resp.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(http_resp.contains("X-Frame-Options: SAMEORIGIN\r\n"));
        assert!(http_resp.contains("Referrer-Policy: strict-origin-when-cross-origin\r\n"));
        assert!(http_resp.contains("Content-Security-Policy: default-src 'self'\r\n"));
        assert!(http_resp.contains("Permissions-Policy: geolocation=()\r\n"));
        assert!(http_resp.contains("Server: zmaxserver\r\n"));
        assert!(http_resp.ends_with("\r\n\r\n"));

        let mut https_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_string();
        policy.append_headers(&mut https_resp, true);
        assert!(https_resp.contains(
            "Strict-Transport-Security: max-age=63072000; includeSubDomains\r\n"
        ));
        assert!(https_resp.ends_with("\r\n\r\n"));
    }

    #[test]
    fn test_policy_does_not_overwrite_or_duplicate_existing_headers() {
        let policy = SecurityHeadersPolicy::default();
        let mut resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "server: custom-app\r\n",
            "x-frame-options: DENY\r\n",
            "X-Powered-By: PHP/8.3\r\n",
            "\r\n"
        )
        .to_string();

        policy.append_headers(&mut resp, true);
        assert!(resp.contains("x-frame-options: DENY\r\n"));
        assert!(!resp.contains("SAMEORIGIN"));
        assert_eq!(resp.to_ascii_lowercase().matches("x-frame-options:").count(), 1);
        assert_eq!(resp.to_ascii_lowercase().matches("server:").count(), 1);
        assert!(resp.contains("server: custom-app\r\n"));
        assert!(!resp.contains("X-Powered-By"));
        assert!(resp.ends_with("\r\n\r\n"));
    }

    #[test]
    fn test_policy_appends_to_open_header_block() {
        let policy = SecurityHeadersPolicy {
            hide_server_tokens: false,
            ..Default::default()
        };
        let mut partial = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n".to_string();
        policy.append_headers(&mut partial, false);
        assert!(partial.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(!partial.contains("Server: zmaxserver"));
        assert!(!partial.ends_with("\r\n\r\n"));
        assert!(partial.ends_with("\r\n"));
    }

    /// HTTP/1.1 metin bloğuna politikanın eklediği (küçük harfli ad, değer) çiftleri.
    fn h1_added(policy: &SecurityHeadersPolicy, is_https: bool) -> Vec<(String, String)> {
        let mut raw = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_string();
        policy.append_headers(&mut raw, is_https);
        raw.split("\r\n")
            .skip(1)
            .filter_map(|line| line.split_once(": "))
            .filter(|(name, _)| !name.eq_ignore_ascii_case("content-type"))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_string()))
            .collect()
    }

    /// HTTP/2 başlık listesine politikanın eklediği çiftler.
    fn h2_added(policy: &SecurityHeadersPolicy, is_https: bool) -> Vec<(String, String)> {
        let mut pairs = vec![("content-type".to_string(), "text/html".to_string())];
        policy.append_header_pairs(&mut pairs, is_https);
        pairs
            .into_iter()
            .filter(|(name, _)| name != "content-type")
            .collect()
    }

    #[test]
    fn test_pairs_match_http1_for_every_policy_shape() {
        let rich = SecurityHeadersPolicy {
            hsts_max_age: 63_072_000,
            hsts_include_subdomains: true,
            content_security_policy: Some("default-src 'self'".to_string()),
            permissions_policy: Some("geolocation=()".to_string()),
            ..Default::default()
        };
        let bare = SecurityHeadersPolicy {
            hsts_enabled: false,
            x_frame_options: None,
            x_content_type_options: false,
            referrer_policy: None,
            hide_server_tokens: false,
            ..Default::default()
        };
        for policy in [&SecurityHeadersPolicy::default(), &rich, &bare] {
            for is_https in [false, true] {
                assert_eq!(
                    h1_added(policy, is_https),
                    h2_added(policy, is_https),
                    "{policy:?} https={is_https}"
                );
            }
        }
        // Boş kümelerin eşitliğiyle yanılmamak için: zengin ilke HTTPS'te 7 başlık ekler.
        assert_eq!(h2_added(&rich, true).len(), 7);
        assert!(h2_added(&bare, true).is_empty());
    }

    #[test]
    fn test_pairs_add_hsts_only_over_https_with_exact_value() {
        let hsts = |policy: &SecurityHeadersPolicy, is_https: bool| {
            h2_added(policy, is_https)
                .into_iter()
                .find(|(name, _)| name == "strict-transport-security")
                .map(|(_, value)| value)
        };
        let plain = SecurityHeadersPolicy::default();
        let subs = SecurityHeadersPolicy {
            hsts_include_subdomains: true,
            ..Default::default()
        };
        let off = SecurityHeadersPolicy {
            hsts_enabled: false,
            ..Default::default()
        };
        assert_eq!(hsts(&plain, false), None);
        assert_eq!(hsts(&plain, true).as_deref(), Some("max-age=31536000"));
        assert_eq!(
            hsts(&subs, true).as_deref(),
            Some("max-age=31536000; includeSubDomains")
        );
        assert_eq!(hsts(&off, true), None);
    }

    #[test]
    fn test_pairs_keep_existing_headers_and_strip_leaky_tokens() {
        let mut headers = vec![
            ("Server".to_string(), "custom-app".to_string()),
            ("X-Frame-Options".to_string(), "DENY".to_string()),
            (
                "Strict-Transport-Security".to_string(),
                "max-age=60".to_string(),
            ),
            ("X-Powered-By".to_string(), "PHP/8.3".to_string()),
            ("x-aspnet-version".to_string(), "4.0".to_string()),
        ];
        SecurityHeadersPolicy::default().append_header_pairs(&mut headers, true);
        let count = |name: &str| {
            headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                .count()
        };
        assert_eq!(count("server"), 1);
        assert_eq!(count("x-frame-options"), 1);
        assert_eq!(count("strict-transport-security"), 1);
        assert!(headers.contains(&("X-Frame-Options".to_string(), "DENY".to_string())));
        assert!(headers.contains(&(
            "Strict-Transport-Security".to_string(),
            "max-age=60".to_string()
        )));
        assert!(headers.contains(&("Server".to_string(), "custom-app".to_string())));
        assert_eq!(count("x-powered-by"), 0);
        assert_eq!(count("x-aspnet-version"), 0);
        assert_eq!(count("x-content-type-options"), 1);
    }

    #[test]
    fn test_pairs_leave_server_tokens_alone_when_not_hidden() {
        let policy = SecurityHeadersPolicy {
            hide_server_tokens: false,
            ..Default::default()
        };
        let mut headers = vec![("x-powered-by".to_string(), "PHP/8.3".to_string())];
        policy.append_header_pairs(&mut headers, false);
        assert!(headers.iter().any(|(name, _)| name == "x-powered-by"));
        assert!(!headers.iter().any(|(name, _)| name == "server"));
    }

    #[test]
    fn test_pairs_skip_values_http2_would_reject() {
        let policy = SecurityHeadersPolicy {
            content_security_policy: Some("default-src 'self';\nimg-src *".to_string()),
            permissions_policy: Some("geolocation=(self)".to_string()),
            ..Default::default()
        };
        let added = h2_added(&policy, true);
        assert!(!added
            .iter()
            .any(|(name, _)| name == "content-security-policy"));
        assert!(added
            .iter()
            .any(|(name, value)| name == "permissions-policy" && value == "geolocation=(self)"));
        assert!(added.iter().any(|(name, _)| name == "x-frame-options"));
    }
}
