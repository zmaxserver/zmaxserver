//! # Olay & Tehdit Uyarı Yöneticisi (Telegram / Slack / Discord / Webhook / E-posta)
//!
//! EP 508 fırtınası, ClamAV/Malware tespiti, eBPF ihlali veya Self-Healing
//! olayları için SSRF-güvenli hedef doğrulama, kural bazlı yönlendirme (`AlertRule`),
//! tekrar engelleme (cooldown / dedup) penceresi, kanal yükü biçimlendirme ve
//! dry-run/test bildirim planlaması sağlar.

use crate::tenant_spec::{contains_shell_metachar, validate_safe_identifier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Uyarı kanalı türleri.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertChannelKind {
    Telegram,
    Slack,
    Discord,
    Webhook,
    Email,
}

impl AlertChannelKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "telegram" => Ok(Self::Telegram),
            "slack" => Ok(Self::Slack),
            "discord" => Ok(Self::Discord),
            "webhook" => Ok(Self::Webhook),
            "email" | "mail" => Ok(Self::Email),
            other => Err(format!("Desteklenmeyen uyarı kanalı: {}", other)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Telegram => "telegram",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Webhook => "webhook",
            Self::Email => "email",
        }
    }
}

/// Önem derecesi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

/// Uyarı kanalı yapılandırması.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertChannelConfig {
    pub channel_id: String,
    pub kind: AlertChannelKind,
    pub target: String,
    pub enabled: bool,
    pub min_severity: AlertSeverity,
    pub cooldown_sec: u64,
}

/// Kurumsal API uyumluluğu için uyarı kanalı takma adı.
pub type AlertChannel = AlertChannelConfig;

impl AlertChannelConfig {
    /// SSRF ve şema güvenliğini doğrular (`https://` zorunlu; localhost/özel IP/metadata/IPv6-ULA yasak).
    pub fn validate(&self) -> Result<(), String> {
        validate_safe_identifier("channel_id", &self.channel_id)?;
        let target = self.target.trim();
        if target.is_empty()
            || target.chars().any(char::is_whitespace)
            || target.chars().any(char::is_control)
        {
            return Err("Uyarı hedefi boş olamaz ve boşluk/kontrol karakteri içeremez".to_string());
        }
        if self.kind == AlertChannelKind::Email {
            let parts: Vec<&str> = target.split('@').collect();
            if parts.len() != 2
                || parts[0].is_empty()
                || parts[1].is_empty()
                || !parts[1].contains('.')
                || contains_shell_metachar(target)
            {
                return Err("Geçersiz e-posta adresi".to_string());
            }
            return Ok(());
        }

        validate_ssrf_safe_https_url(target)
    }
}

/// HTTPS hedef URL'yi şema, kimlik bilgisi (userinfo), dahili alan adı ve özel/yerel IP'lere karşı doğrular.
pub fn validate_ssrf_safe_https_url(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err("Webhook / bot hedefleri güvenlik gereği https:// ile başlamalıdır".to_string());
    }
    let after_scheme = &url["https://".len()..];
    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("URL authority bölümü geçersiz veya userinfo ('@') içeriyor".to_string());
    }

    // IPv6 [addr]:port veya hostname:port ayrıştırması
    let host_part = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| "Kapanmamış IPv6 adresi".to_string())?;
        &authority[1..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host_low = host_part.to_ascii_lowercase();

    if host_low.is_empty()
        || host_low == "localhost"
        || host_low.ends_with(".local")
        || host_low.ends_with(".internal")
        || host_low.ends_with(".localhost")
        || host_low == "metadata.google.internal"
    {
        return Err(format!(
            "SSRF koruması nedeniyle hedef ana makine reddedildi: {}",
            host_low
        ));
    }

    if let Ok(ip) = host_low.parse::<IpAddr>() {
        if is_blocked_ssrf_ip(ip) {
            return Err(format!(
                "SSRF koruması nedeniyle özel/iç IP hedefi reddedildi: {}",
                ip
            ));
        }
    }
    Ok(())
}

fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ssrf_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

/// Kural bazlı uyarı yönlendirme tanımı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRule {
    pub rule_key: String,
    pub description: String,
    pub severity: AlertSeverity,
    pub cooldown_sec: u64,
    pub target_channels: Vec<String>,
    pub enabled: bool,
}

impl AlertRule {
    pub fn validate(&self) -> Result<(), String> {
        if self.rule_key.trim().is_empty()
            || self.rule_key.len() > 64
            || contains_shell_metachar(&self.rule_key)
        {
            return Err(format!("Geçersiz alert rule_key: {}", self.rule_key));
        }
        for ch in &self.target_channels {
            validate_safe_identifier("target_channel", ch)?;
        }
        Ok(())
    }
}

/// Gönderilen veya engellenen uyarı kaydı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertDispatchResult {
    pub channel_id: String,
    pub kind: AlertChannelKind,
    pub severity: AlertSeverity,
    pub rule_key: String,
    pub message: String,
    pub payload_preview: String,
    pub dry_run: bool,
    pub delivered: bool,
    pub suppressed_by_cooldown: bool,
    pub timestamp_unix: u64,
}

/// Kurumsal API uyumluluğu için uyarı gönderim kaydı takma adı.
pub type AlertDispatchRecord = AlertDispatchResult;

/// Uyarı yöneticisi.
#[derive(Debug, Clone, Default)]
pub struct AlertManager {
    channels: BTreeMap<String, AlertChannelConfig>,
    rules: BTreeMap<String, AlertRule>,
    last_sent_by_key: BTreeMap<String, u64>,
    history: Vec<AlertDispatchResult>,
}

impl AlertManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_channel(&mut self, cfg: AlertChannelConfig) -> Result<(), String> {
        cfg.validate()?;
        self.channels.insert(cfg.channel_id.clone(), cfg);
        Ok(())
    }

    pub fn list_channels(&self) -> Vec<AlertChannelConfig> {
        self.channels.values().cloned().collect()
    }

    pub fn register_rule(&mut self, rule: AlertRule) -> Result<(), String> {
        rule.validate()?;
        self.rules.insert(rule.rule_key.clone(), rule);
        Ok(())
    }

    pub fn list_rules(&self) -> Vec<AlertRule> {
        self.rules.values().cloned().collect()
    }

    /// Kanal türüne göre güvenli JSON/metin bildirim yükü hazırlar.
    pub fn build_channel_payload(
        kind: AlertChannelKind,
        severity: AlertSeverity,
        rule_key: &str,
        message: &str,
    ) -> String {
        let sev = match severity {
            AlertSeverity::Info => "INFO",
            AlertSeverity::Warning => "WARNING",
            AlertSeverity::Critical => "CRITICAL",
        };
        match kind {
            AlertChannelKind::Slack | AlertChannelKind::Webhook => serde_json::json!({
                "source": "zmax-server",
                "severity": sev,
                "rule": rule_key,
                "text": format!("[{}] {}: {}", sev, rule_key, message),
            })
            .to_string(),
            AlertChannelKind::Discord => serde_json::json!({
                "content": format!("[ZMAX {}] `{}`: {}", sev, rule_key, message)
            })
            .to_string(),
            AlertChannelKind::Telegram => serde_json::json!({
                "text": format!("[ZMAX {}] {}: {}", sev, rule_key, message),
                "disable_web_page_preview": true
            })
            .to_string(),
            AlertChannelKind::Email => format!("Subject: [ZMAX {}] {}\n\n{}", sev, rule_key, message),
        }
    }

    /// Belirli kanal için dry-run/test bildirimi hazırlar (cooldown uygular).
    pub fn test_channel(
        &mut self,
        channel_id: &str,
        severity: AlertSeverity,
        rule_key: &str,
        message: &str,
        now_unix: Option<u64>,
    ) -> Result<AlertDispatchResult, String> {
        self.dispatch_to_channel(channel_id, severity, rule_key, message, now_unix, true, None)
    }

    /// Kayıtlı bir `AlertRule` üzerinden hedef kanallara olay gönderir (cooldown penceresiyle).
    pub fn dispatch_rule(
        &mut self,
        rule_key: &str,
        message: &str,
        now_unix: Option<u64>,
        dry_run: bool,
    ) -> Result<Vec<AlertDispatchResult>, String> {
        let rule = self
            .rules
            .get(rule_key)
            .ok_or_else(|| format!("Uyarı kuralı bulunamadı: {}", rule_key))?
            .clone();
        if !rule.enabled {
            return Ok(Vec::new());
        }
        let mut results = Vec::new();
        for ch_id in &rule.target_channels {
            let res = self.dispatch_to_channel(
                ch_id,
                rule.severity,
                &rule.rule_key,
                message,
                now_unix,
                dry_run,
                Some(rule.cooldown_sec),
            )?;
            results.push(res);
        }
        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_to_channel(
        &mut self,
        channel_id: &str,
        severity: AlertSeverity,
        rule_key: &str,
        message: &str,
        now_unix: Option<u64>,
        dry_run: bool,
        override_cooldown: Option<u64>,
    ) -> Result<AlertDispatchResult, String> {
        let cfg = self
            .channels
            .get(channel_id)
            .ok_or_else(|| format!("Uyarı kanalı bulunamadı: {}", channel_id))?
            .clone();
        let ts = now_unix.unwrap_or_else(unix_now_secs);
        let payload_preview = Self::build_channel_payload(cfg.kind, severity, rule_key, message);

        if !cfg.enabled || severity < cfg.min_severity {
            let res = AlertDispatchResult {
                channel_id: cfg.channel_id,
                kind: cfg.kind,
                severity,
                rule_key: rule_key.to_string(),
                message: message.to_string(),
                payload_preview,
                dry_run,
                delivered: false,
                suppressed_by_cooldown: false,
                timestamp_unix: ts,
            };
            self.push_history(res.clone());
            return Ok(res);
        }

        let effective_cooldown = override_cooldown
            .map(|c| c.max(cfg.cooldown_sec))
            .unwrap_or(cfg.cooldown_sec);
        let dedup_key = format!("{}:{}", cfg.channel_id, rule_key);
        if let Some(&prev) = self.last_sent_by_key.get(&dedup_key) {
            if ts.saturating_sub(prev) < effective_cooldown {
                let res = AlertDispatchResult {
                    channel_id: cfg.channel_id,
                    kind: cfg.kind,
                    severity,
                    rule_key: rule_key.to_string(),
                    message: message.to_string(),
                    payload_preview,
                    dry_run,
                    delivered: false,
                    suppressed_by_cooldown: true,
                    timestamp_unix: ts,
                };
                self.push_history(res.clone());
                return Ok(res);
            }
        }

        self.last_sent_by_key.insert(dedup_key, ts);
        let res = AlertDispatchResult {
            channel_id: cfg.channel_id,
            kind: cfg.kind,
            severity,
            rule_key: rule_key.to_string(),
            message: message.to_string(),
            payload_preview,
            dry_run,
            delivered: true,
            suppressed_by_cooldown: false,
            timestamp_unix: ts,
        };
        self.push_history(res.clone());
        Ok(res)
    }

    fn push_history(&mut self, item: AlertDispatchResult) {
        if self.history.len() >= 128 {
            self.history.remove(0);
        }
        self.history.push(item);
    }

    pub fn history(&self) -> &[AlertDispatchResult] {
        &self.history
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssrf_blocks_metadata_private_cgnat_and_ipv6_ula() {
        let meta = AlertChannelConfig {
            channel_id: "meta".to_string(),
            kind: AlertChannelKind::Webhook,
            target: "https://169.254.169.254/latest/meta-data".to_string(),
            enabled: true,
            min_severity: AlertSeverity::Warning,
            cooldown_sec: 60,
        };
        assert!(meta.validate().is_err());

        for blocked_url in [
            "http://hooks.example.com/zmax",
            "https://127.0.0.1/hook",
            "https://10.0.0.5/hook",
            "https://100.64.0.1/hook",
            "https://[::1]/hook",
            "https://[fc00::1]/hook",
            "https://[fe80::1]/hook",
            "https://user:pass@hooks.example.com/hook",
            "https://metadata.google.internal/computeMetadata/v1",
        ] {
            let bad = AlertChannel {
                target: blocked_url.to_string(),
                ..meta.clone()
            };
            assert!(bad.validate().is_err(), "engellenmeliydi: {}", blocked_url);
        }

        let valid = AlertChannel {
            channel_id: "ops_slack".to_string(),
            kind: AlertChannelKind::Slack,
            target: "https://hooks.slack.com/services/T000/B000/XXX".to_string(),
            enabled: true,
            min_severity: AlertSeverity::Warning,
            cooldown_sec: 120,
        };
        assert!(valid.validate().is_ok());

        let email_ok = AlertChannel {
            channel_id: "ops_mail".to_string(),
            kind: AlertChannelKind::Email,
            target: "noc@example.org".to_string(),
            enabled: true,
            min_severity: AlertSeverity::Critical,
            cooldown_sec: 300,
        };
        assert!(email_ok.validate().is_ok());
    }

    #[test]
    fn test_cooldown_deduplication_and_rule_dispatch() {
        let mut mgr = AlertManager::new();
        mgr.register_channel(AlertChannelConfig {
            channel_id: "wh1".to_string(),
            kind: AlertChannelKind::Webhook,
            target: "https://alerts.example.org/hook".to_string(),
            enabled: true,
            min_severity: AlertSeverity::Info,
            cooldown_sec: 60,
        })
        .unwrap();

        mgr.register_rule(AlertRule {
            rule_key: "clamav.detect".to_string(),
            description: "ClamAV zararli tespiti".to_string(),
            severity: AlertSeverity::Critical,
            cooldown_sec: 90,
            target_channels: vec!["wh1".to_string()],
            enabled: true,
        })
        .unwrap();

        let first = mgr
            .dispatch_rule("clamav.detect", "Test uyarisi", Some(1000), true)
            .unwrap();
        assert_eq!(first.len(), 1);
        assert!(first[0].delivered);
        assert!(first[0].dry_run);
        assert!(!first[0].suppressed_by_cooldown);

        // 80 sn sonra hala 90 sn kural cooldown penceresi içinde -> bastırılmalı
        let second = mgr
            .dispatch_rule("clamav.detect", "Test uyarisi 2", Some(1080), true)
            .unwrap();
        assert!(!second[0].delivered);
        assert!(second[0].suppressed_by_cooldown);

        // 100 sn sonra pencere dolmuş olmalı -> tekrar iletilmeli
        let third = mgr
            .dispatch_rule("clamav.detect", "Test uyarisi 3", Some(1100), true)
            .unwrap();
        assert!(third[0].delivered);
    }
}
