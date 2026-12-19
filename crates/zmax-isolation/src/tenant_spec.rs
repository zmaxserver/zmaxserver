//! Evrensel çoklu panel kiracı izolasyon sözleşmesi (`TenantSpec`).
//!
//! Plesk, cPanel/WHM, DirectAdmin, HestiaCP, aaPanel, CyberPanel, ZPanel ve Standalone
//! adaptörlerinin tamamı bu şema üzerinden `zmax-isolatord` ile haberleşir.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use zmax_config::validate_domain;

/// Desteklenen hosting kontrol panelleri.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PanelType {
    Plesk,
    #[serde(alias = "whm")]
    Cpanel,
    DirectAdmin,
    #[serde(alias = "hestia")]
    HestiaCp,
    #[serde(alias = "btpanel")]
    AaPanel,
    CyberPanel,
    ZPanel,
    Standalone,
}

impl Default for PanelType {
    fn default() -> Self {
        Self::Standalone
    }
}

impl PanelType {
    /// Panel türünün standart küçük harf kimliğini döndürür.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Plesk => "plesk",
            Self::Cpanel => "cpanel",
            Self::DirectAdmin => "directadmin",
            Self::HestiaCp => "hestiacp",
            Self::AaPanel => "aapanel",
            Self::CyberPanel => "cyberpanel",
            Self::ZPanel => "zpanel",
            Self::Standalone => "standalone",
        }
    }

    /// Panelin varsayılan servis kullanıcısını döndürür (`zmaxadm` grubuna eklenecek kullanıcı).
    pub fn default_service_user(&self) -> &'static str {
        match self {
            Self::Plesk => "psaadm",
            Self::Cpanel => "cpanel",
            Self::DirectAdmin => "diradmin",
            Self::HestiaCp => "hestiaweb",
            Self::AaPanel => "www",
            Self::CyberPanel => "cyberpanel",
            Self::ZPanel => "zpanel",
            Self::Standalone => "zmax",
        }
    }
}

impl fmt::Display for PanelType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kiracıya bağlı tekil domain ve PHP çalışma zamanı tanımı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TenantDomainSpec {
    pub name: String,
    pub doc_root: String,
    pub php_sapi: String,
    pub php_version: String,
    #[serde(default)]
    pub aliases: Vec<String>,
}

impl Default for TenantDomainSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            doc_root: String::new(),
            php_sapi: "fpm".to_string(),
            php_version: "8.4".to_string(),
            aliases: Vec::new(),
        }
    }
}

/// Kiracı LVE / cgroups v2 / EP / CageFS / DB / Egress kaynak sınırları.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TenantLimitsSpec {
    pub profile: String,
    pub cpu_quota_percent: u32,
    pub mem_high_mb: u64,
    pub mem_max_mb: u64,
    pub mem_swap_max_mb: u64,
    pub io_read_bps: u64,
    pub io_write_bps: u64,
    pub iops_max: u64,
    pub nproc_max: u32,
    pub entry_processes: u32,
    pub ep_queue_timeout_ms: u64,
    pub ep_status_code: u16,
    pub cage_mode: String,
    pub cli_allowlist: Vec<String>,
    pub snuffleupagus_mode: String,
    pub snuffleupagus_profile: String,
    pub redis_isolated_socket: Option<String>,
    pub db_mode: String,
    pub db_max_connections: u32,
    pub db_max_query_time_sec: u32,
    pub egress_mode: String,
    pub block_smtp_ports: bool,
    pub allow_outbound_ports: Vec<u16>,
}

impl Default for TenantLimitsSpec {
    fn default() -> Self {
        Self::standard()
    }
}

impl TenantLimitsSpec {
    /// Starter paketi sınırları (%50 CPU, 384/512 MB RAM, 10 EP, 32 Tasks).
    pub fn starter() -> Self {
        Self {
            profile: "starter".to_string(),
            cpu_quota_percent: 50,
            mem_high_mb: 384,
            mem_max_mb: 512,
            mem_swap_max_mb: 0,
            io_read_bps: 20 * 1024 * 1024,
            io_write_bps: 10 * 1024 * 1024,
            iops_max: 1000,
            nproc_max: 32,
            entry_processes: 10,
            ep_queue_timeout_ms: 1500,
            ep_status_code: 508,
            cage_mode: "systemd_landlock".to_string(),
            cli_allowlist: vec!["wp".to_string(), "composer".to_string()],
            snuffleupagus_mode: "enforce".to_string(),
            snuffleupagus_profile: "wordpress".to_string(),
            redis_isolated_socket: None,
            db_mode: "shared_governed".to_string(),
            db_max_connections: 15,
            db_max_query_time_sec: 15,
            egress_mode: "restricted".to_string(),
            block_smtp_ports: true,
            allow_outbound_ports: vec![80, 443],
        }
    }

    /// Standard paketi sınırları (%100 CPU, 768/1024 MB RAM, 20 EP, 64 Tasks).
    pub fn standard() -> Self {
        Self {
            profile: "standard".to_string(),
            cpu_quota_percent: 100,
            mem_high_mb: 768,
            mem_max_mb: 1024,
            mem_swap_max_mb: 0,
            io_read_bps: 50 * 1024 * 1024,
            io_write_bps: 25 * 1024 * 1024,
            iops_max: 2000,
            nproc_max: 64,
            entry_processes: 20,
            ep_queue_timeout_ms: 1500,
            ep_status_code: 508,
            cage_mode: "systemd_landlock".to_string(),
            cli_allowlist: vec!["wp".to_string(), "composer".to_string(), "git".to_string()],
            snuffleupagus_mode: "enforce".to_string(),
            snuffleupagus_profile: "wordpress".to_string(),
            redis_isolated_socket: None,
            db_mode: "shared_governed".to_string(),
            db_max_connections: 25,
            db_max_query_time_sec: 15,
            egress_mode: "restricted".to_string(),
            block_smtp_ports: true,
            allow_outbound_ports: vec![80, 443],
        }
    }

    /// Business paketi sınırları (%200 CPU, 1536/2048 MB RAM, 40 EP, 128 Tasks).
    pub fn business() -> Self {
        Self {
            profile: "business".to_string(),
            cpu_quota_percent: 200,
            mem_high_mb: 1536,
            mem_max_mb: 2048,
            mem_swap_max_mb: 0,
            io_read_bps: 100 * 1024 * 1024,
            io_write_bps: 50 * 1024 * 1024,
            iops_max: 4000,
            nproc_max: 128,
            entry_processes: 40,
            ep_queue_timeout_ms: 2000,
            ep_status_code: 508,
            cage_mode: "systemd_landlock".to_string(),
            cli_allowlist: vec![
                "wp".to_string(),
                "composer".to_string(),
                "git".to_string(),
                "node".to_string(),
            ],
            snuffleupagus_mode: "enforce".to_string(),
            snuffleupagus_profile: "wordpress".to_string(),
            redis_isolated_socket: None,
            db_mode: "shared_governed".to_string(),
            db_max_connections: 50,
            db_max_query_time_sec: 20,
            egress_mode: "restricted".to_string(),
            block_smtp_ports: true,
            allow_outbound_ports: vec![80, 443],
        }
    }

    /// VIP paketi sınırları (%400 CPU, 3072/4096 MB RAM, 80 EP, 256 Tasks).
    pub fn vip() -> Self {
        Self {
            profile: "vip".to_string(),
            cpu_quota_percent: 400,
            mem_high_mb: 3072,
            mem_max_mb: 4096,
            mem_swap_max_mb: 0,
            io_read_bps: 250 * 1024 * 1024,
            io_write_bps: 150 * 1024 * 1024,
            iops_max: 8000,
            nproc_max: 256,
            entry_processes: 80,
            ep_queue_timeout_ms: 3000,
            ep_status_code: 508,
            cage_mode: "systemd_landlock".to_string(),
            cli_allowlist: vec![
                "wp".to_string(),
                "composer".to_string(),
                "git".to_string(),
                "node".to_string(),
                "python".to_string(),
            ],
            snuffleupagus_mode: "simulation".to_string(),
            snuffleupagus_profile: "wordpress".to_string(),
            redis_isolated_socket: None,
            db_mode: "isolated_podman".to_string(),
            db_max_connections: 100,
            db_max_query_time_sec: 30,
            egress_mode: "monitor".to_string(),
            block_smtp_ports: false,
            allow_outbound_ports: vec![80, 443, 587],
        }
    }

    /// Profil adına göre hazır sınır şablonu döndürür.
    pub fn for_profile(profile: &str) -> Result<Self, String> {
        match profile.trim().to_ascii_lowercase().as_str() {
            "starter" => Ok(Self::starter()),
            "standard" => Ok(Self::standard()),
            "business" => Ok(Self::business()),
            "vip" => Ok(Self::vip()),
            "custom" => {
                let mut spec = Self::standard();
                spec.profile = "custom".to_string();
                Ok(spec)
            }
            other => Err(format!("Bilinmeyen izolasyon profili: '{}'", other)),
        }
    }

    /// Sınır değerlerini ve politika modlarını katı biçimde doğrular.
    pub fn validate(&self) -> Result<(), String> {
        let profile = self.profile.trim().to_ascii_lowercase();
        if !matches!(
            profile.as_str(),
            "starter" | "standard" | "business" | "vip" | "custom"
        ) {
            return Err(format!("Geçersiz limits.profile: '{}'", self.profile));
        }

        if self.cpu_quota_percent == 0 || self.cpu_quota_percent > 12_800 {
            return Err(format!(
                "cpu_quota_percent 1 ile 12800 arasında olmalıdır (gelen: {})",
                self.cpu_quota_percent
            ));
        }

        if self.mem_max_mb == 0 || self.mem_high_mb == 0 {
            return Err("mem_high_mb ve mem_max_mb sıfırdan büyük olmalıdır".to_string());
        }
        if self.mem_high_mb > self.mem_max_mb {
            return Err(format!(
                "mem_high_mb ({}) mem_max_mb ({}) değerini aşamaz",
                self.mem_high_mb, self.mem_max_mb
            ));
        }

        if self.nproc_max == 0 || self.nproc_max > 65_535 {
            return Err(format!("Geçersiz nproc_max: {}", self.nproc_max));
        }
        if self.entry_processes == 0 || self.entry_processes > 10_000 {
            return Err(format!(
                "Geçersiz entry_processes: {}",
                self.entry_processes
            ));
        }
        if self.ep_status_code < 400 || self.ep_status_code > 599 {
            return Err(format!(
                "Geçersiz ep_status_code: {} (400..=599 beklenir)",
                self.ep_status_code
            ));
        }

        let cage = self.cage_mode.trim().to_ascii_lowercase();
        if cage == "firejail" || cage.contains("firejail") {
            return Err(
                "Firejail güvenlik nedeniyle desteklenmiyor ve kesinlikle reddedilir".to_string(),
            );
        }
        if !matches!(
            cage.as_str(),
            "off" | "systemd" | "systemd_landlock" | "bwrap" | "nsjail"
        ) {
            return Err(format!("Geçersiz cage_mode: '{}'", self.cage_mode));
        }

        let snuffle = self.snuffleupagus_mode.trim().to_ascii_lowercase();
        if !matches!(snuffle.as_str(), "off" | "simulation" | "enforce") {
            return Err(format!(
                "Geçersiz snuffleupagus_mode: '{}'",
                self.snuffleupagus_mode
            ));
        }
        if !self.snuffleupagus_profile.trim().is_empty() {
            validate_safe_identifier("snuffleupagus_profile", &self.snuffleupagus_profile)?;
        }

        let db_mode = self.db_mode.trim().to_ascii_lowercase();
        if !matches!(
            db_mode.as_str(),
            "off" | "shared_governed" | "isolated_podman"
        ) {
            return Err(format!("Geçersiz db_mode: '{}'", self.db_mode));
        }

        let egress = self.egress_mode.trim().to_ascii_lowercase();
        if !matches!(egress.as_str(), "off" | "monitor" | "restricted") {
            return Err(format!("Geçersiz egress_mode: '{}'", self.egress_mode));
        }

        for cmd in &self.cli_allowlist {
            validate_cli_binary_name(cmd)?;
        }

        if let Some(sock) = &self.redis_isolated_socket {
            if !sock.trim().is_empty() {
                validate_safe_abs_path("redis_isolated_socket", sock)?;
            }
        }

        Ok(())
    }
}

/// Tüm panellerin `zmax-isolatord` servisine gönderdiği evrensel kiracı sözleşmesi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TenantSpec {
    pub panel_type: PanelType,
    pub tenant_id: String,
    pub tenant_user: String,
    pub tenant_uid: u32,
    pub tenant_gid: u32,
    pub home_dir: String,
    pub domains: Vec<TenantDomainSpec>,
    pub limits: TenantLimitsSpec,
    pub db_users: Vec<String>,
}

impl Default for TenantSpec {
    fn default() -> Self {
        Self {
            panel_type: PanelType::Standalone,
            tenant_id: String::new(),
            tenant_user: String::new(),
            tenant_uid: 1000,
            tenant_gid: 1000,
            home_dir: String::new(),
            domains: Vec::new(),
            limits: TenantLimitsSpec::default(),
            db_users: Vec::new(),
        }
    }
}

impl TenantSpec {
    /// Kiracı sözleşmesinin tüm alanlarını enjeksiyon, path traversal ve geçersiz değerlere karşı doğrular.
    pub fn validate(&self) -> Result<(), String> {
        validate_safe_identifier("tenant_id", &self.tenant_id)?;
        validate_linux_username(&self.tenant_user)?;

        if self.tenant_uid == 0 || self.tenant_gid == 0 {
            return Err("root UID/GID (0) kiracı izolasyonu için kullanılamaz".to_string());
        }

        validate_safe_abs_path("home_dir", &self.home_dir)?;

        if self.domains.is_empty() {
            return Err("En az bir domain tanımı (domains) gereklidir".to_string());
        }

        for dom in &self.domains {
            validate_domain(&dom.name)
                .map_err(|e| format!("Geçersiz domain '{}': {}", dom.name, e))?;
            for alias in &dom.aliases {
                validate_domain(alias)
                    .map_err(|e| format!("Geçersiz domain alias '{}': {}", alias, e))?;
            }
            validate_safe_abs_path("doc_root", &dom.doc_root)?;
            validate_php_sapi(&dom.php_sapi)?;
            validate_php_version(&dom.php_version)?;
        }

        for db_user in &self.db_users {
            validate_db_user(db_user)?;
        }

        self.limits.validate()?;
        Ok(())
    }
}

/// Dize içinde kabuk metakarakteri veya kontrol karakteri olup olmadığını denetler.
pub fn contains_shell_metachar(raw: &str) -> bool {
    raw.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '&'
                    | '|'
                    | '$'
                    | '`'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | '<'
                    | '>'
                    | '\\'
                    | '\''
                    | '"'
                    | '*'
                    | '?'
                    | '~'
                    | '!'
                    | '#'
                    | '%'
                    | '='
            )
    })
}

/// Linux POSIX kiracı kullanıcı adını katı biçimde doğrular (`root` ve sistem dışı karakterler reddedilir).
pub fn validate_linux_username(raw: &str) -> Result<(), String> {
    if raw != raw.trim() || raw.is_empty() || raw.len() > 32 {
        return Err(format!(
            "Geçersiz kiracı kullanıcı adı '{}': 1-32 karakter ve boşluksuz olmalıdır",
            raw
        ));
    }
    if contains_shell_metachar(raw) || raw.contains("..") || raw.contains('/') {
        return Err(format!(
            "Kullanıcı adı '{}' güvensiz karakter içeriyor",
            raw
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "root" | "daemon" | "bin" | "sys" | "sync" | "shutdown" | "halt" | "nobody"
    ) {
        return Err(format!(
            "Ayrıcalıklı/sistem kullanıcısı '{}' kiracı olarak atanamaz",
            raw
        ));
    }
    let mut bytes = raw.bytes();
    let first = bytes
        .next()
        .ok_or_else(|| "Boş kullanıcı adı".to_string())?;
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err(format!(
            "Kullanıcı adı '{}' küçük ASCII harf veya '_' ile başlamalıdır",
            raw
        ));
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
        return Err(format!(
            "Kullanıcı adı '{}' yalnızca [a-z0-9_-] içerebilir",
            raw
        ));
    }
    Ok(())
}

/// Mutlak Unix dosya yolunu `..` path traversal, Windows ayracı ve shell metakarakterlerine karşı doğrular.
pub fn validate_safe_abs_path(field: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw != raw.trim() || raw.chars().any(char::is_whitespace) {
        return Err(format!(
            "{} boş olamaz ve boşluk karakteri içeremez: '{}'",
            field, raw
        ));
    }
    if contains_shell_metachar(raw) {
        return Err(format!(
            "{} güvensiz metakarakter içeriyor: '{}'",
            field, raw
        ));
    }
    if !raw.starts_with('/') {
        return Err(format!(
            "{} mutlak Unix yolu ('/') olmalıdır: '{}'",
            field, raw
        ));
    }
    if raw.contains("..") {
        return Err(format!(
            "{} içinde '..' path traversal yasaktır: '{}'",
            field, raw
        ));
    }
    if raw.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(format!(
            "{} içinde '.' veya '..' segmenti yasaktır: '{}'",
            field, raw
        ));
    }
    // Windows tarzı sürücü ön eki veya ters eğik çizgi engeli
    if raw.contains(':')
        || Path::new(raw)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "{} geçersiz yol bileşeni içeriyor: '{}'",
            field, raw
        ));
    }
    if raw == "/" {
        return Err(format!("{} kök dizin ('/') olamaz", field));
    }
    Ok(())
}

/// Kimlik/profil gibi kısa tanımlayıcı alanları doğrular (`[a-zA-Z0-9_-]`).
pub fn validate_safe_identifier(field: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw != raw.trim() || raw.len() > 64 {
        return Err(format!("{} 1-64 karakter arasında olmalıdır", field));
    }
    if contains_shell_metachar(raw) || raw.contains("..") || raw.contains('/') {
        return Err(format!("{} geçersiz karakter içeriyor: '{}'", field, raw));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "{} yalnızca [a-zA-Z0-9_-] içerebilir: '{}'",
            field, raw
        ));
    }
    Ok(())
}

/// CLI ikili adını yalnızca kısa komut adı olarak doğrular (`/` ve `..` yasaktır).
pub fn validate_cli_binary_name(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw != raw.trim() || raw.len() > 32 {
        return Err(format!("Geçersiz CLI ikili adı: '{}'", raw));
    }
    if contains_shell_metachar(raw) || raw.contains('/') || raw.contains("..") {
        return Err(format!(
            "CLI ikili adı '{}' yol veya metakarakter içeremez",
            raw
        ));
    }
    if raw.eq_ignore_ascii_case("firejail") {
        return Err("Firejail CLI beyaz listesine eklenemez".to_string());
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(format!("Geçersiz CLI ikili adı: '{}'", raw));
    }
    Ok(())
}

fn validate_php_sapi(raw: &str) -> Result<(), String> {
    let lower = raw.trim().to_ascii_lowercase();
    if !matches!(
        lower.as_str(),
        "fpm" | "php-fpm" | "lsapi" | "fcgi" | "fastcgi" | "cgi" | "none"
    ) {
        return Err(format!("Desteklenmeyen php_sapi değeri: '{}'", raw));
    }
    Ok(())
}

fn validate_php_version(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 16 || contains_shell_metachar(trimmed) {
        return Err(format!("Geçersiz php_version değeri: '{}'", raw));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b.is_ascii_alphabetic() || b == b'-')
    {
        return Err(format!("Geçersiz php_version biçimi: '{}'", raw));
    }
    Ok(())
}

fn validate_db_user(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw != raw.trim() || raw.len() > 64 {
        return Err(format!("Geçersiz db_user adı: '{}'", raw));
    }
    if contains_shell_metachar(raw) || raw.contains("..") || raw.contains('/') {
        return Err(format!("db_user '{}' güvensiz karakter içeriyor", raw));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "db_user '{}' yalnızca [a-zA-Z0-9_-] içerebilir",
            raw
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> TenantSpec {
        TenantSpec {
            panel_type: PanelType::Plesk,
            tenant_id: "sub_42".to_string(),
            tenant_user: "web101".to_string(),
            tenant_uid: 1001,
            tenant_gid: 1001,
            home_dir: "/var/www/vhosts/example.com".to_string(),
            domains: vec![TenantDomainSpec {
                name: "example.com".to_string(),
                doc_root: "/var/www/vhosts/example.com/httpdocs".to_string(),
                php_sapi: "lsapi".to_string(),
                php_version: "8.4".to_string(),
                aliases: vec!["www.example.com".to_string()],
            }],
            limits: TenantLimitsSpec::standard(),
            db_users: vec!["web101_wp".to_string()],
        }
    }

    #[test]
    fn valid_tenant_spec_passes() {
        let spec = sample_spec();
        assert!(spec.validate().is_ok());
    }

    #[test]
    fn rejects_shell_metacharacters_and_injection() {
        let mut spec = sample_spec();
        spec.tenant_user = "web101;rm".to_string();
        assert!(spec.validate().is_err());

        let mut spec2 = sample_spec();
        spec2.home_dir = "/var/www/vhosts/example.com$(id)".to_string();
        assert!(spec2.validate().is_err());

        let mut spec3 = sample_spec();
        spec3.db_users = vec!["web101' OR 1=1".to_string()];
        assert!(spec3.validate().is_err());

        let mut spec4 = sample_spec();
        spec4.domains[0].doc_root = "/var/www/vhosts/example.com|cat".to_string();
        assert!(spec4.validate().is_err());
    }

    #[test]
    fn rejects_path_traversal_and_relative_paths() {
        let mut spec = sample_spec();
        spec.home_dir = "/var/www/vhosts/../etc".to_string();
        assert!(spec.validate().is_err());

        let mut spec2 = sample_spec();
        spec2.domains[0].doc_root = "relative/httpdocs".to_string();
        assert!(spec2.validate().is_err());

        let mut spec3 = sample_spec();
        spec3.home_dir = "/".to_string();
        assert!(spec3.validate().is_err());

        let mut spec4 = sample_spec();
        spec4.domains[0].doc_root = "/var/www/vhosts/example.com/bad path".to_string();
        assert!(spec4.validate().is_err());
    }

    #[test]
    fn rejects_root_and_invalid_usernames_and_domains() {
        let mut spec = sample_spec();
        spec.tenant_user = "root".to_string();
        assert!(spec.validate().is_err());

        let mut spec2 = sample_spec();
        spec2.tenant_uid = 0;
        assert!(spec2.validate().is_err());

        let mut spec3 = sample_spec();
        spec3.tenant_user = "1invalid".to_string();
        assert!(spec3.validate().is_err());

        let mut spec4 = sample_spec();
        spec4.domains[0].name = "../evil.com".to_string();
        assert!(spec4.validate().is_err());
    }

    #[test]
    fn rejects_firejail_and_invalid_limits() {
        let mut spec = sample_spec();
        spec.limits.cage_mode = "firejail".to_string();
        let err = spec.validate().unwrap_err();
        assert!(err.to_lowercase().contains("firejail"));

        let mut spec2 = sample_spec();
        spec2.limits.mem_high_mb = 2048;
        spec2.limits.mem_max_mb = 1024;
        assert!(spec2.validate().is_err());

        let mut spec3 = sample_spec();
        spec3.limits.cli_allowlist = vec!["/bin/sh".to_string()];
        assert!(spec3.validate().is_err());
    }

    #[test]
    fn json_roundtrip_and_profile_presets() {
        let json = r#"{
            "panel_type": "cpanel",
            "tenant_id": "cp_101",
            "tenant_user": "cpuser1",
            "tenant_uid": 1005,
            "tenant_gid": 1005,
            "home_dir": "/home/cpuser1",
            "domains": [{"name": "site.example.org", "doc_root": "/home/cpuser1/public_html", "php_sapi": "fpm", "php_version": "8.3"}],
            "limits": {"profile": "business", "cpu_quota_percent": 200, "mem_high_mb": 1536, "mem_max_mb": 2048, "entry_processes": 40},
            "db_users": ["cpuser1_db"]
        }"#;
        let parsed: TenantSpec = serde_json::from_str(json).expect("JSON ayrıştırılmalı");
        assert_eq!(parsed.panel_type, PanelType::Cpanel);
        assert!(parsed.validate().is_ok());

        let vip = TenantLimitsSpec::for_profile("vip").unwrap();
        assert_eq!(vip.entry_processes, 80);
        assert_eq!(vip.db_mode, "isolated_podman");
    }
}
