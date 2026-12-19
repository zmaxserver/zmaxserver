//! # Çoklu PHP Sürüm & Eklenti Seçici (PHP Selector)
//!
//! Kiracı ve alan adı bazında PHP 7.4 / 8.0 / 8.1 / 8.2 / 8.3 / 8.4 / 8.5 sürümleri,
//! `php-fpm` / `lsphp` SAPI seçimi, eklenti aç/kapa, güvenli `php.ini` override üretimi,
//! Snuffleupagus koruma profili (`off`/`simulation`/`enforce` + `wordpress`/`laravel`/`strict`)
//! ve FPM/LSPHP havuz yapılandırma üretimini sağlar.

use crate::tenant_spec::{contains_shell_metachar, validate_safe_abs_path, validate_safe_identifier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Desteklenen PHP sürümleri.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PhpVersion {
    #[serde(rename = "7.4")]
    Php74,
    #[serde(rename = "8.0")]
    Php80,
    #[serde(rename = "8.1")]
    Php81,
    #[serde(rename = "8.2")]
    Php82,
    #[serde(rename = "8.3")]
    Php83,
    #[serde(rename = "8.4")]
    Php84,
    #[serde(rename = "8.5")]
    Php85,
}

impl PhpVersion {
    /// Sürüm metninden `PhpVersion` ayrıştırır (`"8.4"` veya `"lsphp84"` biçimlerini destekler).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().to_ascii_lowercase();
        match trimmed.as_str() {
            "7.4" | "74" | "lsphp74" => Ok(Self::Php74),
            "8.0" | "80" | "lsphp80" => Ok(Self::Php80),
            "8.1" | "81" | "lsphp81" => Ok(Self::Php81),
            "8.2" | "82" | "lsphp82" => Ok(Self::Php82),
            "8.3" | "83" | "lsphp83" => Ok(Self::Php83),
            "8.4" | "84" | "lsphp84" => Ok(Self::Php84),
            "8.5" | "85" | "lsphp85" => Ok(Self::Php85),
            other => Err(format!("Desteklenmeyen PHP sürümü: {}", other)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Php74 => "7.4",
            Self::Php80 => "8.0",
            Self::Php81 => "8.1",
            Self::Php82 => "8.2",
            Self::Php83 => "8.3",
            Self::Php84 => "8.4",
            Self::Php85 => "8.5",
        }
    }

    /// Dağıtım bağımsız FPM ikili adı (`php-fpm8.4`).
    pub fn fpm_binary_name(&self) -> String {
        format!("php-fpm{}", self.as_str())
    }

    /// LiteSpeed LSAPI PHP ikili adı (`lsphp84`).
    pub fn lsphp_binary_name(&self) -> String {
        format!("lsphp{}", self.as_str().replace('.', ""))
    }
}

/// PHP SAPI çalışma zamanı türü.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PhpSapiKind {
    Fpm,
    Lsphp,
}

impl Default for PhpSapiKind {
    fn default() -> Self {
        Self::Fpm
    }
}

impl PhpSapiKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fpm" | "php-fpm" => Ok(Self::Fpm),
            "lsphp" | "lsapi" => Ok(Self::Lsphp),
            other => Err(format!("Desteklenmeyen PHP SAPI türü: {}", other)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fpm => "fpm",
            Self::Lsphp => "lsphp",
        }
    }
}

/// Snuffleupagus PHP güvenlik modülü uygulama modu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnuffleupagusMode {
    Off,
    Simulation,
    Enforce,
}

impl Default for SnuffleupagusMode {
    fn default() -> Self {
        Self::Enforce
    }
}

impl SnuffleupagusMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "disabled" => Ok(Self::Off),
            "simulation" | "sim" => Ok(Self::Simulation),
            "enforce" => Ok(Self::Enforce),
            other => Err(format!("Geçersiz Snuffleupagus modu: {}", other)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Simulation => "simulation",
            Self::Enforce => "enforce",
        }
    }
}

/// Snuffleupagus hazır kural profili.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnuffleupagusProfile {
    WordPress,
    Laravel,
    Strict,
}

impl Default for SnuffleupagusProfile {
    fn default() -> Self {
        Self::WordPress
    }
}

impl SnuffleupagusProfile {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "wordpress" | "wp" => Ok(Self::WordPress),
            "laravel" => Ok(Self::Laravel),
            "strict" => Ok(Self::Strict),
            other => Err(format!("Desteklenmeyen Snuffleupagus profili: {}", other)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WordPress => "wordpress",
            Self::Laravel => "laravel",
            Self::Strict => "strict",
        }
    }
}

/// PHP uzantısı durumu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpExtensionState {
    pub name: String,
    pub enabled: bool,
}

/// Alan adı / kiracı `php.ini` ve FPM/LSPHP havuz politikası.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PhpIniPolicy {
    pub memory_limit_mb: u32,
    pub max_execution_time_sec: u32,
    pub upload_max_filesize_mb: u32,
    pub post_max_size_mb: u32,
    pub display_errors: bool,
    pub opcache_enabled: bool,
    pub opcache_memory_mb: u32,
    pub pm_max_children: u32,
    pub pm_process_idle_timeout_sec: u32,
    pub expose_php: bool,
    pub allow_url_fopen: bool,
    pub disabled_functions: Vec<String>,
    pub custom_overrides: BTreeMap<String, String>,
}

impl Default for PhpIniPolicy {
    fn default() -> Self {
        Self {
            memory_limit_mb: 256,
            max_execution_time_sec: 120,
            upload_max_filesize_mb: 64,
            post_max_size_mb: 64,
            display_errors: false,
            opcache_enabled: true,
            opcache_memory_mb: 128,
            pm_max_children: 12,
            pm_process_idle_timeout_sec: 10,
            expose_php: false,
            allow_url_fopen: true,
            disabled_functions: vec![
                "proc_open".to_string(),
                "popen".to_string(),
                "show_source".to_string(),
                "dl".to_string(),
            ],
            custom_overrides: BTreeMap::new(),
        }
    }
}

impl PhpIniPolicy {
    /// Güvenlik ve tutarlılık sınırlarını doğrular.
    pub fn validate(&self) -> Result<(), String> {
        if !(32..=8192).contains(&self.memory_limit_mb) {
            return Err("memory_limit_mb 32..8192 MiB aralığında olmalıdır".to_string());
        }
        if !(5..=3600).contains(&self.max_execution_time_sec) {
            return Err("max_execution_time_sec 5..3600 sn aralığında olmalıdır".to_string());
        }
        if !(1..=2048).contains(&self.upload_max_filesize_mb) {
            return Err("upload_max_filesize_mb 1..2048 MiB aralığında olmalıdır".to_string());
        }
        if self.post_max_size_mb < self.upload_max_filesize_mb {
            return Err("post_max_size_mb, upload_max_filesize_mb değerinden küçük olamaz".to_string());
        }
        if !(1..=512).contains(&self.pm_max_children) {
            return Err("pm_max_children 1..512 aralığında olmalıdır".to_string());
        }
        for func in &self.disabled_functions {
            validate_safe_identifier("disabled_function", func)?;
        }
        for (key, val) in &self.custom_overrides {
            let k_trimmed = key.trim();
            if k_trimmed.is_empty()
                || k_trimmed.contains("..")
                || contains_shell_metachar(k_trimmed)
                || !k_trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            {
                return Err(format!("Geçersiz php.ini yönerge anahtarı: {}", key));
            }
            if k_trimmed.eq_ignore_ascii_case("auto_prepend_file")
                || k_trimmed.eq_ignore_ascii_case("auto_append_file")
                || k_trimmed.eq_ignore_ascii_case("extension")
                || k_trimmed.eq_ignore_ascii_case("zend_extension")
            {
                return Err(format!(
                    "Güvenlik politikası gereği {} yönergesi kiracı tarafından geçersiz kılınamaz",
                    key
                ));
            }
            if val.contains('\n') || val.contains('\r') || contains_shell_metachar(val) {
                return Err(format!("php.ini değeri güvensiz karakter içeriyor: {}", key));
            }
        }
        Ok(())
    }

    /// Doğrulanmış kiracı `php.ini` override dosyasını üretir.
    pub fn render_ini_overrides(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = format!(
            "memory_limit = {}M\n\
max_execution_time = {}\n\
upload_max_filesize = {}M\n\
post_max_size = {}M\n\
display_errors = {}\n\
expose_php = {}\n\
allow_url_fopen = {}\n\
opcache.enable = {}\n\
opcache.memory_consumption = {}\n\
disable_functions = {}\n",
            self.memory_limit_mb,
            self.max_execution_time_sec,
            self.upload_max_filesize_mb,
            self.post_max_size_mb,
            if self.display_errors { "On" } else { "Off" },
            if self.expose_php { "On" } else { "Off" },
            if self.allow_url_fopen { "On" } else { "Off" },
            if self.opcache_enabled { "1" } else { "0" },
            self.opcache_memory_mb,
            self.disabled_functions.join(","),
        );
        for (k, v) in &self.custom_overrides {
            out.push_str(&format!("{} = {}\n", k.trim(), v.trim()));
        }
        Ok(out)
    }
}

/// Kiracı PHP yapılandırma durumu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantPhpProfile {
    pub domain: String,
    pub tenant_user: String,
    pub version: PhpVersion,
    pub sapi: PhpSapiKind,
    pub extensions: BTreeSet<String>,
    pub ini: PhpIniPolicy,
    pub snuffleupagus_mode: SnuffleupagusMode,
    pub snuffleupagus_profile: SnuffleupagusProfile,
}

impl TenantPhpProfile {
    /// Tüm eklenti durumlarını `PhpExtensionState` vektörü olarak döner.
    pub fn extension_states(&self, catalog: &[&str]) -> Vec<PhpExtensionState> {
        let mut all = BTreeSet::new();
        for &c in catalog {
            all.insert(c.to_ascii_lowercase());
        }
        for e in &self.extensions {
            all.insert(e.clone());
        }
        all.into_iter()
            .map(|name| PhpExtensionState {
                enabled: self.extensions.contains(&name),
                name,
            })
            .collect()
    }
}

/// Snuffleupagus kural dosyası içeriğini mod ve profile göre üretir.
pub fn render_snuffleupagus_rules(
    mode: SnuffleupagusMode,
    profile: SnuffleupagusProfile,
) -> String {
    if mode == SnuffleupagusMode::Off {
        return "# Snuffleupagus bu kiracı için devre dışı bırakıldı.\n".to_string();
    }
    let sim = if mode == SnuffleupagusMode::Simulation {
        ".simulation()"
    } else {
        ""
    };
    let mut rules = String::from(
        "# ZMAX Snuffleupagus Otomatik Güvenlik Kuralları\n\
sp.global_strict.enable();\n",
    );
    match profile {
        SnuffleupagusProfile::WordPress => {
            rules.push_str(&format!(
                "sp.disable_function.function(\"system\"){sim}.enable();\n\
sp.disable_function.function(\"exec\"){sim}.enable();\n\
sp.disable_function.function(\"passthru\"){sim}.enable();\n\
sp.disable_function.function(\"shell_exec\"){sim}.enable();\n\
sp.upload_validation.script(\"/usr/local/bin/zmax-upload-check\"){sim}.enable();\n\
sp.cookie.name(\"wordpress_logged_in\").samesite(\"Lax\").httponly(){sim}.enable();\n",
                sim = sim
            ));
        }
        SnuffleupagusProfile::Laravel => {
            rules.push_str(&format!(
                "sp.disable_function.function(\"passthru\"){sim}.enable();\n\
sp.disable_function.function(\"shell_exec\"){sim}.enable();\n\
sp.disable_function.function(\"proc_open\"){sim}.enable();\n\
sp.unserialize_hmac.enable();\n\
sp.xxe_protection.enable();\n",
                sim = sim
            ));
        }
        SnuffleupagusProfile::Strict => {
            rules.push_str(&format!(
                "sp.disable_function.function(\"system\"){sim}.enable();\n\
sp.disable_function.function(\"exec\"){sim}.enable();\n\
sp.disable_function.function(\"passthru\"){sim}.enable();\n\
sp.disable_function.function(\"shell_exec\"){sim}.enable();\n\
sp.disable_function.function(\"proc_open\"){sim}.enable();\n\
sp.disable_function.function(\"popen\"){sim}.enable();\n\
sp.readonly_exec.enable(){sim};\n\
sp.unserialize_hmac.enable();\n\
sp.xxe_protection.enable();\n",
                sim = sim
            ));
        }
    }
    rules
}

/// PHP Seçici yöneticisi.
#[derive(Debug, Clone, Default)]
pub struct PhpSelectorManager {
    installed_versions: BTreeSet<PhpVersion>,
    domain_profiles: BTreeMap<String, TenantPhpProfile>,
}

impl PhpSelectorManager {
    /// Varsayılan kurulu sürümlerle (`8.2`, `8.3`, `8.4`, `8.5`) yönetici başlatır.
    pub fn new() -> Self {
        let mut installed = BTreeSet::new();
        installed.insert(PhpVersion::Php82);
        installed.insert(PhpVersion::Php83);
        installed.insert(PhpVersion::Php84);
        installed.insert(PhpVersion::Php85);
        Self {
            installed_versions: installed,
            domain_profiles: BTreeMap::new(),
        }
    }

    pub fn installed_versions(&self) -> Vec<String> {
        self.installed_versions
            .iter()
            .map(|v| v.as_str().to_string())
            .collect()
    }

    /// Yeni PHP sürümünü kurulu olarak kaydeder veya kurulum planını döner.
    pub fn install_version(&mut self, version: PhpVersion) -> Vec<String> {
        self.installed_versions.insert(version);
        self.installed_versions()
    }

    /// Alan adı için PHP sürümü, varsayılan FPM SAPI ve eklentileri atar.
    pub fn assign_domain(
        &mut self,
        domain: &str,
        tenant_user: &str,
        version: PhpVersion,
    ) -> Result<TenantPhpProfile, String> {
        self.assign_domain_with_sapi(domain, tenant_user, version, PhpSapiKind::Fpm)
    }

    /// Alan adı için PHP sürümü ve SAPI (`fpm` / `lsphp`) ataması yapar.
    pub fn assign_domain_with_sapi(
        &mut self,
        domain: &str,
        tenant_user: &str,
        version: PhpVersion,
        sapi: PhpSapiKind,
    ) -> Result<TenantPhpProfile, String> {
        if domain.is_empty() || contains_shell_metachar(domain) {
            return Err("Geçersiz domain adı".to_string());
        }
        validate_safe_identifier("tenant_user", tenant_user)?;
        self.installed_versions.insert(version);

        let mut default_exts = BTreeSet::new();
        for ext in ["mbstring", "curl", "intl", "zip", "opcache", "mysqli", "gd"] {
            default_exts.insert(ext.to_string());
        }
        let profile = TenantPhpProfile {
            domain: domain.to_string(),
            tenant_user: tenant_user.to_string(),
            version,
            sapi,
            extensions: default_exts,
            ini: PhpIniPolicy::default(),
            snuffleupagus_mode: SnuffleupagusMode::Enforce,
            snuffleupagus_profile: SnuffleupagusProfile::WordPress,
        };
        self.domain_profiles.insert(domain.to_string(), profile.clone());
        Ok(profile)
    }

    /// Alan adı için Snuffleupagus modunu ve kural profilini günceller.
    pub fn update_snuffleupagus(
        &mut self,
        domain: &str,
        mode: SnuffleupagusMode,
        sp_profile: SnuffleupagusProfile,
    ) -> Result<String, String> {
        let profile = self
            .domain_profiles
            .get_mut(domain)
            .ok_or_else(|| format!("Alan adı için PHP profili bulunamadı: {}", domain))?;
        profile.snuffleupagus_mode = mode;
        profile.snuffleupagus_profile = sp_profile;
        Ok(render_snuffleupagus_rules(mode, sp_profile))
    }

    /// Belirtilen domain için bir PHP eklentisini açar veya kapatır.
    pub fn toggle_extension(
        &mut self,
        domain: &str,
        extension: &str,
        enabled: bool,
    ) -> Result<Vec<String>, String> {
        validate_safe_identifier("extension", extension)?;
        let profile = self
            .domain_profiles
            .get_mut(domain)
            .ok_or_else(|| format!("Alan adı için PHP profili bulunamadı: {}", domain))?;
        if enabled {
            profile.extensions.insert(extension.to_ascii_lowercase());
        } else {
            profile.extensions.remove(&extension.to_ascii_lowercase());
        }
        Ok(profile.extensions.iter().cloned().collect())
    }

    /// Alan adı için `php.ini` politikasını günceller.
    pub fn update_ini(&mut self, domain: &str, policy: PhpIniPolicy) -> Result<(), String> {
        policy.validate()?;
        let profile = self
            .domain_profiles
            .get_mut(domain)
            .ok_or_else(|| format!("Alan adı için PHP profili bulunamadı: {}", domain))?;
        profile.ini = policy;
        Ok(())
    }

    /// Alan adı için `php.ini` override dosyasını üretir.
    pub fn render_domain_ini(&self, domain: &str) -> Result<String, String> {
        let profile = self
            .domain_profiles
            .get(domain)
            .ok_or_else(|| format!("Alan adı için PHP profili bulunamadı: {}", domain))?;
        profile.ini.render_ini_overrides()
    }

    /// `php-fpm` havuz yapılandırma dosyasını üretir.
    pub fn render_fpm_pool_conf(&self, domain: &str, socket_path: &str) -> Result<String, String> {
        let profile = self
            .domain_profiles
            .get(domain)
            .ok_or_else(|| format!("Alan adı için PHP profili bulunamadı: {}", domain))?;
        profile.ini.validate()?;
        validate_safe_abs_path("socket_path", socket_path)?;

        let disabled = profile.ini.disabled_functions.join(",");
        Ok(format!(
            "[{dom}]\n\
user = {user}\n\
group = {user}\n\
listen = {sock}\n\
listen.owner = zmax\n\
listen.group = zmaxadm\n\
listen.mode = 0660\n\
pm = ondemand\n\
pm.max_children = {children}\n\
pm.process_idle_timeout = {idle}s\n\
php_admin_value[memory_limit] = {mem}M\n\
php_admin_value[max_execution_time] = {exec_t}\n\
php_admin_value[upload_max_filesize] = {up}M\n\
php_admin_value[post_max_size] = {post}M\n\
php_admin_flag[display_errors] = {disp}\n\
php_admin_flag[expose_php] = {expose}\n\
php_admin_flag[opcache.enable] = {opcache}\n\
php_admin_value[disable_functions] = {disabled}\n",
            dom = profile.domain,
            user = profile.tenant_user,
            sock = socket_path,
            children = profile.ini.pm_max_children,
            idle = profile.ini.pm_process_idle_timeout_sec,
            mem = profile.ini.memory_limit_mb,
            exec_t = profile.ini.max_execution_time_sec,
            up = profile.ini.upload_max_filesize_mb,
            post = profile.ini.post_max_size_mb,
            disp = if profile.ini.display_errors { "on" } else { "off" },
            expose = if profile.ini.expose_php { "on" } else { "off" },
            opcache = if profile.ini.opcache_enabled { "on" } else { "off" },
            disabled = disabled
        ))
    }

    /// `lsphp` (LiteSpeed LSAPI) dış işlemci havuz yapılandırmasını üretir.
    pub fn render_lsphp_pool_conf(&self, domain: &str, socket_path: &str) -> Result<String, String> {
        let profile = self
            .domain_profiles
            .get(domain)
            .ok_or_else(|| format!("Alan adı için PHP profili bulunamadı: {}", domain))?;
        profile.ini.validate()?;
        validate_safe_abs_path("socket_path", socket_path)?;

        Ok(format!(
            "extprocessor {bin}_{user} {{\n\
  type                    lsapi\n\
  address                 uds://{sock}\n\
  maxConns                {children}\n\
  env                     PHP_LSAPI_CHILDREN={children}\n\
  env                     LSAPI_AVOID_FORK=200M\n\
  initTimeout             60\n\
  retryTimeout            0\n\
  persistConn             1\n\
  respBuffer              0\n\
  autoStart               2\n\
  path                    /usr/local/lsws/{bin}/bin/lsphp\n\
  extUser                 {user}\n\
  extGroup                {user}\n\
  memSoftLimit            {mem}M\n\
  memHardLimit            {mem_hard}M\n\
  procSoftLimit           {children}\n\
  procHardLimit           {proc_hard}\n\
}}\n",
            bin = profile.version.lsphp_binary_name(),
            user = profile.tenant_user,
            sock = socket_path,
            children = profile.ini.pm_max_children,
            mem = profile.ini.memory_limit_mb,
            mem_hard = profile.ini.memory_limit_mb.saturating_mul(2),
            proc_hard = profile.ini.pm_max_children.saturating_mul(2),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_php_versions_and_lsphp_binary_names() {
        for (raw, expected) in [
            ("7.4", PhpVersion::Php74),
            ("8.0", PhpVersion::Php80),
            ("8.1", PhpVersion::Php81),
            ("8.2", PhpVersion::Php82),
            ("8.3", PhpVersion::Php83),
            ("8.4", PhpVersion::Php84),
            ("8.5", PhpVersion::Php85),
            ("lsphp84", PhpVersion::Php84),
        ] {
            assert_eq!(PhpVersion::parse(raw).unwrap(), expected);
        }
        assert_eq!(PhpVersion::Php85.lsphp_binary_name(), "lsphp85");
        assert!(PhpVersion::parse("5.6").is_err());

        let mut mgr = PhpSelectorManager::new();
        let prof = mgr
            .assign_domain_with_sapi("ornek.com", "tenant_ornek", PhpVersion::Php80, PhpSapiKind::Lsphp)
            .unwrap();
        assert_eq!(prof.sapi, PhpSapiKind::Lsphp);
        assert!(prof.extensions.contains("opcache"));
        let active = mgr.toggle_extension("ornek.com", "imagick", true).unwrap();
        assert!(active.contains(&"imagick".to_string()));
    }

    #[test]
    fn test_ini_validation_overrides_and_fpm_lsphp_render() {
        let mut mgr = PhpSelectorManager::new();
        mgr.assign_domain("shop.example.org", "u_shop", PhpVersion::Php84)
            .unwrap();

        let bad = PhpIniPolicy {
            upload_max_filesize_mb: 128,
            post_max_size_mb: 32,
            ..PhpIniPolicy::default()
        };
        assert!(mgr.update_ini("shop.example.org", bad).is_err());

        let mut forbidden = PhpIniPolicy::default();
        forbidden
            .custom_overrides
            .insert("auto_prepend_file".to_string(), "/tmp/evil.php".to_string());
        assert!(mgr.update_ini("shop.example.org", forbidden).is_err());

        let ini_text = mgr.render_domain_ini("shop.example.org").unwrap();
        assert!(ini_text.contains("display_errors = Off"));
        assert!(ini_text.contains("opcache.enable = 1"));

        let conf = mgr
            .render_fpm_pool_conf("shop.example.org", "/run/zmax/php/shop.sock")
            .unwrap();
        assert!(conf.contains("pm = ondemand"));
        assert!(conf.contains("php_admin_flag[expose_php] = off"));
        assert!(conf.contains("php_admin_flag[display_errors] = off"));

        let lsphp_conf = mgr
            .render_lsphp_pool_conf("shop.example.org", "/run/zmax/php/shop_ls.sock")
            .unwrap();
        assert!(lsphp_conf.contains("type                    lsapi"));
        assert!(lsphp_conf.contains("lsphp84"));
    }

    #[test]
    fn test_snuffleupagus_profiles_and_modes() {
        let mut mgr = PhpSelectorManager::new();
        mgr.assign_domain("laravel.example.org", "u_lar", PhpVersion::Php85)
            .unwrap();

        let sim_rules = mgr
            .update_snuffleupagus(
                "laravel.example.org",
                SnuffleupagusMode::Simulation,
                SnuffleupagusProfile::Laravel,
            )
            .unwrap();
        assert!(sim_rules.contains(".simulation()"));
        assert!(sim_rules.contains("sp.unserialize_hmac.enable()"));

        let strict_rules = render_snuffleupagus_rules(
            SnuffleupagusMode::Enforce,
            SnuffleupagusProfile::Strict,
        );
        assert!(strict_rules.contains("sp.readonly_exec.enable()"));
        assert!(!strict_rules.contains(".simulation()"));

        let off_rules =
            render_snuffleupagus_rules(SnuffleupagusMode::Off, SnuffleupagusProfile::WordPress);
        assert!(off_rules.contains("devre dışı"));
    }
}
