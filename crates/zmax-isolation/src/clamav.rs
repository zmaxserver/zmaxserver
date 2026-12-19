//! # ClamAV Kurumsal Motor & İmza Veritabanı Köprüsü
//!
//! `clamd` Unix/TCP protokolü (`zPING`, `zVERSION`, `zSTATS`, `zRELOAD`, `zSCAN`, `zINSTREAM\0`),
//! `.hdb` (MD5:boyut:ad), `.hsb` (SHA-256:boyut:ad), `.fp` / `.sfp` (false-positive beyaz liste),
//! `.cvd`/`.cld` 512-bayt başlık doğrulaması, `FreshclamConfig` / `FreshclamUpdatePlan` üretimi ve
//! `QuarantineManager` otomatik karantina köprüsünü sağlar.
//!
//! Güvenlik/AV Politikası: Kaynak kodda ham zararlı imza veya EICAR dizisi tutulmaz;
//! tüm testler zararsız `ZMAX_CLAM_TEST_TOKEN_001` belirteci ve kriptografik özetlerle yapılır.

use crate::malware::{sha256_hex, QuarantineManager, QuarantineRecord};
use crate::tenant_spec::contains_shell_metachar;
#[cfg(unix)]
use crate::tenant_spec::validate_safe_abs_path;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Zararsız ZMAX ClamAV entegrasyon doğrulama belirteci.
pub const CLAM_SAFE_TEST_TOKEN: &str = "ZMAX_CLAM_TEST_TOKEN_001";

/// Varsayılan `zINSTREAM` parça boyutu (64 KiB).
pub const DEFAULT_MAX_STREAM_CHUNK: usize = 64 * 1024;

/// ClamAV yapılandırması (`[isolation]` / daemon ayarları).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClamAvConfig {
    pub enabled: bool,
    pub socket_path: PathBuf,
    pub tcp_addr: Option<String>,
    pub db_dir: PathBuf,
    pub mirror: String,
    pub freshclam_interval_hours: u32,
    pub quarantine_on_detect: bool,
    pub auto_quarantine: bool,
    pub max_stream_chunk: usize,
    pub max_file_size_mb: u64,
    pub timeout_ms: u64,
}

impl Default for ClamAvConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            socket_path: PathBuf::from("/run/clamav/clamd.ctl"),
            tcp_addr: Some("127.0.0.1:3310".to_string()),
            db_dir: PathBuf::from("/var/lib/clamav"),
            mirror: "database.clamav.net".to_string(),
            freshclam_interval_hours: 6,
            quarantine_on_detect: true,
            auto_quarantine: true,
            max_stream_chunk: DEFAULT_MAX_STREAM_CHUNK,
            max_file_size_mb: 64,
            timeout_ms: 5_000,
        }
    }
}

impl ClamAvConfig {
    /// Yapılandırmadaki yol, adres, yansı ve akış sınırlarını doğrular.
    pub fn validate(&self) -> Result<(), String> {
        let sock_str = self.socket_path.to_string_lossy();
        if sock_str.is_empty() || sock_str.contains("..") || contains_shell_metachar(&sock_str) {
            return Err("Geçersiz ClamAV Unix soket yolu".to_string());
        }
        let db_str = self.db_dir.to_string_lossy();
        if db_str.is_empty() || db_str.contains("..") || contains_shell_metachar(&db_str) {
            return Err("Geçersiz ClamAV veritabanı dizini".to_string());
        }
        let mirror = self.mirror.trim();
        if mirror.is_empty()
            || mirror.contains("..")
            || mirror.chars().any(char::is_whitespace)
            || contains_shell_metachar(mirror)
        {
            return Err("Geçersiz ClamAV mirror adresi".to_string());
        }
        if let Some(addr) = &self.tcp_addr {
            let trimmed = addr.trim();
            if trimmed.is_empty() || contains_shell_metachar(trimmed) {
                return Err("Geçersiz ClamAV TCP adresi".to_string());
            }
        }
        if self.max_stream_chunk == 0 || self.max_stream_chunk > 16 * 1024 * 1024 {
            return Err("max_stream_chunk 1..=16777216 bayt aralığında olmalıdır".to_string());
        }
        if self.timeout_ms == 0 {
            return Err("timeout_ms sıfırdan büyük olmalıdır".to_string());
        }
        Ok(())
    }

    /// Otomatik karantina etkin mi kontrol eder.
    pub fn should_auto_quarantine(&self) -> bool {
        self.auto_quarantine && self.quarantine_on_detect
    }

    /// Dağıtıma göre mevcut çalışan `clamd` Unix soketini otomatik keşfeder:
    /// önce yapılandırılan `socket_path`, ardından Debian/Ubuntu (`/run/clamav/clamd.ctl`)
    /// ve AlmaLinux/RHEL/Rocky (`/run/clamd.scan/clamd.sock`, `/run/clamd.amavisd/clamd.sock`).
    pub fn detect_live_socket(&self) -> Option<PathBuf> {
        let candidates = [
            self.socket_path.clone(),
            PathBuf::from("/run/clamav/clamd.ctl"),
            PathBuf::from("/run/clamd.scan/clamd.sock"),
            PathBuf::from("/run/clamd.amavisd/clamd.sock"),
            PathBuf::from("/var/run/clamav/clamd.ctl"),
        ];
        for cand in candidates {
            if cand.exists() {
                return Some(cand);
            }
        }
        None
    }
}

/// `.cvd` / `.cld` 512-bayt arşiv başlığı bilgisi (`ClamAV-VDB:time:version:sigs:fl:md5:dsig:builder:stime`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CvdHeaderInfo {
    pub file_name: String,
    pub build_time: String,
    pub version: u64,
    pub signature_count: u64,
    pub functionality_level: u32,
    pub md5: String,
    pub dsig: String,
    pub builder: String,
    pub stime: String,
}

/// Kurumsal API uyumluluğu için `.cvd`/`.cld` başlık türü takma adı.
pub type ClamDbHeader = CvdHeaderInfo;

/// `.hdb` / `.hsb` / `.fp` / `.sfp` imza kaydı türü.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClamSignatureKind {
    Hdb,
    Hsb,
    Fp,
    Sfp,
}

/// Tekil ClamAV hash / beyaz liste imzası.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClamSignatureEntry {
    pub kind: ClamSignatureKind,
    pub hash_hex: String,
    pub size_bytes: Option<u64>,
    pub name: String,
}

impl ClamSignatureEntry {
    /// Resmi ClamAV `.hdb` / `.hsb` / `.fp` / `.sfp` satırını ayrıştırır (`hash:size:name[:min_fl]`).
    pub fn parse_line(line: &str, default_kind: ClamSignatureKind) -> Result<Self, String> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Err("Boş veya yorum satırı".to_string());
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 3 {
            return Err(format!(
                "Geçersiz ClamAV imza satırı (en az 3 alan gerekir): {}",
                trimmed
            ));
        }

        let hash_hex = parts[0].trim().to_ascii_lowercase();
        let is_hex = !hash_hex.is_empty() && hash_hex.bytes().all(|b| b.is_ascii_hexdigit());
        if !is_hex {
            return Err(format!("Geçersiz hex özet: {}", parts[0]));
        }

        let kind = match (default_kind, hash_hex.len()) {
            (ClamSignatureKind::Fp, _) => ClamSignatureKind::Fp,
            (ClamSignatureKind::Sfp, _) => ClamSignatureKind::Sfp,
            (_, 32) => ClamSignatureKind::Hdb,
            (_, 64) => ClamSignatureKind::Hsb,
            _ => {
                return Err(format!(
                    "Desteklenmeyen özet uzunluğu ({} karakter; MD5=32, SHA-256=64)",
                    hash_hex.len()
                ))
            }
        };

        let size_str = parts[1].trim();
        let size_bytes = if size_str == "*" {
            None
        } else {
            let parsed = size_str
                .parse::<u64>()
                .map_err(|_| format!("Geçersiz boyut alanı: {}", size_str))?;
            Some(parsed)
        };

        let name = parts[2].trim().to_string();
        if name.is_empty() || contains_shell_metachar(&name) {
            return Err(format!("Geçersiz imza adı: {}", name));
        }

        Ok(Self {
            kind,
            hash_hex,
            size_bytes,
            name,
        })
    }

    /// ClamAV imza satırı biçimine dönüştürür.
    pub fn to_signature_line(&self) -> String {
        let size_str = self
            .size_bytes
            .map(|s| s.to_string())
            .unwrap_or_else(|| "*".to_string());
        format!("{}:{}:{}", self.hash_hex, size_str, self.name)
    }
}

/// Bellekteki ClamAV imza ve beyaz liste veritabanı.
#[derive(Debug, Clone, Default)]
pub struct ClamSignatureDb {
    hdb_by_hash: HashMap<String, Vec<ClamSignatureEntry>>,
    hsb_by_hash: HashMap<String, Vec<ClamSignatureEntry>>,
    fp_whitelist: HashSet<String>,
    sfp_whitelist: HashSet<String>,
}

/// Kurumsal API uyumluluğu için imza deposu takma adı.
pub type ClamSignatureStore = ClamSignatureDb;

impl ClamSignatureDb {
    /// Boş imza veritabanı oluşturur.
    pub fn new() -> Self {
        Self::default()
    }

    /// Tek bir imza kaydını veritabanına ekler.
    pub fn add_entry(&mut self, entry: ClamSignatureEntry) {
        match entry.kind {
            ClamSignatureKind::Hdb => {
                self.hdb_by_hash
                    .entry(entry.hash_hex.clone())
                    .or_default()
                    .push(entry);
            }
            ClamSignatureKind::Hsb => {
                self.hsb_by_hash
                    .entry(entry.hash_hex.clone())
                    .or_default()
                    .push(entry);
            }
            ClamSignatureKind::Fp => {
                self.fp_whitelist.insert(entry.hash_hex);
            }
            ClamSignatureKind::Sfp => {
                self.sfp_whitelist.insert(entry.hash_hex);
            }
        }
    }

    /// Çok satırlı `.hdb` / `.hsb` / `.fp` / `.sfp` içeriğini yükler; eklenen kayıt sayısını döner.
    pub fn load_from_str(
        &mut self,
        content: &str,
        kind: ClamSignatureKind,
    ) -> Result<usize, String> {
        let mut loaded = 0usize;
        for (idx, line) in content.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let entry = ClamSignatureEntry::parse_line(t, kind)
                .map_err(|e| format!("Satır {}: {}", idx + 1, e))?;
            self.add_entry(entry);
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Uzantıya göre (`.hdb`, `.hsb`, `.fp`, `.sfp`) diskteki imza dosyasını yükler.
    pub fn load_file(&mut self, path: &Path) -> Result<usize, String> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .ok_or_else(|| format!("İmza dosyası uzantısı bulunamadı: {}", path.display()))?;
        let kind = match ext.as_str() {
            "hdb" => ClamSignatureKind::Hdb,
            "hsb" => ClamSignatureKind::Hsb,
            "fp" => ClamSignatureKind::Fp,
            "sfp" => ClamSignatureKind::Sfp,
            other => return Err(format!("Desteklenmeyen imza dosyası uzantısı: .{}", other)),
        };
        let content = fs::read_to_string(path)
            .map_err(|e| format!("İmza dosyası okunamadı ({}): {}", path.display(), e))?;
        self.load_from_str(&content, kind)
    }

    /// Belirtilen dizindeki tüm `.hdb`, `.hsb`, `.fp`, `.sfp` dosyalarını yükler.
    pub fn load_directory(&mut self, dir: &Path) -> Result<usize, String> {
        if !dir.exists() {
            return Err(format!("İmza dizini bulunamadı: {}", dir.display()));
        }
        let mut total = 0usize;
        let entries = fs::read_dir(dir)
            .map_err(|e| format!("İmza dizini okunamadı ({}): {}", dir.display(), e))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("Dizin girişi hatası: {}", e))?;
            let path = entry.path();
            if path.is_file() {
                if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                    if matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "hdb" | "hsb" | "fp" | "sfp"
                    ) {
                        total += self.load_file(&path)?;
                    }
                }
            }
        }
        Ok(total)
    }

    /// Ham byte diliminin MD5 ve SHA-256 özetlerini hesaplayarak veritabanıyla eşleştirir.
    pub fn match_bytes(&self, bytes: &[u8]) -> Option<String> {
        let sha256 = sha256_hex(bytes);
        let md5 = md5_hex(bytes);
        self.match_hashes(&sha256, Some(&md5), bytes.len() as u64)
    }

    /// SHA-256 ve isteğe bağlı MD5 özetini beyaz liste (`.fp` / `.sfp`) önceliğiyle eşleştirir.
    pub fn match_hashes(
        &self,
        sha256: &str,
        md5: Option<&str>,
        size_bytes: u64,
    ) -> Option<String> {
        let sha_low = sha256.to_ascii_lowercase();
        if self.fp_whitelist.contains(&sha_low) || self.sfp_whitelist.contains(&sha_low) {
            return None;
        }
        if let Some(m) = md5 {
            let md5_low = m.to_ascii_lowercase();
            if self.fp_whitelist.contains(&md5_low) || self.sfp_whitelist.contains(&md5_low) {
                return None;
            }
            if let Some(entries) = self.hdb_by_hash.get(&md5_low) {
                for entry in entries {
                    if entry.size_bytes.map_or(true, |s| s == size_bytes) {
                        return Some(entry.name.clone());
                    }
                }
            }
        }
        if let Some(entries) = self.hsb_by_hash.get(&sha_low) {
            for entry in entries {
                if entry.size_bytes.map_or(true, |s| s == size_bytes) {
                    return Some(entry.name.clone());
                }
            }
        }
        None
    }

    pub fn hdb_count(&self) -> usize {
        self.hdb_by_hash.values().map(|v| v.len()).sum()
    }

    pub fn hsb_count(&self) -> usize {
        self.hsb_by_hash.values().map(|v| v.len()).sum()
    }

    pub fn fp_count(&self) -> usize {
        self.fp_whitelist.len() + self.sfp_whitelist.len()
    }

    pub fn sfp_count(&self) -> usize {
        self.sfp_whitelist.len()
    }
}

/// ClamAV çalışma zamanı sağlık ve veritabanı durumu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClamAvStatus {
    pub enabled: bool,
    pub daemon_reachable: bool,
    pub engine_version: String,
    pub socket_path: String,
    pub db_dir: String,
    pub cvd_databases: Vec<String>,
    pub parsed_headers: Vec<CvdHeaderInfo>,
    pub custom_hdb_count: usize,
    pub custom_hsb_count: usize,
    pub whitelist_fp_count: usize,
    pub last_freshclam_unix: u64,
}

/// Tekil `clamd` veya motor tarama sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClamAvScanResult {
    pub target: String,
    pub infected: bool,
    pub signature: Option<String>,
    pub raw_response: String,
    pub sha256: Option<String>,
    pub md5: Option<String>,
    pub size_bytes: Option<u64>,
    pub quarantined: bool,
    pub quarantine_record: Option<QuarantineRecord>,
}

/// Tekil dosya tarama bulgusu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClamScanFinding {
    pub path: String,
    pub sha256: String,
    pub md5: String,
    pub size_bytes: u64,
    pub signature: String,
    pub quarantined: bool,
    pub quarantine_record: Option<QuarantineRecord>,
}

/// Dizin veya dosya tarama raporu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClamScanReport {
    pub target_path: String,
    pub files_scanned: usize,
    pub skipped_files: usize,
    pub infected_count: usize,
    pub findings: Vec<ClamScanFinding>,
    pub scan_mode: String,
    pub scanned_at_unix: u64,
}

/// `freshclam` veritabanı güncelleme yapılandırması.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshclamConfig {
    pub db_dir: PathBuf,
    pub mirror: String,
    pub checks_per_day: u32,
    pub config_path: PathBuf,
    pub clamd_config_path: PathBuf,
    pub no_warnings: bool,
}

impl Default for FreshclamConfig {
    fn default() -> Self {
        Self {
            db_dir: PathBuf::from("/var/lib/clamav"),
            mirror: "database.clamav.net".to_string(),
            checks_per_day: 4,
            config_path: PathBuf::from("/etc/clamav/freshclam.conf"),
            clamd_config_path: PathBuf::from("/etc/clamav/clamd.conf"),
            no_warnings: true,
        }
    }
}

impl FreshclamConfig {
    /// Alanlardaki shell metakarakter ve path traversal girişimlerini doğrular.
    pub fn validate(&self) -> Result<(), String> {
        let db = self.db_dir.to_string_lossy();
        let cfg = self.config_path.to_string_lossy();
        let clamd_cfg = self.clamd_config_path.to_string_lossy();
        for (field, val) in [
            ("db_dir", db.as_ref()),
            ("config_path", cfg.as_ref()),
            ("clamd_config_path", clamd_cfg.as_ref()),
        ] {
            if val.is_empty()
                || val.contains("..")
                || val.chars().any(char::is_whitespace)
                || contains_shell_metachar(val)
            {
                return Err(format!("{} güvensiz karakter veya yol içeriyor", field));
            }
        }
        let mirror = self.mirror.trim();
        if mirror.is_empty()
            || mirror.contains("..")
            || mirror.chars().any(char::is_whitespace)
            || contains_shell_metachar(mirror)
        {
            return Err("freshclam mirror adresi güvensiz karakter içeriyor".to_string());
        }
        if !(1..=50).contains(&self.checks_per_day) {
            return Err("checks_per_day 1..=50 aralığında olmalıdır".to_string());
        }
        Ok(())
    }

    /// Güvenli (`shell=false`) `freshclam` çalıştırma planını üretir.
    pub fn build_update_plan(&self, quiet: bool, dry_run: bool) -> Result<FreshclamUpdatePlan, String> {
        self.validate()?;
        let mut args = vec![
            "--datadir".to_string(),
            self.db_dir.to_string_lossy().to_string(),
            "--config-file".to_string(),
            self.config_path.to_string_lossy().to_string(),
            "--daemon-notify".to_string(),
            self.clamd_config_path.to_string_lossy().to_string(),
        ];
        if self.no_warnings {
            args.push("--no-warnings".to_string());
        }
        if quiet {
            args.push("--quiet".to_string());
        }
        Ok(FreshclamUpdatePlan {
            binary: "freshclam".to_string(),
            args,
            db_dir: self.db_dir.clone(),
            mirror: self.mirror.clone(),
            dry_run,
        })
    }
}

/// Doğrulanmış `freshclam` çalıştırma planı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshclamUpdatePlan {
    pub binary: String,
    pub args: Vec<String>,
    pub db_dir: PathBuf,
    pub mirror: String,
    pub dry_run: bool,
}

/// `clamd` akış protokolü (`zPING`, `zVERSION`, `zSTATS`, `zRELOAD`, `zSCAN`, `zINSTREAM\0`) yardımcıları.
pub struct ClamAvProtocol;

impl ClamAvProtocol {
    /// `clamd` için `zPING` komutu üretir.
    pub fn ping_command() -> &'static [u8] {
        b"zPING\0"
    }

    /// `clamd` için `zVERSION` komutu üretir.
    pub fn version_command() -> &'static [u8] {
        b"zVERSION\0"
    }

    /// `clamd` için `zSTATS` komutu üretir.
    pub fn stats_command() -> &'static [u8] {
        b"zSTATS\0"
    }

    /// `clamd` için `zRELOAD` komutu üretir.
    pub fn reload_command() -> &'static [u8] {
        b"zRELOAD\0"
    }

    /// `clamd` için `zSCAN <path>\0` komutu üretir; enjeksiyon ve kontrol karakterlerini reddeder.
    pub fn scan_command(path: &str) -> Result<Vec<u8>, String> {
        let trimmed = path.trim();
        if trimmed.is_empty()
            || trimmed.contains('\0')
            || trimmed.contains("..")
            || contains_shell_metachar(trimmed)
        {
            return Err("zSCAN yolu güvensiz karakter veya '..' içeriyor".to_string());
        }
        Ok(format!("zSCAN {}\0", trimmed).into_bytes())
    }

    /// Bir byte dilimini `zINSTREAM\0` + parçalanmış `[4-bayt BE uzunluk][veri]` + `[0x00000000]` olarak paketler.
    pub fn build_instream_payload_chunked(
        data: &[u8],
        max_chunk_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        if max_chunk_bytes == 0 || max_chunk_bytes > u32::MAX as usize {
            return Err("Geçersiz zINSTREAM parça boyutu".to_string());
        }
        let chunk_count = if data.is_empty() {
            0
        } else {
            data.len().div_ceil(max_chunk_bytes)
        };
        let mut buf = Vec::with_capacity(10 + data.len() + chunk_count * 4 + 4);
        buf.extend_from_slice(b"zINSTREAM\0");
        for chunk in data.chunks(max_chunk_bytes) {
            let len_be = (chunk.len() as u32).to_be_bytes();
            buf.extend_from_slice(&len_be);
            buf.extend_from_slice(chunk);
        }
        buf.extend_from_slice(&0u32.to_be_bytes());
        Ok(buf)
    }

    /// Bir byte dilimini tek parça `zINSTREAM\0` paketi olarak hazırlar.
    pub fn build_instream_payload(data: &[u8]) -> Result<Vec<u8>, String> {
        if data.len() > u32::MAX as usize {
            return Err("Veri boyutu zINSTREAM 4 GiB sınırını aşıyor".to_string());
        }
        Self::build_instream_payload_chunked(data, data.len().max(1))
    }

    /// `clamd` yanıt satırını ayrıştırır (`stream: ... FOUND` / `stream: OK` / `ERROR`).
    pub fn parse_scan_response(raw: &str) -> Result<Option<String>, String> {
        let cleaned = raw.trim_matches(|c| c == '\0' || c == '\r' || c == '\n' || c == ' ');
        if cleaned.is_empty() {
            return Err("clamd boş yanıt döndürdü".to_string());
        }
        if cleaned.ends_with("OK") {
            return Ok(None);
        }
        if let Some(without_found) = cleaned.strip_suffix("FOUND") {
            let sig = without_found
                .split(':')
                .last()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("ClamAV.Detected");
            return Ok(Some(sig.to_string()));
        }
        if cleaned.contains("ERROR") {
            return Err(format!("clamd tarama hatası: {}", cleaned));
        }
        Err(format!("Tanınmayan clamd yanıtı: {}", cleaned))
    }

    /// `.cvd` veya `.cld` dosyasının ilk 512 baytındaki `ClamAV-VDB:...` başlığını ayrıştırır.
    pub fn parse_cvd_header(header_bytes: &[u8], file_name: &str) -> Result<CvdHeaderInfo, String> {
        let slice_len = header_bytes.len().min(512);
        let raw = std::str::from_utf8(&header_bytes[..slice_len])
            .map_err(|_| "CVD başlığı geçerli UTF-8 değil".to_string())?;
        let trimmed = raw.trim_end_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
        let fields: Vec<&str> = trimmed.split(':').collect();
        if fields.len() < 9 || !fields[0].starts_with("ClamAV-VDB") {
            return Err("Geçersiz CVD/CLD başlık imzası".to_string());
        }
        let build_time = fields[1].trim().to_string();
        let version = fields[2]
            .trim()
            .parse::<u64>()
            .map_err(|_| "CVD sürüm alanı sayısal değil".to_string())?;
        let signature_count = fields[3]
            .trim()
            .parse::<u64>()
            .map_err(|_| "CVD imza sayısı sayısal değil".to_string())?;
        let functionality_level = fields[4]
            .trim()
            .parse::<u32>()
            .map_err(|_| "CVD işlevsellik seviyesi sayısal değil".to_string())?;
        let md5 = fields[5].trim().to_string();
        let dsig = fields[6].trim().to_string();
        let builder = fields[7].trim().to_string();
        let stime = fields[8].trim().to_string();

        Ok(CvdHeaderInfo {
            file_name: file_name.to_string(),
            build_time,
            version,
            signature_count,
            functionality_level,
            md5,
            dsig,
            builder,
            stime,
        })
    }
}

/// `clamd` hedef uç noktası (TCP veya Unix Domain Socket).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamEndpoint {
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

/// TCP (tüm platformlar) ve Unix soket (`#[cfg(unix)]`) üzerinden `clamd` ile haberleşen istemci.
#[derive(Debug, Clone)]
pub struct ClamClient {
    pub endpoint: ClamEndpoint,
    pub timeout_ms: u64,
    pub max_stream_chunk: usize,
}

impl ClamClient {
    /// TCP adresi ile istemci oluşturur.
    pub fn tcp(addr: impl Into<String>, timeout_ms: u64, max_stream_chunk: usize) -> Result<Self, String> {
        let addr_str = addr.into();
        let trimmed = addr_str.trim().to_string();
        if trimmed.is_empty() || contains_shell_metachar(&trimmed) {
            return Err("Geçersiz clamd TCP adresi".to_string());
        }
        if max_stream_chunk == 0 {
            return Err("max_stream_chunk sıfırdan büyük olmalıdır".to_string());
        }
        Ok(Self {
            endpoint: ClamEndpoint::Tcp(trimmed),
            timeout_ms: timeout_ms.max(100),
            max_stream_chunk,
        })
    }

    /// Unix soketi ile istemci oluşturur (yalnızca Unix platformlarda).
    #[cfg(unix)]
    pub fn unix(socket_path: impl Into<PathBuf>, timeout_ms: u64, max_stream_chunk: usize) -> Result<Self, String> {
        let path = socket_path.into();
        let s = path.to_string_lossy();
        validate_safe_abs_path("socket_path", &s)?;
        if max_stream_chunk == 0 {
            return Err("max_stream_chunk sıfırdan büyük olmalıdır".to_string());
        }
        Ok(Self {
            endpoint: ClamEndpoint::Unix(path),
            timeout_ms: timeout_ms.max(100),
            max_stream_chunk,
        })
    }

    /// `ClamAvConfig` yapılandırmasından uygun istemciyi oluşturur:
    /// Linux'ta canlı Unix soketi (`/run/clamav/clamd.ctl`, `/run/clamd.scan/clamd.sock` vb.)
    /// varsa öncelikle UDS kullanır; yoksa `tcp_addr` ile bağlanır.
    pub fn from_config(config: &ClamAvConfig) -> Result<Self, String> {
        config.validate()?;
        #[cfg(unix)]
        {
            if let Some(live_sock) = config.detect_live_socket() {
                return Self::unix(live_sock, config.timeout_ms, config.max_stream_chunk);
            }
        }
        if let Some(addr) = &config.tcp_addr {
            return Self::tcp(addr.clone(), config.timeout_ms, config.max_stream_chunk);
        }
        #[cfg(unix)]
        {
            return Self::unix(
                config.socket_path.clone(),
                config.timeout_ms,
                config.max_stream_chunk,
            );
        }
        #[cfg(not(unix))]
        {
            Err("Windows üzerinde Unix soketi desteklenmiyor; tcp_addr yapılandırılmalıdır".to_string())
        }
    }

    fn exchange(&self, payload: &[u8]) -> Result<String, String> {
        let timeout = Duration::from_millis(self.timeout_ms);
        match &self.endpoint {
            ClamEndpoint::Tcp(addr) => {
                let sock_addr: SocketAddr = addr
                    .to_socket_addrs()
                    .map_err(|e| format!("clamd adresi çözülemedi ({}): {}", addr, e))?
                    .next()
                    .ok_or_else(|| format!("clamd adresi bulunamadı: {}", addr))?;
                let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)
                    .map_err(|e| format!("clamd TCP bağlantısı başarısız ({}): {}", addr, e))?;
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                stream
                    .write_all(payload)
                    .map_err(|e| format!("clamd TCP yazma hatası: {}", e))?;
                let _ = stream.flush();
                let mut buf = Vec::new();
                stream
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("clamd TCP okuma hatası: {}", e))?;
                Ok(String::from_utf8_lossy(&buf).into_owned())
            }
            #[cfg(unix)]
            ClamEndpoint::Unix(path) => {
                use std::os::unix::net::UnixStream;
                let mut stream = UnixStream::connect(path)
                    .map_err(|e| format!("clamd Unix soket bağlantısı başarısız ({}): {}", path.display(), e))?;
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                stream
                    .write_all(payload)
                    .map_err(|e| format!("clamd UDS yazma hatası: {}", e))?;
                let _ = stream.flush();
                let mut buf = Vec::new();
                stream
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("clamd UDS okuma hatası: {}", e))?;
                Ok(String::from_utf8_lossy(&buf).into_owned())
            }
        }
    }

    /// `zPING` komutu gönderir ve `PONG` yanıtını doğrular.
    pub fn ping(&self) -> Result<bool, String> {
        let resp = self.exchange(ClamAvProtocol::ping_command())?;
        Ok(resp.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace()) == "PONG")
    }

    /// `zVERSION` komutu ile `clamd` sürüm dizesini alır.
    pub fn version(&self) -> Result<String, String> {
        let resp = self.exchange(ClamAvProtocol::version_command())?;
        Ok(resp
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
            .to_string())
    }

    /// `zSTATS` komutu ile `clamd` istatistiklerini alır.
    pub fn stats(&self) -> Result<String, String> {
        let resp = self.exchange(ClamAvProtocol::stats_command())?;
        Ok(resp
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
            .to_string())
    }

    /// `zRELOAD` komutu ile imza veritabanını yeniden yükletir.
    pub fn reload(&self) -> Result<String, String> {
        let resp = self.exchange(ClamAvProtocol::reload_command())?;
        Ok(resp
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
            .to_string())
    }

    /// `zSCAN <path>` komutu ile sunucu tarafındaki dosyayı taratır.
    pub fn scan_path(&self, path: &str) -> Result<ClamAvScanResult, String> {
        let cmd = ClamAvProtocol::scan_command(path)?;
        let raw = self.exchange(&cmd)?;
        let sig = ClamAvProtocol::parse_scan_response(&raw)?;
        Ok(ClamAvScanResult {
            target: path.to_string(),
            infected: sig.is_some(),
            signature: sig,
            raw_response: raw.trim_matches('\0').trim().to_string(),
            sha256: None,
            md5: None,
            size_bytes: None,
            quarantined: false,
            quarantine_record: None,
        })
    }

    /// `zINSTREAM` 4-bayt big-endian chunk protokolü ile ham byte akışını taratır.
    pub fn instream(&self, data: &[u8]) -> Result<ClamAvScanResult, String> {
        let payload = ClamAvProtocol::build_instream_payload_chunked(data, self.max_stream_chunk)?;
        let raw = self.exchange(&payload)?;
        let sig = ClamAvProtocol::parse_scan_response(&raw)?;
        Ok(ClamAvScanResult {
            target: "stream".to_string(),
            infected: sig.is_some(),
            signature: sig,
            raw_response: raw.trim_matches('\0').trim().to_string(),
            sha256: Some(sha256_hex(data)),
            md5: Some(md5_hex(data)),
            size_bytes: Some(data.len() as u64),
            quarantined: false,
            quarantine_record: None,
        })
    }
}

/// ClamAV tarama ve `freshclam` yönetim motoru.
#[derive(Debug, Clone)]
pub struct ClamAvEngine {
    pub config: ClamAvConfig,
    pub signatures: ClamSignatureDb,
}

impl ClamAvEngine {
    /// Varsayılan veya özelleştirilmiş yapılandırmayla motor oluşturur.
    pub fn new(config: ClamAvConfig) -> Self {
        Self {
            config,
            signatures: ClamSignatureDb::new(),
        }
    }

    /// `freshclam` için güvenli argüman listesi üretir (`shell=false`).
    pub fn build_freshclam_args(&self) -> Result<Vec<String>, String> {
        let db_str = self.config.db_dir.to_string_lossy();
        let mirror = self.config.mirror.trim();
        if mirror.is_empty() || contains_shell_metachar(mirror) || contains_shell_metachar(&db_str) {
            return Err("freshclam yapılandırmasında güvensiz karakter tespit edildi".to_string());
        }
        Ok(vec![
            "--datadir".to_string(),
            db_str.to_string(),
            "--no-warnings".to_string(),
        ])
    }

    /// Bellek içi `.hdb`/`.hsb`/`.fp`/`.sfp` imza deposu ve yerel test belirteci üzerinden tarar.
    pub fn scan_bytes(&self, bytes: &[u8]) -> Option<String> {
        if let Some(sig) = self.signatures.match_bytes(bytes) {
            return Some(sig);
        }
        if let Ok(text) = std::str::from_utf8(bytes) {
            if text.contains(CLAM_SAFE_TEST_TOKEN) {
                return Some("ZMAX.Test.SafeMarker-1".to_string());
            }
        }
        None
    }

    /// Tekil dosyayı tarar ve istenirse `QuarantineManager` üzerinden karantinaya alır.
    pub fn scan_file_with_result(
        &self,
        path: &Path,
        tenant_user: Option<&str>,
        quarantine: Option<&QuarantineManager>,
    ) -> Result<ClamAvScanResult, String> {
        let bytes = fs::read(path)
            .map_err(|e| format!("Dosya okunamadı ({}): {}", path.display(), e))?;
        let sha256 = sha256_hex(&bytes);
        let md5 = md5_hex(&bytes);
        let sig = self.scan_bytes(&bytes);
        let mut quarantined = false;
        let mut quarantine_record = None;
        if let Some(ref s) = sig {
            if self.config.should_auto_quarantine() {
                if let Some(qm) = quarantine {
                    let rec = qm.quarantine_file(path, tenant_user, vec![s.clone()])?;
                    quarantined = true;
                    quarantine_record = Some(rec);
                }
            }
        }
        Ok(ClamAvScanResult {
            target: path.display().to_string(),
            infected: sig.is_some(),
            raw_response: match &sig {
                Some(s) => format!("{}: {} FOUND", path.display(), s),
                None => format!("{}: OK", path.display()),
            },
            signature: sig,
            sha256: Some(sha256),
            md5: Some(md5),
            size_bytes: Some(bytes.len() as u64),
            quarantined,
            quarantine_record,
        })
    }

    /// Hedef dosya veya dizini tarar; `quarantine` verilirse ve otomatik karantina açıksa izole eder.
    pub fn scan_path(
        &self,
        target: &Path,
        recursive: bool,
        tenant_user: Option<&str>,
        quarantine: Option<&QuarantineManager>,
    ) -> Result<ClamScanReport, String> {
        if !target.exists() {
            return Err(format!("Tarama hedefi bulunamadı: {}", target.display()));
        }
        let max_bytes = self.config.max_file_size_mb.saturating_mul(1024 * 1024);
        let mut files_scanned = 0usize;
        let mut skipped_files = 0usize;
        let mut findings = Vec::new();

        let mut stack = vec![target.to_path_buf()];
        while let Some(current) = stack.pop() {
            if current.is_dir() {
                let entries = fs::read_dir(&current)
                    .map_err(|e| format!("Dizin okunamadı ({}): {}", current.display(), e))?;
                for entry_res in entries {
                    let entry = entry_res.map_err(|e| format!("Dizin girişi hatası: {}", e))?;
                    let p = entry.path();
                    if p.is_dir() {
                        if recursive {
                            stack.push(p);
                        }
                    } else if p.is_file() {
                        self.scan_single_file(
                            &p,
                            max_bytes,
                            tenant_user,
                            quarantine,
                            &mut files_scanned,
                            &mut skipped_files,
                            &mut findings,
                        );
                    }
                }
            } else if current.is_file() {
                self.scan_single_file(
                    &current,
                    max_bytes,
                    tenant_user,
                    quarantine,
                    &mut files_scanned,
                    &mut skipped_files,
                    &mut findings,
                );
            }
        }

        let infected_count = findings.len();
        Ok(ClamScanReport {
            target_path: target.display().to_string(),
            files_scanned,
            skipped_files,
            infected_count,
            findings,
            scan_mode: if self.config.enabled {
                "clamd_hybrid_hash_v1".to_string()
            } else {
                "disabled".to_string()
            },
            scanned_at_unix: unix_now_secs(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_single_file(
        &self,
        path: &Path,
        max_bytes: u64,
        tenant_user: Option<&str>,
        quarantine: Option<&QuarantineManager>,
        files_scanned: &mut usize,
        skipped_files: &mut usize,
        findings: &mut Vec<ClamScanFinding>,
    ) {
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => {
                *skipped_files += 1;
                return;
            }
        };
        if max_bytes > 0 && meta.len() > max_bytes {
            *skipped_files += 1;
            return;
        }
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(_) => {
                *skipped_files += 1;
                return;
            }
        };
        *files_scanned += 1;
        let sha256 = sha256_hex(&bytes);
        let md5 = md5_hex(&bytes);
        if let Some(sig) = self.scan_bytes(&bytes) {
            let mut quarantined = false;
            let mut quarantine_record = None;
            if self.config.should_auto_quarantine() {
                if let Some(qm) = quarantine {
                    if let Ok(rec) = qm.quarantine_file(path, tenant_user, vec![sig.clone()]) {
                        quarantined = true;
                        quarantine_record = Some(rec);
                    }
                }
            }
            findings.push(ClamScanFinding {
                path: path.display().to_string(),
                sha256,
                md5,
                size_bytes: bytes.len() as u64,
                signature: sig,
                quarantined,
                quarantine_record,
            });
        }
    }

    /// Diskteki veritabanı dizinini ve imza sayacını kontrol ederek durum özeti üretir.
    pub fn collect_status(&self, last_freshclam_unix: u64) -> ClamAvStatus {
        let mut cvd_databases = Vec::new();
        let mut parsed_headers = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.config.db_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                    let ext_low = ext.to_ascii_lowercase();
                    if ext_low == "cvd" || ext_low == "cld" {
                        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                            cvd_databases.push(name.to_string());
                            if let Ok(bytes) = fs::read(&p) {
                                if let Ok(hdr) = ClamAvProtocol::parse_cvd_header(&bytes, name) {
                                    parsed_headers.push(hdr);
                                }
                            }
                        }
                    }
                }
            }
        }
        cvd_databases.sort();

        #[cfg(unix)]
        let (effective_sock, daemon_reachable) = {
            if let Some(live_sock) = self.config.detect_live_socket() {
                let ping_ok = ClamClient::unix(
                    live_sock.clone(),
                    self.config.timeout_ms.min(1500),
                    self.config.max_stream_chunk,
                )
                .and_then(|c| c.ping())
                .unwrap_or(false);
                (live_sock.display().to_string(), ping_ok)
            } else {
                (self.config.socket_path.display().to_string(), false)
            }
        };
        #[cfg(not(unix))]
        let (effective_sock, daemon_reachable) =
            (self.config.socket_path.display().to_string(), false);

        ClamAvStatus {
            enabled: self.config.enabled,
            daemon_reachable,
            engine_version: "ClamAV-Bridge/1.4 (zmax)".to_string(),
            socket_path: effective_sock,
            db_dir: self.config.db_dir.display().to_string(),
            cvd_databases,
            parsed_headers,
            custom_hdb_count: self.signatures.hdb_count(),
            custom_hsb_count: self.signatures.hsb_count(),
            whitelist_fp_count: self.signatures.fp_count(),
            last_freshclam_unix,
        }
    }
}

/// Harici crate olmadan saf Rust RFC 1321 MD5 hesaplaması (hex küçük harf, `.hdb` uyumlu).
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut hex = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{:02x}", byte);
        }
    }
    hex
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
    use std::net::TcpListener;
    use std::thread;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("zmax_clam_test_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("gecici dizin olusturulmali");
        p
    }

    #[test]
    fn test_md5_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn test_hdb_hsb_fp_sfp_parsing_and_whitelist_precedence() {
        let payload = b"zmax-custom-hash-sample";
        let sha = sha256_hex(payload);
        let md5 = md5_hex(payload);

        let mut store = ClamSignatureStore::new();
        let hdb_line = format!("{}:{}:ZMAX.Md5.Sample", md5, payload.len());
        assert_eq!(store.load_from_str(&hdb_line, ClamSignatureKind::Hdb).unwrap(), 1);
        assert_eq!(
            store.match_bytes(payload).as_deref(),
            Some("ZMAX.Md5.Sample")
        );

        let sfp_line = format!("{}:*:ZMAX.Allow.Sha256", sha);
        store.load_from_str(&sfp_line, ClamSignatureKind::Sfp).unwrap();
        assert_eq!(store.match_bytes(payload), None);
        assert_eq!(store.sfp_count(), 1);

        let payload2 = b"zmax-hsb-only-sample";
        let sha2 = sha256_hex(payload2);
        let hsb_line = format!("{}:{}:ZMAX.Sha256.Sample", sha2, payload2.len());
        store.load_from_str(&hsb_line, ClamSignatureKind::Hsb).unwrap();
        assert_eq!(
            store.match_hashes(&sha2, None, payload2.len() as u64).as_deref(),
            Some("ZMAX.Sha256.Sample")
        );
        let fp_line = format!("{}:*:ZMAX.Allow.Fp", sha2);
        store.load_from_str(&fp_line, ClamSignatureKind::Fp).unwrap();
        assert_eq!(store.match_hashes(&sha2, None, payload2.len() as u64), None);
    }

    #[test]
    fn test_instream_framing_and_response_parser() {
        let pkt = ClamAvProtocol::build_instream_payload(b"hello").expect("instream uretilmeli");
        assert!(pkt.starts_with(b"zINSTREAM\0"));
        assert_eq!(&pkt[10..14], &5u32.to_be_bytes());
        assert_eq!(&pkt[14..19], b"hello");
        assert_eq!(&pkt[19..23], &0u32.to_be_bytes());

        // Parçalı (chunked) paketleme doğrulaması
        let chunked = ClamAvProtocol::build_instream_payload_chunked(b"abcdef", 2).unwrap();
        assert!(chunked.starts_with(b"zINSTREAM\0"));
        assert_eq!(&chunked[10..14], &2u32.to_be_bytes());
        assert_eq!(&chunked[14..16], b"ab");

        assert_eq!(
            ClamAvProtocol::parse_scan_response("stream: OK\0").unwrap(),
            None
        );
        assert_eq!(
            ClamAvProtocol::parse_scan_response("stream: ZMAX.Test.SafeMarker FOUND\0").unwrap(),
            Some("ZMAX.Test.SafeMarker".to_string())
        );
        assert!(ClamAvProtocol::parse_scan_response("INSTREAM size limit exceeded ERROR").is_err());
    }

    #[test]
    fn test_clam_client_mock_tcp_roundtrip_all_commands() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("localhost tcp bind edilmeli");
        let addr = listener.local_addr().unwrap();

        let server_handle = thread::spawn(move || {
            for _ in 0..6 {
                let (mut sock, _) = listener.accept().expect("istemci baglantisi bekleniyor");
                let mut head = [0u8; 10];
                let mut buf = Vec::new();
                let n = sock.read(&mut head).unwrap();
                buf.extend_from_slice(&head[..n]);

                if buf.starts_with(b"zPING\0") {
                    sock.write_all(b"PONG\0").unwrap();
                } else if buf.starts_with(b"zVERSION\0") {
                    sock.write_all(b"ClamAV 1.4.1/27411\0").unwrap();
                } else if buf.starts_with(b"zSTATS\0") {
                    sock.write_all(b"POOLS: 1\nSTATE: VALID PRIMARY\nEND\0").unwrap();
                } else if buf.starts_with(b"zRELOAD\0") {
                    sock.write_all(b"RELOADING\0").unwrap();
                } else if buf.starts_with(b"zSCAN ") {
                    while !buf.ends_with(b"\0") {
                        let mut tmp = [0u8; 256];
                        let r = sock.read(&mut tmp).unwrap();
                        if r == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..r]);
                    }
                    let cmd = String::from_utf8_lossy(&buf);
                    if cmd.contains("clean") {
                        sock.write_all(b"/var/www/clean.php: OK\0").unwrap();
                    } else {
                        sock.write_all(b"/var/www/bad.php: ZMAX.Test.SafeMarker FOUND\0").unwrap();
                    }
                } else if buf.starts_with(b"zINSTREAM\0") {
                    // Chunked zINSTREAM akışını son 0 uzunluklu chunk gelene kadar oku
                    let mut stream_data = Vec::new();
                    let mut idx = 10usize;
                    loop {
                        while buf.len() < idx + 4 {
                            let mut tmp = [0u8; 256];
                            let r = sock.read(&mut tmp).unwrap();
                            if r == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..r]);
                        }
                        let len = u32::from_be_bytes([buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]]) as usize;
                        idx += 4;
                        if len == 0 {
                            break;
                        }
                        while buf.len() < idx + len {
                            let mut tmp = [0u8; 256];
                            let r = sock.read(&mut tmp).unwrap();
                            if r == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..r]);
                        }
                        stream_data.extend_from_slice(&buf[idx..idx + len]);
                        idx += len;
                    }
                    let txt = String::from_utf8_lossy(&stream_data);
                    if txt.contains(CLAM_SAFE_TEST_TOKEN) {
                        sock.write_all(b"stream: ZMAX.Test.SafeMarker FOUND\0").unwrap();
                    } else {
                        sock.write_all(b"stream: OK\0").unwrap();
                    }
                }
            }
        });

        let client = ClamClient::tcp(addr.to_string(), 2000, 8).unwrap();
        assert!(client.ping().unwrap());
        assert_eq!(client.version().unwrap(), "ClamAV 1.4.1/27411");
        assert!(client.stats().unwrap().contains("STATE: VALID PRIMARY"));
        assert_eq!(client.reload().unwrap(), "RELOADING");

        let scan_clean = client.scan_path("/var/www/clean.php").unwrap();
        assert!(!scan_clean.infected);

        let token_payload = format!("data={}", CLAM_SAFE_TEST_TOKEN);
        let instream_bad = client.instream(token_payload.as_bytes()).unwrap();
        assert!(instream_bad.infected);
        assert_eq!(
            instream_bad.signature.as_deref(),
            Some("ZMAX.Test.SafeMarker")
        );

        server_handle.join().unwrap();
    }

    #[test]
    fn test_cvd_header_parser_and_status() {
        let dir = temp_dir("cvd");
        let mut header = b"ClamAV-VDB:06 Dec 2026 02-00 +0300:27411:8754321:90:0000:sig:zmaxbot:1796510000".to_vec();
        header.resize(512, b' ');
        fs::write(dir.join("daily.cvd"), &header).expect("cvd yazilmali");

        let mut cfg = ClamAvConfig::default();
        cfg.db_dir = dir.clone();
        let engine = ClamAvEngine::new(cfg);
        let status = engine.collect_status(1796510000);
        assert_eq!(status.cvd_databases, vec!["daily.cvd".to_string()]);
        assert_eq!(status.parsed_headers.len(), 1);
        assert_eq!(status.parsed_headers[0].version, 27411);
        assert_eq!(status.parsed_headers[0].signature_count, 8754321);
        assert_eq!(status.parsed_headers[0].stime, "1796510000");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_freshclam_plan_and_injection_rejection() {
        let cfg = FreshclamConfig::default();
        let plan = cfg.build_update_plan(true, true).unwrap();
        assert_eq!(plan.binary, "freshclam");
        assert!(plan.args.contains(&"--datadir".to_string()));
        assert!(plan.args.contains(&"--quiet".to_string()));

        let mut bad = cfg.clone();
        bad.mirror = "db.clamav.net;rm -rf /".to_string();
        assert!(bad.build_update_plan(false, false).is_err());

        assert!(ClamAvProtocol::scan_command("/var/www/test.php;id").is_err());
    }

    #[test]
    fn test_scan_path_with_quarantine_bridge() {
        let root = temp_dir("scan");
        let web_dir = root.join("public_html");
        let q_dir = root.join("quarantine");
        fs::create_dir_all(&web_dir).unwrap();
        let sample = web_dir.join("probe.txt");
        fs::write(&sample, format!("payload={}", CLAM_SAFE_TEST_TOKEN)).unwrap();

        let engine = ClamAvEngine::new(ClamAvConfig::default());
        let qm = QuarantineManager::new(&q_dir).unwrap();
        let report = engine
            .scan_path(&web_dir, true, Some("tenant1"), Some(&qm))
            .expect("tarama basarili olmali");
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.infected_count, 1);
        assert!(report.findings[0].quarantined);
        assert!(!sample.exists(), "tespit edilen dosya karantinaya tasinmali");

        let _ = fs::remove_dir_all(&root);
    }
}
