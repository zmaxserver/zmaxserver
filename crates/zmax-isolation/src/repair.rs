//! # Self-Healing Onarım Sihirbazı (`repair.rs`)
//!
//! Soket dizini, yetki/grup izinleri, karantina/TSDB dizinleri, bozuk VHost TOML
//! profilleri ve `sysctl` çekirdek güvenlik parametrelerini denetler; `plan()` ile
//! tahribatsız kontrol, `run()` ile otomatik onarım raporu (`RepairReport`) üretir.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Onarım kontrol öğesinin durumu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairCheckStatus {
    Healthy,
    NeedsRepair,
    Repaired,
    Failed,
}

/// Tek bir denetim / onarım maddesi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairItem {
    pub id: String,
    pub category: String,
    pub description: String,
    pub status: RepairCheckStatus,
    pub planned_action: Option<String>,
    pub applied_action: Option<String>,
    pub details: Option<String>,
}

/// Denetim veya uygulama sonrası özet rapor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairReport {
    pub timestamp_unix: u64,
    pub dry_run: bool,
    pub overall_healthy: bool,
    pub total_checks: usize,
    pub healthy_count: usize,
    pub needs_repair_count: usize,
    pub repaired_count: usize,
    pub failed_count: usize,
    pub items: Vec<RepairItem>,
}

/// Çekirdek `sysctl` parametrelerinin platformdan bağımsız anlık görüntüsü.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlSnapshot {
    pub values: BTreeMap<String, i64>,
}

impl SysctlSnapshot {
    /// Sağlıklı temel `sysctl` profili döner.
    pub fn secure_baseline() -> Self {
        let mut values = BTreeMap::new();
        values.insert("fs.protected_symlinks".to_string(), 1);
        values.insert("fs.protected_hardlinks".to_string(), 1);
        values.insert("kernel.kptr_restrict".to_string(), 1);
        values.insert("kernel.yama.ptrace_scope".to_string(), 1);
        Self { values }
    }

    /// Çalışan sistemden (Linux'ta `/proc/sys/`, diğer platformlarda güvenli varsayılan) okur.
    pub fn collect_live() -> Self {
        #[cfg(target_os = "linux")]
        {
            let keys = [
                "fs.protected_symlinks",
                "fs.protected_hardlinks",
                "kernel.kptr_restrict",
                "kernel.yama.ptrace_scope",
            ];
            let mut values = BTreeMap::new();
            for key in keys {
                let proc_path = PathBuf::from("/proc/sys").join(key.replace('.', "/"));
                if let Ok(raw) = fs::read_to_string(&proc_path) {
                    if let Ok(num) = raw.trim().parse::<i64>() {
                        values.insert(key.to_string(), num);
                    }
                }
            }
            Self { values }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::secure_baseline()
        }
    }
}

/// Self-Healing yapılandırması.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepairConfig {
    pub socket_dir: PathBuf,
    pub socket_path: PathBuf,
    pub vhosts_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub tsdb_dir: PathBuf,
    pub expected_group: String,
    pub auto_fix_permissions: bool,
    pub auto_fix_sysctl: bool,
    pub backup_corrupt_profiles: bool,
}

impl Default for RepairConfig {
    fn default() -> Self {
        Self {
            socket_dir: PathBuf::from("/run/zmax"),
            socket_path: PathBuf::from("/run/zmax/isolator.sock"),
            vhosts_dir: PathBuf::from("conf/vhosts"),
            quarantine_dir: PathBuf::from("/var/lib/zmax/quarantine"),
            tsdb_dir: PathBuf::from("/var/lib/zmax/tsdb"),
            expected_group: "zmaxadm".to_string(),
            auto_fix_permissions: true,
            auto_fix_sysctl: true,
            backup_corrupt_profiles: false,
        }
    }
}

/// Self-Healing kontrol ve onarım motoru.
#[derive(Debug, Clone)]
pub struct SelfHealingRepair {
    config: RepairConfig,
}

impl Default for SelfHealingRepair {
    fn default() -> Self {
        Self::new(RepairConfig::default())
    }
}

impl SelfHealingRepair {
    /// Verilen yapılandırma ile onarım motoru oluşturur.
    pub fn new(config: RepairConfig) -> Self {
        Self { config }
    }

    /// Etkin yapılandırmayı döner.
    pub fn config(&self) -> &RepairConfig {
        &self.config
    }

    /// Tahribatsız kontrol planı üretir (`dry_run = true`).
    pub fn plan(&self) -> RepairReport {
        let mut snap = SysctlSnapshot::collect_live();
        self.execute_internal(true, &mut snap)
    }

    /// Dışarıdan verilen `SysctlSnapshot` ile deterministik kontrol planı üretir.
    pub fn plan_with_sysctl(&self, snapshot: &SysctlSnapshot) -> RepairReport {
        let mut cloned = snapshot.clone();
        self.execute_internal(true, &mut cloned)
    }

    /// Tespit edilen eksikleri onarır ve `RepairReport` döner (`dry_run = false`).
    pub fn run(&self) -> RepairReport {
        let mut snap = SysctlSnapshot::collect_live();
        self.execute_internal(false, &mut snap)
    }

    /// Dışarıdan verilen `SysctlSnapshot` üzerinde deterministik onarım çalıştırır.
    pub fn run_with_sysctl(&self, snapshot: &mut SysctlSnapshot) -> RepairReport {
        self.execute_internal(false, snapshot)
    }

    fn execute_internal(&self, dry_run: bool, sysctl: &mut SysctlSnapshot) -> RepairReport {
        let mut items = Vec::new();

        // 1. Soket dizini kontrol/onarım
        items.push(self.check_or_repair_dir(
            "dir.socket",
            "socket",
            "IPC soket dizini",
            &self.config.socket_dir,
            0o750,
            dry_run,
        ));

        // 2. Karantina dizini kontrol/onarım
        items.push(self.check_or_repair_dir(
            "dir.quarantine",
            "directory",
            "Malware karantina dizini",
            &self.config.quarantine_dir,
            0o700,
            dry_run,
        ));

        // 3. TSDB dizini kontrol/onarım
        items.push(self.check_or_repair_dir(
            "dir.tsdb",
            "directory",
            "TSDB veri dizini",
            &self.config.tsdb_dir,
            0o750,
            dry_run,
        ));

        // 4. Soket dosya yetkisi ve grup kontrolü
        items.push(self.check_socket_permissions(dry_run));
        items.push(self.check_group_presence());

        // 5. VHost TOML profillerinin bütünlük kontrolü
        items.extend(self.check_vhost_profiles(dry_run));

        // 6. Sysctl temel güvenlik kontrolü/onarımı
        items.extend(self.check_or_repair_sysctl(dry_run, sysctl));

        build_report(dry_run, items)
    }

    fn check_or_repair_dir(
        &self,
        id: &str,
        category: &str,
        label: &str,
        dir: &Path,
        desired_mode: u32,
        dry_run: bool,
    ) -> RepairItem {
        if dir.exists() {
            if !dir.is_dir() {
                return RepairItem {
                    id: id.to_string(),
                    category: category.to_string(),
                    description: format!("{} dizin değil: {}", label, dir.display()),
                    status: RepairCheckStatus::Failed,
                    planned_action: None,
                    applied_action: None,
                    details: Some("Dosya yolu bir dizin yerine normal dosya olarak mevcut".to_string()),
                };
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::metadata(dir) {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode != desired_mode && self.config.auto_fix_permissions {
                        if dry_run {
                            return RepairItem {
                                id: id.to_string(),
                                category: category.to_string(),
                                description: format!("{} yetkisi uyumsuz ({:o})", label, mode),
                                status: RepairCheckStatus::NeedsRepair,
                                planned_action: Some(format!(
                                    "chmod {:o} {}",
                                    desired_mode,
                                    dir.display()
                                )),
                                applied_action: None,
                                details: None,
                            };
                        } else {
                            match fs::set_permissions(dir, fs::Permissions::from_mode(desired_mode)) {
                                Ok(()) => {
                                    return RepairItem {
                                        id: id.to_string(),
                                        category: category.to_string(),
                                        description: format!("{} yetkisi düzeltildi", label),
                                        status: RepairCheckStatus::Repaired,
                                        planned_action: Some(format!("chmod {:o}", desired_mode)),
                                        applied_action: Some(format!(
                                            "chmod {:o} {}",
                                            desired_mode,
                                            dir.display()
                                        )),
                                        details: None,
                                    };
                                }
                                Err(e) => {
                                    return RepairItem {
                                        id: id.to_string(),
                                        category: category.to_string(),
                                        description: format!("{} yetkisi güncellenemedi", label),
                                        status: RepairCheckStatus::Failed,
                                        planned_action: Some(format!("chmod {:o}", desired_mode)),
                                        applied_action: None,
                                        details: Some(e.to_string()),
                                    };
                                }
                            }
                        }
                    }
                }
            }
            let _ = desired_mode;

            RepairItem {
                id: id.to_string(),
                category: category.to_string(),
                description: format!("{} hazır ({})", label, dir.display()),
                status: RepairCheckStatus::Healthy,
                planned_action: None,
                applied_action: None,
                details: None,
            }
        } else if dry_run {
            RepairItem {
                id: id.to_string(),
                category: category.to_string(),
                description: format!("{} eksik ({})", label, dir.display()),
                status: RepairCheckStatus::NeedsRepair,
                planned_action: Some(format!("Dizin oluşturulacak: {}", dir.display())),
                applied_action: None,
                details: None,
            }
        } else {
            match fs::create_dir_all(dir) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(desired_mode));
                    }
                    RepairItem {
                        id: id.to_string(),
                        category: category.to_string(),
                        description: format!("{} oluşturuldu ({})", label, dir.display()),
                        status: RepairCheckStatus::Repaired,
                        planned_action: Some(format!("Dizin oluştur: {}", dir.display())),
                        applied_action: Some(format!("Dizin oluşturuldu: {}", dir.display())),
                        details: None,
                    }
                }
                Err(e) => RepairItem {
                    id: id.to_string(),
                    category: category.to_string(),
                    description: format!("{} oluşturulamadı ({})", label, dir.display()),
                    status: RepairCheckStatus::Failed,
                    planned_action: Some(format!("Dizin oluştur: {}", dir.display())),
                    applied_action: None,
                    details: Some(e.to_string()),
                },
            }
        }
    }

    fn check_socket_permissions(&self, dry_run: bool) -> RepairItem {
        let sock = &self.config.socket_path;
        if !sock.exists() {
            return RepairItem {
                id: "socket.mode".to_string(),
                category: "permissions".to_string(),
                description: format!(
                    "Soket dosyası henüz bağlı değil (daemon başlatıldığında oluşturulur: {})",
                    sock.display()
                ),
                status: RepairCheckStatus::Healthy,
                planned_action: None,
                applied_action: None,
                details: None,
            };
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(sock) {
                let mode = meta.permissions().mode() & 0o777;
                if mode != 0o660 {
                    if dry_run {
                        return RepairItem {
                            id: "socket.mode".to_string(),
                            category: "permissions".to_string(),
                            description: format!("Soket yetkisi {:o} (beklenen 0660)", mode),
                            status: RepairCheckStatus::NeedsRepair,
                            planned_action: Some(format!("chmod 0660 {}", sock.display())),
                            applied_action: None,
                            details: None,
                        };
                    } else if self.config.auto_fix_permissions {
                        return match fs::set_permissions(sock, fs::Permissions::from_mode(0o660)) {
                            Ok(()) => RepairItem {
                                id: "socket.mode".to_string(),
                                category: "permissions".to_string(),
                                description: "Soket yetkisi 0660 olarak onarıldı".to_string(),
                                status: RepairCheckStatus::Repaired,
                                planned_action: Some("chmod 0660".to_string()),
                                applied_action: Some(format!("chmod 0660 {}", sock.display())),
                                details: None,
                            },
                            Err(e) => RepairItem {
                                id: "socket.mode".to_string(),
                                category: "permissions".to_string(),
                                description: "Soket yetkisi değiştirilemedi".to_string(),
                                status: RepairCheckStatus::Failed,
                                planned_action: Some("chmod 0660".to_string()),
                                applied_action: None,
                                details: Some(e.to_string()),
                            },
                        };
                    }
                }
            }
        }
        let _ = dry_run;

        RepairItem {
            id: "socket.mode".to_string(),
            category: "permissions".to_string(),
            description: format!("Soket yetkisi uygun ({})", sock.display()),
            status: RepairCheckStatus::Healthy,
            planned_action: None,
            applied_action: None,
            details: None,
        }
    }

    fn check_group_presence(&self) -> RepairItem {
        #[cfg(unix)]
        {
            use std::ffi::CString;
            if let Ok(c_grp) = CString::new(self.config.expected_group.as_str()) {
                let grp = unsafe { libc::getgrnam(c_grp.as_ptr()) };
                if grp.is_null() {
                    return RepairItem {
                        id: "permissions.group".to_string(),
                        category: "permissions".to_string(),
                        description: format!(
                            "Sistem grubu '{}' bulunamadı",
                            self.config.expected_group
                        ),
                        status: RepairCheckStatus::NeedsRepair,
                        planned_action: Some(format!(
                            "groupadd --system {}",
                            self.config.expected_group
                        )),
                        applied_action: None,
                        details: Some(
                            "Ayrıcalıklı root kurulum adımıyla grup oluşturulmalıdır".to_string(),
                        ),
                    };
                }
            }
        }

        RepairItem {
            id: "permissions.group".to_string(),
            category: "permissions".to_string(),
            description: format!(
                "Grup politikası doğrulandı ({})",
                self.config.expected_group
            ),
            status: RepairCheckStatus::Healthy,
            planned_action: None,
            applied_action: None,
            details: None,
        }
    }

    fn check_vhost_profiles(&self, dry_run: bool) -> Vec<RepairItem> {
        let dir = &self.config.vhosts_dir;
        if !dir.exists() {
            return vec![self.check_or_repair_dir(
                "profiles.vhosts_dir",
                "profile",
                "VHost profil dizini",
                dir,
                0o755,
                dry_run,
            )];
        }

        let mut items = Vec::new();
        let Ok(entries) = fs::read_dir(dir) else {
            return vec![RepairItem {
                id: "profiles.read".to_string(),
                category: "profile".to_string(),
                description: format!("VHost dizini okunamadı: {}", dir.display()),
                status: RepairCheckStatus::Failed,
                planned_action: None,
                applied_action: None,
                details: None,
            }];
        };

        let mut checked = 0usize;
        for entry_res in entries.flatten() {
            let path = entry_res.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            checked += 1;
            let file_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown.toml")
                .to_string();
            match fs::read_to_string(&path) {
                Ok(content) => {
                    if let Err(err) = validate_vhost_toml_profile(&content) {
                        let mut status = RepairCheckStatus::NeedsRepair;
                        let mut applied = None;
                        if !dry_run && self.config.backup_corrupt_profiles {
                            let backup = path.with_extension("toml.corrupt");
                            if fs::rename(&path, &backup).is_ok() {
                                status = RepairCheckStatus::Repaired;
                                applied = Some(format!(
                                    "Bozuk profil karantinaya taşındı: {}",
                                    backup.display()
                                ));
                            }
                        }
                        items.push(RepairItem {
                            id: format!("profile.{}", file_name),
                            category: "profile".to_string(),
                            description: format!("Bozuk/tutarsız VHost profili: {}", file_name),
                            status,
                            planned_action: Some(format!(
                                "Profil düzelt veya yedekle: {}",
                                path.display()
                            )),
                            applied_action: applied,
                            details: Some(err),
                        });
                    }
                }
                Err(e) => {
                    items.push(RepairItem {
                        id: format!("profile.{}", file_name),
                        category: "profile".to_string(),
                        description: format!("VHost profili okunamadı: {}", file_name),
                        status: RepairCheckStatus::Failed,
                        planned_action: None,
                        applied_action: None,
                        details: Some(e.to_string()),
                    });
                }
            }
        }

        if items.is_empty() {
            items.push(RepairItem {
                id: "profiles.all".to_string(),
                category: "profile".to_string(),
                description: format!("{} adet VHost profili doğrulandı", checked),
                status: RepairCheckStatus::Healthy,
                planned_action: None,
                applied_action: None,
                details: None,
            });
        }
        items
    }

    fn check_or_repair_sysctl(
        &self,
        dry_run: bool,
        sysctl: &mut SysctlSnapshot,
    ) -> Vec<RepairItem> {
        let expected: [(&str, i64, bool); 4] = [
            ("fs.protected_symlinks", 1, true),
            ("fs.protected_hardlinks", 1, true),
            ("kernel.kptr_restrict", 1, false),
            ("kernel.yama.ptrace_scope", 1, false),
        ];

        let mut items = Vec::new();
        for (key, min_val, exact) in expected {
            let current = sysctl.values.get(key).copied();
            let is_ok = match current {
                Some(v) if exact => v == min_val,
                Some(v) => v >= min_val,
                None => false,
            };

            if is_ok {
                items.push(RepairItem {
                    id: format!("sysctl.{}", key),
                    category: "sysctl".to_string(),
                    description: format!("{} = {} (güvenli)", key, current.unwrap_or(min_val)),
                    status: RepairCheckStatus::Healthy,
                    planned_action: None,
                    applied_action: None,
                    details: None,
                });
            } else if dry_run || !self.config.auto_fix_sysctl {
                items.push(RepairItem {
                    id: format!("sysctl.{}", key),
                    category: "sysctl".to_string(),
                    description: format!(
                        "{} uyumsuz (mevcut: {:?}, beklenen >= {})",
                        key, current, min_val
                    ),
                    status: RepairCheckStatus::NeedsRepair,
                    planned_action: Some(format!("sysctl -w {}={}", key, min_val)),
                    applied_action: None,
                    details: None,
                });
            } else {
                #[cfg(target_os = "linux")]
                {
                    let proc_path = PathBuf::from("/proc/sys").join(key.replace('.', "/"));
                    if let Err(e) = fs::write(&proc_path, format!("{}\n", min_val)) {
                        items.push(RepairItem {
                            id: format!("sysctl.{}", key),
                            category: "sysctl".to_string(),
                            description: format!("{} yazılamadı", key),
                            status: RepairCheckStatus::Failed,
                            planned_action: Some(format!("sysctl -w {}={}", key, min_val)),
                            applied_action: None,
                            details: Some(e.to_string()),
                        });
                        continue;
                    }
                }
                sysctl.values.insert(key.to_string(), min_val);
                items.push(RepairItem {
                    id: format!("sysctl.{}", key),
                    category: "sysctl".to_string(),
                    description: format!("{} = {} olarak onarıldı", key, min_val),
                    status: RepairCheckStatus::Repaired,
                    planned_action: Some(format!("sysctl -w {}={}", key, min_val)),
                    applied_action: Some(format!("{}={}", key, min_val)),
                    details: None,
                });
            }
        }
        items
    }
}

/// Hafif ve harici bağımlılıksız VHost TOML sözdizimi ve izolasyon tutarlılık denetimi.
pub fn validate_vhost_toml_profile(content: &str) -> Result<(), String> {
    if content.trim().is_empty() {
        return Err("Profil dosyası boş".to_string());
    }

    let mut current_section = String::new();
    let mut mem_high_mb: Option<u64> = None;
    let mut mem_max_mb: Option<u64> = None;
    let mut entry_processes: Option<u64> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(format!("Satır {}: kapatılmamış TOML bölüm başlığı", line_no));
            }
            let inner = line.trim_start_matches('[').trim_end_matches(']').trim();
            if inner.is_empty() {
                return Err(format!("Satır {}: boş TOML bölüm adı", line_no));
            }
            current_section = inner.to_string();
            continue;
        }

        let Some((key, val)) = line.split_once('=') else {
            return Err(format!(
                "Satır {}: geçersiz TOML ifadesi ('=' bekleniyor)",
                line_no
            ));
        };
        let key = key.trim();
        let val = val.trim();
        if key.is_empty() || val.is_empty() {
            return Err(format!("Satır {}: boş anahtar veya değer", line_no));
        }

        // Kapatılmamış tırnak veya dizi kontrolü
        if val.starts_with('"') && (!val.ends_with('"') || val.len() < 2) {
            return Err(format!("Satır {}: kapatılmamış çift tırnak", line_no));
        }
        if val.starts_with('[') && !val.ends_with(']') {
            return Err(format!("Satır {}: tek satırda kapatılmamış dizi", line_no));
        }

        if current_section == "vhost.isolation" {
            match key {
                "mem_high_mb" => mem_high_mb = val.parse::<u64>().ok(),
                "mem_max_mb" => mem_max_mb = val.parse::<u64>().ok(),
                "entry_processes" => entry_processes = val.parse::<u64>().ok(),
                _ => {}
            }
        }
    }

    if let (Some(high), Some(max)) = (mem_high_mb, mem_max_mb) {
        if high > max {
            return Err(format!(
                "mem_high_mb ({}) mem_max_mb ({}) değerinden büyük olamaz",
                high, max
            ));
        }
    }
    if entry_processes == Some(0) {
        return Err("entry_processes 0 olamaz".to_string());
    }

    Ok(())
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escape = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..idx];
        }
    }
    line
}

fn build_report(dry_run: bool, items: Vec<RepairItem>) -> RepairReport {
    let total_checks = items.len();
    let healthy_count = items
        .iter()
        .filter(|i| i.status == RepairCheckStatus::Healthy)
        .count();
    let needs_repair_count = items
        .iter()
        .filter(|i| i.status == RepairCheckStatus::NeedsRepair)
        .count();
    let repaired_count = items
        .iter()
        .filter(|i| i.status == RepairCheckStatus::Repaired)
        .count();
    let failed_count = items
        .iter()
        .filter(|i| i.status == RepairCheckStatus::Failed)
        .count();

    let overall_healthy = needs_repair_count == 0 && failed_count == 0;
    let timestamp_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    RepairReport {
        timestamp_unix,
        dry_run,
        overall_healthy,
        total_checks,
        healthy_count,
        needs_repair_count,
        repaired_count,
        failed_count,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static REPAIR_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_repair_config(prefix: &str) -> (PathBuf, RepairConfig) {
        let seq = REPAIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "zmax_repair_test_{}_{}_{}",
            prefix,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&root);
        let cfg = RepairConfig {
            socket_dir: root.join("run_zmax"),
            socket_path: root.join("run_zmax").join("isolator.sock"),
            vhosts_dir: root.join("vhosts"),
            quarantine_dir: root.join("quarantine"),
            tsdb_dir: root.join("tsdb"),
            expected_group: "zmaxadm".to_string(),
            auto_fix_permissions: true,
            auto_fix_sysctl: true,
            backup_corrupt_profiles: true,
        };
        (root, cfg)
    }

    #[test]
    fn test_plan_and_run_repairs_missing_dirs_and_sysctl() {
        let (root, cfg) = temp_repair_config("dirs_sysctl");
        let repair = SelfHealingRepair::new(cfg);

        let mut drifted = SysctlSnapshot::secure_baseline();
        drifted.values.insert("fs.protected_symlinks".to_string(), 0);

        let plan = repair.plan_with_sysctl(&drifted);
        assert!(plan.dry_run);
        assert!(!plan.overall_healthy);
        assert!(plan.needs_repair_count >= 5);

        let applied = repair.run_with_sysctl(&mut drifted);
        assert!(!applied.dry_run);
        assert!(applied.repaired_count >= 5);
        assert_eq!(drifted.values.get("fs.protected_symlinks"), Some(&1));

        let verify = repair.plan_with_sysctl(&drifted);
        // Linux dışı veya zmaxadm grubu olmayan ortamlarda grup maddesi hariç tüm dizin/sysctl sağlıklı olmalı
        assert!(verify
            .items
            .iter()
            .filter(|i| i.id.starts_with("dir.") || i.id.starts_with("sysctl."))
            .all(|i| i.status == RepairCheckStatus::Healthy));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_corrupt_and_inconsistent_vhost_profiles_detected() {
        let (root, cfg) = temp_repair_config("profiles");
        fs::create_dir_all(&cfg.vhosts_dir).unwrap();
        fs::create_dir_all(&cfg.socket_dir).unwrap();
        fs::create_dir_all(&cfg.quarantine_dir).unwrap();
        fs::create_dir_all(&cfg.tsdb_dir).unwrap();

        fs::write(
            cfg.vhosts_dir.join("good.toml"),
            "name = \"good.com\"\n[vhost.isolation]\nmem_high_mb = 512\nmem_max_mb = 1024\nentry_processes = 20\n",
        )
        .unwrap();
        fs::write(
            cfg.vhosts_dir.join("bad_syntax.toml"),
            "[vhost.isolation\nbroken line without equals\n",
        )
        .unwrap();
        fs::write(
            cfg.vhosts_dir.join("bad_limits.toml"),
            "[vhost.isolation]\nmem_high_mb = 2048\nmem_max_mb = 1024\n",
        )
        .unwrap();

        let repair = SelfHealingRepair::new(cfg.clone());
        let plan = repair.plan_with_sysctl(&SysctlSnapshot::secure_baseline());

        assert!(plan
            .items
            .iter()
            .any(|i| i.id == "profile.bad_syntax.toml" && i.status == RepairCheckStatus::NeedsRepair));
        assert!(plan
            .items
            .iter()
            .any(|i| i.id == "profile.bad_limits.toml" && i.status == RepairCheckStatus::NeedsRepair));

        // backup_corrupt_profiles=true ile onarım bozuk dosyaları .toml.corrupt olarak yedekler
        let applied = repair.run_with_sysctl(&mut SysctlSnapshot::secure_baseline());
        assert!(applied
            .items
            .iter()
            .any(|i| i.id == "profile.bad_syntax.toml" && i.status == RepairCheckStatus::Repaired));
        assert!(cfg.vhosts_dir.join("bad_syntax.toml.corrupt").exists());
        assert!(cfg.vhosts_dir.join("good.toml").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
