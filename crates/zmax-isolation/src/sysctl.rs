//! Çekirdek `sysctl` ve `/tmp` bağlama bayrakları (`noexec,nosuid,nodev`) denetim ve onarım modülü.

use serde::{Deserialize, Serialize};

/// Denetim bulgusu önem seviyesi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    Critical,
    Warning,
    Info,
}

/// Tekil çekirdek/bağlama güvenlik kontrolü sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlCheckItem {
    pub key: String,
    pub expected: String,
    pub actual: String,
    pub passed: bool,
    pub severity: AuditSeverity,
    pub remediation: String,
}

/// `fs.protected_symlinks`, `fs.protected_hardlinks` ve `/tmp` sertleştirme raporu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlAuditReport {
    pub healthy: bool,
    pub checks: Vec<SysctlCheckItem>,
    pub repaired_keys: Vec<String>,
    pub errors: Vec<String>,
}

impl SysctlAuditReport {
    /// Tam sağlıklı örnek rapor oluşturur (test ve mock senaryoları için).
    pub fn healthy_default() -> Self {
        Self {
            healthy: true,
            checks: vec![
                SysctlCheckItem {
                    key: "fs.protected_symlinks".to_string(),
                    expected: "1".to_string(),
                    actual: "1".to_string(),
                    passed: true,
                    severity: AuditSeverity::Critical,
                    remediation: String::new(),
                },
                SysctlCheckItem {
                    key: "fs.protected_hardlinks".to_string(),
                    expected: "1".to_string(),
                    actual: "1".to_string(),
                    passed: true,
                    severity: AuditSeverity::Critical,
                    remediation: String::new(),
                },
                SysctlCheckItem {
                    key: "mount:/tmp".to_string(),
                    expected: "noexec,nosuid,nodev".to_string(),
                    actual: "rw,nosuid,nodev,noexec".to_string(),
                    passed: true,
                    severity: AuditSeverity::Critical,
                    remediation: String::new(),
                },
            ],
            repaired_keys: Vec::new(),
            errors: Vec::new(),
        }
    }
}

/// `/proc/mounts` içeriğinden `/tmp` bağlama noktasının seçeneklerini ayrıştırır.
/// Birden fazla kayıt varsa Linux VFS davranışına uygun olarak son bağlamayı döndürür.
pub fn parse_tmp_mount_options(proc_mounts: &str) -> Option<Vec<String>> {
    let mut matched: Option<Vec<String>> = None;
    for line in proc_mounts.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 4 && cols[1] == "/tmp" {
            let opts = cols[3]
                .split(',')
                .map(|o| o.trim().to_string())
                .filter(|o| !o.is_empty())
                .collect();
            matched = Some(opts);
        }
    }
    matched
}

/// Anlık dosya görüntülerinden çapraz platform `SysctlAuditReport` üretir.
pub fn audit_from_snapshots(
    protected_symlinks: Option<&str>,
    protected_hardlinks: Option<&str>,
    proc_mounts: &str,
) -> SysctlAuditReport {
    let mut checks = Vec::with_capacity(3);

    let sym_actual = protected_symlinks
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("missing")
        .to_string();
    let sym_ok = sym_actual == "1";
    checks.push(SysctlCheckItem {
        key: "fs.protected_symlinks".to_string(),
        expected: "1".to_string(),
        actual: sym_actual,
        passed: sym_ok,
        severity: AuditSeverity::Critical,
        remediation: if sym_ok {
            String::new()
        } else {
            "sysctl -w fs.protected_symlinks=1".to_string()
        },
    });

    let hard_actual = protected_hardlinks
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("missing")
        .to_string();
    let hard_ok = hard_actual == "1";
    checks.push(SysctlCheckItem {
        key: "fs.protected_hardlinks".to_string(),
        expected: "1".to_string(),
        actual: hard_actual,
        passed: hard_ok,
        severity: AuditSeverity::Critical,
        remediation: if hard_ok {
            String::new()
        } else {
            "sysctl -w fs.protected_hardlinks=1".to_string()
        },
    });

    let tmp_opts = parse_tmp_mount_options(proc_mounts);
    let (tmp_actual, tmp_ok, tmp_remediation) = match tmp_opts {
        Some(opts) => {
            let has_noexec = opts.iter().any(|o| o == "noexec");
            let has_nosuid = opts.iter().any(|o| o == "nosuid");
            let has_nodev = opts.iter().any(|o| o == "nodev");
            let ok = has_noexec && has_nosuid && has_nodev;
            let actual = opts.join(",");
            let rem = if ok {
                String::new()
            } else {
                "mount -o remount,noexec,nosuid,nodev /tmp".to_string()
            };
            (actual, ok, rem)
        }
        None => (
            "unmounted (root_fs_fallback)".to_string(),
            false,
            "tmpfs /tmp noktasini noexec,nosuid,nodev ile baglayin".to_string(),
        ),
    };
    checks.push(SysctlCheckItem {
        key: "mount:/tmp".to_string(),
        expected: "noexec,nosuid,nodev".to_string(),
        actual: tmp_actual,
        passed: tmp_ok,
        severity: AuditSeverity::Critical,
        remediation: tmp_remediation,
    });

    let healthy = checks.iter().all(|c| c.passed);
    SysctlAuditReport {
        healthy,
        checks,
        repaired_keys: Vec::new(),
        errors: Vec::new(),
    }
}

/// `/etc/sysctl.d/99-zmax-isolation.conf` kalıcı sertleştirme şablonunu üretir.
pub fn render_sysctl_dropin() -> String {
    "# ZMAX Server kiraci guvenligi sysctl sertlestirmesi\n\
fs.protected_symlinks = 1\n\
fs.protected_hardlinks = 1\n"
        .to_string()
}

/// Linux üzerinde `/proc/sys` ve `/proc/mounts` okuyarak canlı `sysctl` denetimi yapar.
#[cfg(target_os = "linux")]
pub fn audit_linux_host() -> SysctlAuditReport {
    let sym = std::fs::read_to_string("/proc/sys/fs/protected_symlinks").ok();
    let hard = std::fs::read_to_string("/proc/sys/fs/protected_hardlinks").ok();
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    audit_from_snapshots(sym.as_deref(), hard.as_deref(), &mounts)
}

/// Linux üzerinde eksik `fs.protected_*` ve `/tmp` bayraklarını onarır ve güncel denetim raporunu döndürür.
#[cfg(target_os = "linux")]
pub fn repair_linux_host() -> SysctlAuditReport {
    let mut repaired_keys = Vec::new();
    let mut errors = Vec::new();

    let before = audit_linux_host();
    for item in &before.checks {
        if item.passed {
            continue;
        }
        match item.key.as_str() {
            "fs.protected_symlinks" => {
                match std::fs::write("/proc/sys/fs/protected_symlinks", b"1\n") {
                    Ok(_) => repaired_keys.push(item.key.clone()),
                    Err(e) => errors.push(format!("fs.protected_symlinks yazilamadi: {}", e)),
                }
            }
            "fs.protected_hardlinks" => {
                match std::fs::write("/proc/sys/fs/protected_hardlinks", b"1\n") {
                    Ok(_) => repaired_keys.push(item.key.clone()),
                    Err(e) => errors.push(format!("fs.protected_hardlinks yazilamadi: {}", e)),
                }
            }
            "mount:/tmp" => {
                let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
                if parse_tmp_mount_options(&mounts).is_some() {
                    match std::process::Command::new("mount")
                        .args(["-o", "remount,noexec,nosuid,nodev", "/tmp"])
                        .status()
                    {
                        Ok(st) if st.success() => repaired_keys.push(item.key.clone()),
                        Ok(st) => errors.push(format!("/tmp remount basarisiz: {}", st)),
                        Err(e) => errors.push(format!("/tmp remount calistirilamadi: {}", e)),
                    }
                } else {
                    match std::process::Command::new("mount")
                        .args([
                            "-t",
                            "tmpfs",
                            "-o",
                            "noexec,nosuid,nodev,mode=1777",
                            "tmpfs",
                            "/tmp",
                        ])
                        .status()
                    {
                        Ok(st) if st.success() => repaired_keys.push(item.key.clone()),
                        Ok(st) => errors.push(format!("/tmp tmpfs baglama basarisiz: {}", st)),
                        Err(e) => errors.push(format!("/tmp mount calistirilamadi: {}", e)),
                    }
                }
            }
            _ => {}
        }
    }

    if let Err(e) = std::fs::write(
        "/etc/sysctl.d/99-zmax-isolation.conf",
        render_sysctl_dropin(),
    ) {
        errors.push(format!(
            "/etc/sysctl.d/99-zmax-isolation.conf yazilamadi: {}",
            e
        ));
    }

    let mut after = audit_linux_host();
    after.repaired_keys = repaired_keys;
    after.errors = errors;
    after
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_when_all_hardening_controls_are_enabled() {
        let mounts = "\
/dev/sda1 / ext4 rw,relatime 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime 0 0
";
        let report = audit_from_snapshots(Some("1\n"), Some("1\n"), mounts);
        assert!(report.healthy);
        assert_eq!(report.checks.len(), 3);
        assert!(report.checks.iter().all(|c| c.passed));
    }

    #[test]
    fn fails_when_protected_symlinks_disabled_or_tmp_is_exec() {
        let mounts = "\
/dev/sda1 / ext4 rw,relatime 0 0
tmpfs /tmp tmpfs rw,relatime 0 0
";
        let report = audit_from_snapshots(Some("0"), Some("1"), mounts);
        assert!(!report.healthy);
        assert!(!report.checks[0].passed);
        assert!(report.checks[1].passed);
        assert!(!report.checks[2].passed);
        assert!(report.checks[2].remediation.contains("noexec,nosuid,nodev"));
    }

    #[test]
    fn fails_when_tmp_has_no_separate_mount() {
        let mounts = "/dev/sda1 / ext4 rw,relatime 0 0\n";
        let report = audit_from_snapshots(Some("1"), Some("1"), mounts);
        assert!(!report.healthy);
        assert_eq!(report.checks[2].key, "mount:/tmp");
        assert!(!report.checks[2].passed);
    }

    #[test]
    fn renders_persistent_sysctl_dropin() {
        let dropin = render_sysctl_dropin();
        assert!(dropin.contains("fs.protected_symlinks = 1"));
        assert!(dropin.contains("fs.protected_hardlinks = 1"));
    }
}
