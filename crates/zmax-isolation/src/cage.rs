//! CageFS sanal kök, `SandboxConfig` bağlantısı, Landlock LSM kural şeması,
//! Seccomp profil seçici, Bubblewrap (`bwrap`) argüman üreticisi ve CLI ikili beyaz listesi.
//!
//! **Güvenlik Kuralı:** Firejail (`setuid-root`) hiçbir koşulda desteklenmez ve kesinlikle reddedilir.

use crate::tenant_spec::{
    contains_shell_metachar, validate_cli_binary_name, validate_safe_abs_path, TenantSpec,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;
use zmax_config::SandboxConfig;

/// PHP worker süreçleri için `execve` ve ayrıcalık yükseltme kapalı sıkı Seccomp profili.
pub const PHP_WORKER_SECCOMP_PROFILE: &str = "conf/seccomp/zmax_php_worker.cfg";
/// Sistem servisleri için genel Seccomp profili.
pub const SYSTEM_SECCOMP_PROFILE: &str = "conf/seccomp/zmax_seccomp.cfg";

/// Desteklenen sandbox motorları (Firejail yasaktır).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEngine {
    Off,
    Systemd,
    SystemdLandlock,
    Bwrap,
    NsJail,
}

impl SandboxEngine {
    /// Motor adını doğrular ve Firejail kullanım girişimlerini reddeder.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower == "firejail" || lower.contains("firejail") {
            return Err(
                "Firejail setuid-root güvenlik riski nedeniyle desteklenmiyor ve reddedildi"
                    .to_string(),
            );
        }
        match lower.as_str() {
            "off" | "none" => Ok(Self::Off),
            "systemd" => Ok(Self::Systemd),
            "systemd_landlock" | "landlock" => Ok(Self::SystemdLandlock),
            "bwrap" | "bubblewrap" => Ok(Self::Bwrap),
            "nsjail" => Ok(Self::NsJail),
            other => Err(format!("Desteklenmeyen sandbox motoru: '{}'", other)),
        }
    }
}

/// Landlock LSM erişim hakları (Linux Kernel 5.13+ / ABI v1..v4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandlockAccess {
    Execute,
    WriteFile,
    ReadFile,
    ReadDir,
    RemoveDir,
    RemoveFile,
    MakeChar,
    MakeDir,
    MakeReg,
    MakeSock,
    MakeFifo,
    MakeBlock,
    MakeSym,
    Truncate,
    NetBindTcp,
    NetConnectTcp,
}

/// Tekil dosya/dizin yolu için Landlock kuralı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandlockPathRule {
    pub path: PathBuf,
    pub read_only: bool,
    pub access: Vec<LandlockAccess>,
}

/// Ağ çıkışı için Landlock TCP kuralı (ABI v4+).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandlockNetRule {
    pub port: u16,
    pub outbound: bool,
}

/// Kiracı süreçlerine uygulanacak tam Landlock LSM kural kümesi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandlockRuleSet {
    pub abi_version: u32,
    pub tenant_user: String,
    pub fs_rules: Vec<LandlockPathRule>,
    pub net_rules: Vec<LandlockNetRule>,
}

impl LandlockRuleSet {
    /// `TenantSpec` ve `SandboxConfig` birleşiminden kiracı Landlock kural kümesi üretir.
    pub fn build_for_tenant(spec: &TenantSpec, sandbox: &SandboxConfig) -> Result<Self, String> {
        spec.validate()?;
        let _engine = SandboxEngine::parse(&sandbox.engine)?;

        let ro_access = vec![
            LandlockAccess::ReadFile,
            LandlockAccess::ReadDir,
            LandlockAccess::Execute,
        ];
        let rw_access = vec![
            LandlockAccess::ReadFile,
            LandlockAccess::ReadDir,
            LandlockAccess::WriteFile,
            LandlockAccess::MakeReg,
            LandlockAccess::MakeDir,
            LandlockAccess::RemoveFile,
            LandlockAccess::RemoveDir,
            LandlockAccess::Truncate,
        ];

        let mut fs_rules = Vec::new();
        for sys_ro in ["/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/share"] {
            fs_rules.push(LandlockPathRule {
                path: PathBuf::from(sys_ro),
                read_only: true,
                access: ro_access.clone(),
            });
        }

        // Beyaz listedeki CLI ikilileri salt-okunur ve çalıştırılabilir olarak eklenir
        let cli_bins = resolve_cli_allowlist(&spec.limits.cli_allowlist)?;
        for bin in cli_bins {
            for host_path in bin.host_paths {
                fs_rules.push(LandlockPathRule {
                    path: host_path,
                    read_only: true,
                    access: ro_access.clone(),
                });
            }
        }

        // Kiracı ev dizini ve domain kökleri okuma-yazma
        let mut rw_dirs = BTreeSet::new();
        rw_dirs.insert(spec.home_dir.clone());
        for dom in &spec.domains {
            rw_dirs.insert(dom.doc_root.clone());
        }
        for dir in rw_dirs {
            fs_rules.push(LandlockPathRule {
                path: PathBuf::from(dir),
                read_only: false,
                access: rw_access.clone(),
            });
        }

        if !sandbox.read_only_root {
            fs_rules.push(LandlockPathRule {
                path: PathBuf::from("/tmp"),
                read_only: false,
                access: rw_access,
            });
        }

        if let Some(sock) = &spec.limits.redis_isolated_socket {
            let trimmed = sock.trim();
            if !trimmed.is_empty() {
                fs_rules.push(LandlockPathRule {
                    path: PathBuf::from(trimmed),
                    read_only: false,
                    access: vec![
                        LandlockAccess::ReadFile,
                        LandlockAccess::WriteFile,
                        LandlockAccess::MakeSock,
                    ],
                });
            }
        }

        let mut net_rules = Vec::new();
        if !sandbox.network_isolated || !spec.limits.egress_mode.eq_ignore_ascii_case("off") {
            for &port in &spec.limits.allow_outbound_ports {
                if spec.limits.block_smtp_ports && matches!(port, 25 | 465 | 587) {
                    continue;
                }
                net_rules.push(LandlockNetRule {
                    port,
                    outbound: true,
                });
            }
        }

        Ok(Self {
            abi_version: 4,
            tenant_user: spec.tenant_user.clone(),
            fs_rules,
            net_rules,
        })
    }
}

/// Seccomp profil seçimi sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompSelection {
    pub profile_path: PathBuf,
    pub strict_php_worker: bool,
    pub blocks_execve: bool,
}

/// Çalışma zamanı türüne ve `SandboxConfig`'e göre güvenli Seccomp profilini seçer.
pub fn select_seccomp_profile(
    sandbox: &SandboxConfig,
    is_php_worker: bool,
) -> Result<SeccompSelection, String> {
    let _ = SandboxEngine::parse(&sandbox.engine)?;

    let configured = sandbox.seccomp_policy.trim();
    if configured.contains("..") || contains_shell_metachar(configured) {
        return Err(format!(
            "Güvensiz seccomp_policy yolu reddedildi: '{}'",
            sandbox.seccomp_policy
        ));
    }

    if is_php_worker {
        // PHP worker süreçleri her zaman execve-kapalı zmax_php_worker.cfg profilini zorlar
        let selected = if configured.is_empty()
            || configured == SYSTEM_SECCOMP_PROFILE
            || configured.ends_with("zmax_seccomp.cfg")
        {
            PHP_WORKER_SECCOMP_PROFILE.to_string()
        } else {
            configured.to_string()
        };
        return Ok(SeccompSelection {
            profile_path: PathBuf::from(selected),
            strict_php_worker: true,
            blocks_execve: true,
        });
    }

    let selected = if configured.is_empty() {
        SYSTEM_SECCOMP_PROFILE.to_string()
    } else {
        configured.to_string()
    };

    Ok(SeccompSelection {
        profile_path: PathBuf::from(&selected),
        strict_php_worker: selected.ends_with("zmax_php_worker.cfg"),
        blocks_execve: selected.ends_with("zmax_php_worker.cfg"),
    })
}

/// Onaylı CageFS CLI ikili eşlemesi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliBinaryMapping {
    pub name: String,
    pub host_paths: Vec<PathBuf>,
}

/// Desteklenen 7 kurumsal CLI ikilisi (`wp`, `composer`, `git`, `node`, `python`, `ffmpeg`, `imagemagick`).
pub const SUPPORTED_CLI_ALLOWLIST: &[(&str, &[&str])] = &[
    ("wp", &["/usr/local/bin/wp"]),
    ("composer", &["/usr/local/bin/composer"]),
    ("git", &["/usr/bin/git"]),
    ("node", &["/usr/bin/node"]),
    ("python", &["/usr/bin/python3"]),
    ("ffmpeg", &["/usr/bin/ffmpeg"]),
    ("imagemagick", &["/usr/bin/convert", "/usr/bin/magick"]),
];

/// İstenen CLI beyaz listesini onaylı kurumsal ikili tablosuna karşı doğrular ve çözer.
pub fn resolve_cli_allowlist(requested: &[String]) -> Result<Vec<CliBinaryMapping>, String> {
    let mut resolved = Vec::new();
    let mut seen = BTreeSet::new();

    for raw in requested {
        validate_cli_binary_name(raw)?;
        let key = raw.trim().to_ascii_lowercase();
        let normalized = match key.as_str() {
            "wp-cli" => "wp",
            "python3" => "python",
            "convert" | "magick" => "imagemagick",
            other => other,
        };

        let (_, paths) = SUPPORTED_CLI_ALLOWLIST
            .iter()
            .find(|(name, _)| *name == normalized)
            .ok_or_else(|| format!("Beyaz listede olmayan CLI ikilisi reddedildi: '{}'", raw))?;

        if seen.insert(normalized.to_string()) {
            resolved.push(CliBinaryMapping {
                name: normalized.to_string(),
                host_paths: paths.iter().map(PathBuf::from).collect(),
            });
        }
    }

    Ok(resolved)
}

/// Bubblewrap (`bwrap`) tabanlı izole SSH/Cron/App çalıştırıcı argüman üreticisi.
pub struct BubblewrapCommandBuilder;

impl BubblewrapCommandBuilder {
    /// Kiracı kafesi içinde çalıştırılacak komut için güvenli `bwrap` CLI argüman listesini üretir.
    /// Firejail yapılandırmasını veya beyaz liste dışı/metakarakterli komutları kesin olarak reddeder.
    pub fn build_bwrap_args(
        spec: &TenantSpec,
        sandbox: &SandboxConfig,
        command: &[String],
    ) -> Result<Vec<String>, String> {
        spec.validate()?;
        let engine = SandboxEngine::parse(&sandbox.engine)?;
        if engine == SandboxEngine::Off {
            return Err("Sandbox motoru kapalıyken bwrap argümanı üretilemez".to_string());
        }

        if command.is_empty() {
            return Err("Çalıştırılacak komut boş olamaz".to_string());
        }
        let bin = command[0].trim();
        if bin.eq_ignore_ascii_case("firejail") || bin.to_ascii_lowercase().contains("firejail") {
            return Err("Firejail çalıştırılması yasaktır".to_string());
        }
        for arg in command {
            if contains_shell_metachar(arg) || arg.contains("..") {
                return Err(format!(
                    "Komut argümanı güvensiz metakarakter veya '..' içeriyor: '{}'",
                    arg
                ));
            }
        }

        // Komutun kiracı CLI beyaz listesinde yer aldığını doğrula
        let cli_base = std::path::Path::new(bin)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(bin);
        validate_cli_binary_name(cli_base)?;
        let allowlisted = resolve_cli_allowlist(&spec.limits.cli_allowlist)?;
        let target_allowed = allowlisted.iter().any(|item| {
            item.name == cli_base
                || item
                    .host_paths
                    .iter()
                    .any(|p| p.file_name().and_then(|n| n.to_str()) == Some(cli_base))
        });
        if !target_allowed {
            return Err(format!(
                "Komut '{}' kiracının cli_allowlist izninde bulunmuyor",
                cli_base
            ));
        }

        let mut args = vec![
            "--unshare-user".to_string(),
            "--unshare-pid".to_string(),
            "--unshare-ipc".to_string(),
            "--unshare-uts".to_string(),
            "--unshare-cgroup".to_string(),
            "--die-with-parent".to_string(),
            "--new-session".to_string(),
        ];

        if sandbox.network_isolated {
            args.push("--unshare-net".to_string());
        }

        if sandbox.read_only_root {
            for ro_dir in ["/usr", "/lib", "/lib64", "/bin"] {
                args.push("--ro-bind".to_string());
                args.push(ro_dir.to_string());
                args.push(ro_dir.to_string());
            }
        }

        // İzole /tmp, /proc ve /dev
        args.extend([
            "--dir".to_string(),
            "/tmp".to_string(),
            "--tmpfs".to_string(),
            "/tmp".to_string(),
            "--proc".to_string(),
            "/proc".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
        ]);

        // Kiracı ev dizini ve doc_root bağlamaları
        let mut bind_dirs = BTreeSet::new();
        validate_safe_abs_path("home_dir", &spec.home_dir)?;
        bind_dirs.insert(spec.home_dir.clone());
        for dom in &spec.domains {
            validate_safe_abs_path("doc_root", &dom.doc_root)?;
            bind_dirs.insert(dom.doc_root.clone());
        }
        for dir in bind_dirs {
            args.push("--bind".to_string());
            args.push(dir.clone());
            args.push(dir);
        }

        // Onaylı CLI ikililerini salt-okunur bağla
        for mapping in allowlisted {
            for host_path in mapping.host_paths {
                let p = host_path.to_string_lossy().to_string();
                args.push("--ro-bind-try".to_string());
                args.push(p.clone());
                args.push(p);
            }
        }

        args.extend([
            "--chdir".to_string(),
            spec.home_dir.clone(),
            "--clearenv".to_string(),
            "--setenv".to_string(),
            "HOME".to_string(),
            spec.home_dir.clone(),
            "--setenv".to_string(),
            "PATH".to_string(),
            "/usr/local/bin:/usr/bin:/bin".to_string(),
            "--".to_string(),
        ]);
        args.extend(command.iter().cloned());

        Ok(args)
    }
}

/// `bwrap` kafesi içinde komut yürütme sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CageExecResult {
    pub binary: String,
    pub args: Vec<String>,
    pub executed: bool,
    pub dry_run: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub message: String,
}

/// Komutu doğrulanmış Bubblewrap (`bwrap`) kafesi içinde `shell=false` ile yürütür.
/// `dry_run=true` veya Linux dışı platformlarda güvenli olarak yalnızca doğrulanmış argüman planını döner.
pub fn execute_in_cage(
    spec: &TenantSpec,
    sandbox: &SandboxConfig,
    command: &[String],
    dry_run: bool,
) -> Result<CageExecResult, String> {
    let args = BubblewrapCommandBuilder::build_bwrap_args(spec, sandbox, command)?;
    if dry_run {
        return Ok(CageExecResult {
            binary: "bwrap".to_string(),
            args,
            executed: false,
            dry_run: true,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            message: "dry-run: doğrulanmış bwrap kafes komutu planlandı".to_string(),
        });
    }

    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("bwrap")
            .args(&args)
            .output()
            .map_err(|e| format!("bwrap yürütülemedi (bubblewrap kurulu mu?): {}", e))?;
        return Ok(CageExecResult {
            binary: "bwrap".to_string(),
            args,
            executed: true,
            dry_run: false,
            exit_code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            message: if out.status.success() {
                "Komut bwrap kafesinde başarıyla yürütüldü".to_string()
            } else {
                format!("Komut bwrap kafesinde hata koduyla sonlandı: {:?}", out.status.code())
            },
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(CageExecResult {
            binary: "bwrap".to_string(),
            args,
            executed: false,
            dry_run: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            message: "Linux dışı platform: bwrap yalnız Linux çekirdeğinde çalıştırılır".to_string(),
        })
    }
}

/// Kiracı dosya sistemi DAC izin kilitleme sonucu (`0710 rwx--x---`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantFsLockResult {
    pub home_dir: String,
    pub mode_octal: String,
    pub uid: u32,
    pub gid: u32,
    pub applied: bool,
    pub dry_run: bool,
    pub message: String,
}

/// Kiracı ev dizinini `0710` (`rwx--x---`) ve `uid:gid` sahipliğiyle kilitler;
/// diğer 499 kiracı kullanıcısının dizin içeriğini listelemesini ve okumasını DAC düzeyinde engeller.
pub fn enforce_tenant_home_permissions(
    home_dir: &str,
    uid: u32,
    gid: u32,
    dry_run: bool,
) -> Result<TenantFsLockResult, String> {
    validate_safe_abs_path("home_dir", home_dir)?;
    if uid == 0 || gid == 0 {
        return Err("Kiracı ev dizini root (uid/gid=0) olarak kilitlenemez".to_string());
    }
    if dry_run {
        return Ok(TenantFsLockResult {
            home_dir: home_dir.to_string(),
            mode_octal: "0710".to_string(),
            uid,
            gid,
            applied: false,
            dry_run: true,
            message: format!("dry-run: {} -> {}:{} (0710) planlandı", home_dir, uid, gid),
        });
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = std::path::Path::new(home_dir);
        if !path.exists() {
            return Err(format!("Kiracı ev dizini bulunamadı: {}", home_dir));
        }
        let owner = format!("{}:{}", uid, gid);
        let st = std::process::Command::new("chown")
            .args([owner.as_str(), home_dir])
            .status()
            .map_err(|e| format!("chown çalıştırılamadı: {}", e))?;
        if !st.success() {
            return Err(format!("chown {} {} başarısız: {}", owner, home_dir, st));
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o710))
            .map_err(|e| format!("chmod 0710 {} başarısız: {}", home_dir, e))?;
        return Ok(TenantFsLockResult {
            home_dir: home_dir.to_string(),
            mode_octal: "0710".to_string(),
            uid,
            gid,
            applied: true,
            dry_run: false,
            message: format!("{} -> {}:{} (0710) olarak kilitlendi", home_dir, uid, gid),
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(TenantFsLockResult {
            home_dir: home_dir.to_string(),
            mode_octal: "0710".to_string(),
            uid,
            gid,
            applied: false,
            dry_run: false,
            message: "Linux dışı platform: POSIX 0710 DAC kilidi uygulanmadı".to_string(),
        })
    }
}

/// Kiracı ev dizinini `0710` (`rwx--x---`) ile kilitler; grup sahipliğini web sunucusunun
/// traversal yapabilmesi için `nobody` (AlmaLinux/RHEL) veya `nogroup` (Debian/Ubuntu)
/// grubuna atar. Böylece ZMax HTTP 200 sunabilirken diğer tüm kiracılar (`other=---`)
/// dizine ne girebilir ne de dosya adını bilse bile okuyabilir.
pub fn enforce_tenant_home_permissions_for_web(
    home_dir: &str,
    uid: u32,
    gid: u32,
    dry_run: bool,
) -> Result<TenantFsLockResult, String> {
    validate_safe_abs_path("home_dir", home_dir)?;
    if uid == 0 || gid == 0 {
        return Err("Kiracı ev dizini root (uid/gid=0) olarak kilitlenemez".to_string());
    }
    if dry_run {
        return Ok(TenantFsLockResult {
            home_dir: home_dir.to_string(),
            mode_octal: "0710".to_string(),
            uid,
            gid,
            applied: false,
            dry_run: true,
            message: format!("dry-run: {} -> {}:webgroup (0710) planlandı", home_dir, uid),
        });
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = std::path::Path::new(home_dir);
        if !path.exists() {
            return Err(format!("Kiracı ev dizini bulunamadı: {}", home_dir));
        }
        let web_group = detect_web_traversal_group().unwrap_or_else(|| gid.to_string());
        let owner = format!("{}:{}", uid, web_group);
        let st = std::process::Command::new("chown")
            .args([owner.as_str(), home_dir])
            .status()
            .map_err(|e| format!("chown çalıştırılamadı: {}", e))?;
        if !st.success() {
            return Err(format!("chown {} {} başarısız: {}", owner, home_dir, st));
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o710))
            .map_err(|e| format!("chmod 0710 {} başarısız: {}", home_dir, e))?;
        return Ok(TenantFsLockResult {
            home_dir: home_dir.to_string(),
            mode_octal: "0710".to_string(),
            uid,
            gid,
            applied: true,
            dry_run: false,
            message: format!("{} -> {} (0710) web-uyumlu kilitlendi", home_dir, owner),
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(TenantFsLockResult {
            home_dir: home_dir.to_string(),
            mode_octal: "0710".to_string(),
            uid,
            gid,
            applied: false,
            dry_run: false,
            message: "Linux dışı platform: POSIX 0710 web kilidi uygulanmadı".to_string(),
        })
    }
}

#[cfg(target_os = "linux")]
fn detect_web_traversal_group() -> Option<String> {
    for candidate in ["nobody", "nogroup", "zmaxadm"] {
        if let Ok(st) = std::process::Command::new("getent")
            .args(["group", candidate])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        {
            if st.success() {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant_spec::{PanelType, TenantDomainSpec, TenantLimitsSpec};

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
                aliases: vec![],
            }],
            limits: TenantLimitsSpec {
                cli_allowlist: vec![
                    "wp".to_string(),
                    "composer".to_string(),
                    "git".to_string(),
                    "node".to_string(),
                    "python".to_string(),
                    "ffmpeg".to_string(),
                    "imagemagick".to_string(),
                ],
                allow_outbound_ports: vec![80, 443, 25],
                block_smtp_ports: true,
                ..TenantLimitsSpec::standard()
            },
            db_users: vec![],
        }
    }

    #[test]
    fn rejects_firejail_in_engine_and_bwrap_builder() {
        let err = SandboxEngine::parse("firejail").unwrap_err();
        assert!(err.to_lowercase().contains("firejail"));
        assert!(SandboxEngine::parse("/usr/bin/Firejail").is_err());

        let spec = sample_spec();
        let mut sandbox = SandboxConfig::default();
        sandbox.enabled = true;
        sandbox.engine = "firejail".to_string();
        assert!(
            BubblewrapCommandBuilder::build_bwrap_args(&spec, &sandbox, &["wp".to_string()])
                .is_err()
        );
    }

    #[test]
    fn builds_landlock_rules_and_excludes_blocked_smtp_ports() {
        let spec = sample_spec();
        let mut sandbox = SandboxConfig::default();
        sandbox.enabled = true;
        sandbox.engine = "systemd_landlock".to_string();

        let rules = LandlockRuleSet::build_for_tenant(&spec, &sandbox).unwrap();
        assert_eq!(rules.tenant_user, "web101");
        assert!(rules.fs_rules.iter().any(|r| r.path
            == PathBuf::from("/var/www/vhosts/example.com/httpdocs")
            && !r.read_only));
        assert!(rules
            .fs_rules
            .iter()
            .any(|r| r.path == PathBuf::from("/usr/local/bin/wp") && r.read_only));
        assert!(rules.net_rules.iter().any(|n| n.port == 443));
        assert!(!rules.net_rules.iter().any(|n| n.port == 25));
    }

    #[test]
    fn selects_strict_seccomp_profile_for_php_workers() {
        let sandbox = SandboxConfig::default();
        let php_sel = select_seccomp_profile(&sandbox, true).unwrap();
        assert_eq!(
            php_sel.profile_path,
            PathBuf::from("conf/seccomp/zmax_php_worker.cfg")
        );
        assert!(php_sel.strict_php_worker);
        assert!(php_sel.blocks_execve);

        let sys_sel = select_seccomp_profile(&sandbox, false).unwrap();
        assert_eq!(
            sys_sel.profile_path,
            PathBuf::from("conf/seccomp/zmax_seccomp.cfg")
        );
        assert!(!sys_sel.blocks_execve);
    }

    #[test]
    fn builds_bwrap_args_and_enforces_cli_allowlist() {
        let spec = sample_spec();
        let mut sandbox = SandboxConfig::default();
        sandbox.enabled = true;
        sandbox.engine = "bwrap".to_string();

        let args = BubblewrapCommandBuilder::build_bwrap_args(
            &spec,
            &sandbox,
            &["wp".to_string(), "cache".to_string(), "flush".to_string()],
        )
        .unwrap();

        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"--die-with-parent".to_string()));
        assert!(args.contains(&"--clearenv".to_string()));
        assert!(args.contains(&"/var/www/vhosts/example.com/httpdocs".to_string()));
        assert_eq!(&args[args.len() - 4..], &["--", "wp", "cache", "flush"]);

        // Beyaz liste dışı komut reddedilmeli
        assert!(
            BubblewrapCommandBuilder::build_bwrap_args(&spec, &sandbox, &["nc".to_string()],)
                .is_err()
        );

        // Kabuk metakarakteri reddedilmeli
        assert!(BubblewrapCommandBuilder::build_bwrap_args(
            &spec,
            &sandbox,
            &["wp".to_string(), ";id".to_string()],
        )
        .is_err());
    }

    #[test]
    fn rejects_unknown_cli_binaries() {
        assert!(resolve_cli_allowlist(&["wp".to_string(), "composer".to_string()]).is_ok());
        assert!(resolve_cli_allowlist(&["bash".to_string()]).is_err());
        assert!(resolve_cli_allowlist(&["nmap".to_string()]).is_err());
    }

    #[test]
    fn executes_in_cage_dry_run_and_locks_tenant_home_permissions() {
        let spec = sample_spec();
        let mut sandbox = SandboxConfig::default();
        sandbox.enabled = true;
        sandbox.engine = "bwrap".to_string();

        let res = execute_in_cage(&spec, &sandbox, &["wp".to_string(), "--info".to_string()], true)
            .unwrap();
        assert_eq!(res.binary, "bwrap");
        assert!(res.dry_run);
        assert!(!res.executed);
        assert!(res.args.contains(&"--unshare-pid".to_string()));

        let lock = enforce_tenant_home_permissions("/var/www/vhosts/example.com", 1001, 1001, true)
            .unwrap();
        assert_eq!(lock.mode_octal, "0710");
        assert!(lock.dry_run);

        // root UID/GID reddedilmeli
        assert!(enforce_tenant_home_permissions("/var/www/vhosts/example.com", 0, 1001, true).is_err());
    }
}
