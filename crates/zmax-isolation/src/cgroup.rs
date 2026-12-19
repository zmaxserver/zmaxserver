//! Linux cgroups v2 kaynak limit şeması, systemd slice özellik üreticisi ve `/sys/fs/cgroup` okuyucusu.

use crate::tenant_spec::{validate_linux_username, TenantLimitsSpec};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::path::Path;

/// `cpu.max` için standart cgroups v2 periyodu (100 ms = 100_000 µs).
pub const CGROUP_CPU_PERIOD_USEC: u64 = 100_000;

/// Kiracının cgroups v2 donanım bariyeri sınırları.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupV2Limits {
    pub cpu_quota_percent: u32,
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub io_weight: u32,
    pub io_read_bps: u64,
    pub io_write_bps: u64,
    pub iops_max: u64,
    pub pids_max: u32,
}

impl From<&TenantLimitsSpec> for CgroupV2Limits {
    fn from(spec: &TenantLimitsSpec) -> Self {
        Self {
            cpu_quota_percent: spec.cpu_quota_percent,
            memory_high_bytes: spec.mem_high_mb.saturating_mul(1024 * 1024),
            memory_max_bytes: spec.mem_max_mb.saturating_mul(1024 * 1024),
            memory_swap_max_bytes: spec.mem_swap_max_mb.saturating_mul(1024 * 1024),
            io_weight: 100,
            io_read_bps: spec.io_read_bps,
            io_write_bps: spec.io_write_bps,
            iops_max: spec.iops_max,
            pids_max: spec.nproc_max,
        }
    }
}

impl CgroupV2Limits {
    /// `cpu.max` dosya biçimini üretir (`"<quota_usec> 100000"`).
    pub fn to_cpu_max_value(&self) -> String {
        if self.cpu_quota_percent == 0 {
            return format!("max {}", CGROUP_CPU_PERIOD_USEC);
        }
        let quota_usec =
            (self.cpu_quota_percent as u64).saturating_mul(CGROUP_CPU_PERIOD_USEC) / 100;
        format!("{} {}", quota_usec.max(1000), CGROUP_CPU_PERIOD_USEC)
    }

    /// `systemd` `[Slice]` birimi için anahtar-değer özellik listesi üretir.
    pub fn to_systemd_properties(&self, block_device: Option<&str>) -> Vec<(String, String)> {
        let mut props = vec![
            ("CPUAccounting".to_string(), "yes".to_string()),
            (
                "CPUQuota".to_string(),
                format!("{}%", self.cpu_quota_percent),
            ),
            ("MemoryAccounting".to_string(), "yes".to_string()),
            ("MemoryHigh".to_string(), self.memory_high_bytes.to_string()),
            ("MemoryMax".to_string(), self.memory_max_bytes.to_string()),
            (
                "MemorySwapMax".to_string(),
                self.memory_swap_max_bytes.to_string(),
            ),
            ("IOAccounting".to_string(), "yes".to_string()),
            (
                "IOWeight".to_string(),
                self.io_weight.clamp(1, 10_000).to_string(),
            ),
            ("TasksAccounting".to_string(), "yes".to_string()),
            ("TasksMax".to_string(), self.pids_max.to_string()),
        ];

        if let Some(dev) = block_device.map(str::trim).filter(|d| !d.is_empty()) {
            if self.io_read_bps > 0 {
                props.push((
                    "IOReadBandwidthMax".to_string(),
                    format!("{} {}", dev, self.io_read_bps),
                ));
            }
            if self.io_write_bps > 0 {
                props.push((
                    "IOWriteBandwidthMax".to_string(),
                    format!("{} {}", dev, self.io_write_bps),
                ));
            }
            if self.iops_max > 0 {
                props.push((
                    "IOReadIOPSMax".to_string(),
                    format!("{} {}", dev, self.iops_max),
                ));
                props.push((
                    "IOWriteIOPSMax".to_string(),
                    format!("{} {}", dev, self.iops_max),
                ));
            }
        }

        props
    }
}

/// `/sys/fs/cgroup/.../cpu.stat` çıktısı.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuStat {
    pub usage_usec: u64,
    pub user_usec: u64,
    pub system_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

/// `/sys/fs/cgroup/.../memory.events` çıktısı.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryEvents {
    pub low: u64,
    pub high: u64,
    pub max: u64,
    pub oom: u64,
    pub oom_kill: u64,
    pub oom_group_kill: u64,
}

/// Tek bir blok aygıtı için `/sys/fs/cgroup/.../io.stat` satırı.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoDeviceStat {
    pub device: String,
    pub rbytes: u64,
    pub wbytes: u64,
    pub rios: u64,
    pub wios: u64,
    pub dbytes: u64,
    pub dios: u64,
}

/// Tüm aygıtlar için birleştirilmiş `io.stat` özeti.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoStat {
    pub devices: Vec<IoDeviceStat>,
}

impl IoStat {
    pub fn total_rbytes(&self) -> u64 {
        self.devices.iter().map(|d| d.rbytes).sum()
    }

    pub fn total_wbytes(&self) -> u64 {
        self.devices.iter().map(|d| d.wbytes).sum()
    }

    pub fn total_rios(&self) -> u64 {
        self.devices.iter().map(|d| d.rios).sum()
    }

    pub fn total_wios(&self) -> u64 {
        self.devices.iter().map(|d| d.wios).sum()
    }
}

/// Tekil kiracının anlık cgroups v2 telemetri özeti.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupTenantStats {
    pub cpu: CpuStat,
    pub memory_current_bytes: u64,
    pub memory_events: MemoryEvents,
    pub io: IoStat,
    pub pids_current: u64,
}

/// Kiracı slice cgroup dizin yolunu döndürür.
pub fn tenant_slice_cgroup_path(tenant_user: &str) -> Result<PathBuf, String> {
    validate_linux_username(tenant_user)?;
    let slice_name = format!("zmax-tenant-{}.slice", tenant_user);
    // systemd tireli slice isimlerini hiyerarşik alt dizinlere açar
    let nested = PathBuf::from("/sys/fs/cgroup/zmax.slice/zmax-tenant.slice").join(&slice_name);
    #[cfg(target_os = "linux")]
    {
        if nested.exists() {
            return Ok(nested);
        }
        let flat = PathBuf::from("/sys/fs/cgroup").join(&slice_name);
        if flat.exists() {
            return Ok(flat);
        }
    }
    Ok(nested)
}

/// `cpu.stat` dosya metnini ayrıştırır.
pub fn parse_cpu_stat(content: &str) -> Result<CpuStat, String> {
    let mut stat = CpuStat::default();
    let mut found_any = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let key = parts
            .next()
            .ok_or_else(|| format!("Geçersiz cpu.stat satırı: '{}'", trimmed))?;
        let val_str = parts
            .next()
            .ok_or_else(|| format!("Eksik cpu.stat değeri: '{}'", trimmed))?;
        let val: u64 = val_str
            .parse()
            .map_err(|e| format!("cpu.stat '{}' sayıya çevrilemedi: {}", val_str, e))?;
        found_any = true;

        match key {
            "usage_usec" => stat.usage_usec = val,
            "user_usec" => stat.user_usec = val,
            "system_usec" => stat.system_usec = val,
            "nr_periods" => stat.nr_periods = val,
            "nr_throttled" => stat.nr_throttled = val,
            "throttled_usec" => stat.throttled_usec = val,
            _ => {}
        }
    }

    if !found_any {
        return Err("cpu.stat içeriği boş".to_string());
    }
    Ok(stat)
}

/// `memory.events` dosya metnini ayrıştırır.
pub fn parse_memory_events(content: &str) -> Result<MemoryEvents, String> {
    let mut events = MemoryEvents::default();
    let mut found_any = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let key = parts
            .next()
            .ok_or_else(|| format!("Geçersiz memory.events satırı: '{}'", trimmed))?;
        let val_str = parts
            .next()
            .ok_or_else(|| format!("Eksik memory.events değeri: '{}'", trimmed))?;
        let val: u64 = val_str
            .parse()
            .map_err(|e| format!("memory.events '{}' sayıya çevrilemedi: {}", val_str, e))?;
        found_any = true;

        match key {
            "low" => events.low = val,
            "high" => events.high = val,
            "max" => events.max = val,
            "oom" => events.oom = val,
            "oom_kill" => events.oom_kill = val,
            "oom_group_kill" => events.oom_group_kill = val,
            _ => {}
        }
    }

    if !found_any {
        return Err("memory.events içeriği boş".to_string());
    }
    Ok(events)
}

/// `memory.current` veya `pids.current` gibi tek satırlık tamsayı dosyalarını ayrıştırır.
pub fn parse_single_u64(content: &str, field_name: &str) -> Result<u64, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(format!("{} içeriği boş", field_name));
    }
    if trimmed == "max" {
        return Ok(u64::MAX);
    }
    trimmed
        .parse::<u64>()
        .map_err(|e| format!("{} '{}' sayıya çevrilemedi: {}", field_name, trimmed, e))
}

/// `io.stat` dosya metnini ayrıştırır (boş olabilir; disk G/Ç yoksa kernel boş dosya döndürür).
pub fn parse_io_stat(content: &str) -> Result<IoStat, String> {
    let mut devices = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let device = parts
            .next()
            .ok_or_else(|| format!("io.stat aygıt kimliği eksik: '{}'", trimmed))?
            .to_string();

        let mut dev_stat = IoDeviceStat {
            device,
            ..Default::default()
        };

        for kv in parts {
            let (k, v) = kv
                .split_once('=')
                .ok_or_else(|| format!("Geçersiz io.stat anahtar=değer çifti: '{}'", kv))?;
            let num: u64 = v
                .parse()
                .map_err(|e| format!("io.stat '{}' sayıya çevrilemedi: {}", kv, e))?;
            match k {
                "rbytes" => dev_stat.rbytes = num,
                "wbytes" => dev_stat.wbytes = num,
                "rios" => dev_stat.rios = num,
                "wios" => dev_stat.wios = num,
                "dbytes" => dev_stat.dbytes = num,
                "dios" => dev_stat.dios = num,
                _ => {}
            }
        }
        devices.push(dev_stat);
    }

    Ok(IoStat { devices })
}

/// Metin içeriklerinden tam `CgroupTenantStats` oluşturur (Windows & mock test uyumlu).
pub fn parse_cgroup_stats_from_texts(
    cpu_stat_text: &str,
    memory_current_text: &str,
    memory_events_text: &str,
    io_stat_text: &str,
    pids_current_text: &str,
) -> Result<CgroupTenantStats, String> {
    Ok(CgroupTenantStats {
        cpu: parse_cpu_stat(cpu_stat_text)?,
        memory_current_bytes: parse_single_u64(memory_current_text, "memory.current")?,
        memory_events: parse_memory_events(memory_events_text)?,
        io: parse_io_stat(io_stat_text)?,
        pids_current: parse_single_u64(pids_current_text, "pids.current")?,
    })
}

/// Linux üzerindeki gerçek `/sys/fs/cgroup/...` dizininden kiracı istatistiklerini okur.
#[cfg(target_os = "linux")]
pub fn read_cgroup_stats_from_dir(cgroup_dir: &std::path::Path) -> Result<CgroupTenantStats, String> {
    let read_file = |name: &str| -> Result<String, String> {
        let p = cgroup_dir.join(name);
        std::fs::read_to_string(&p).map_err(|e| format!("{} okunamadı: {}", p.display(), e))
    };

    let cpu_text = read_file("cpu.stat")?;
    let mem_cur_text = read_file("memory.current")?;
    let mem_ev_text = read_file("memory.events")?;
    let io_text = std::fs::read_to_string(cgroup_dir.join("io.stat")).unwrap_or_default();
    let pids_text = read_file("pids.current")?;

    parse_cgroup_stats_from_texts(&cpu_text, &mem_cur_text, &mem_ev_text, &io_text, &pids_text)
}

/// Kiracı cgroup (v1/v2) + PAM limits.d uygulama raporu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupApplyReport {
    pub tenant_user: String,
    pub cgroup_version: String,
    pub created_paths: Vec<String>,
    pub pam_limits_path: Option<String>,
    pub applied: bool,
    pub message: String,
}

/// PAM `/etc/security/limits.d/99-zmax-<user>.conf` içeriğini üretir (`nproc`, `nofile`, `as`).
pub fn render_pam_limits_conf(tenant_user: &str, limits: &TenantLimitsSpec) -> Result<String, String> {
    validate_linux_username(tenant_user)?;
    let nproc = limits.nproc_max.clamp(8, 4096);
    let nofile = (limits.entry_processes.saturating_mul(64)).clamp(1024, 65536);
    let mem_kb = (limits.mem_max_mb as u64).saturating_mul(1024);
    Ok(format!(
        "# ZMAX Server kiraci surec/bellek sinirlari — elle duzenlemeyin\n\
{u} soft nproc {nproc}\n\
{u} hard nproc {nproc}\n\
{u} soft nofile {nofile}\n\
{u} hard nofile {nofile}\n\
{u} soft as {mem_kb}\n\
{u} hard as {mem_kb}\n",
        u = tenant_user,
        nproc = nproc,
        nofile = nofile,
        mem_kb = mem_kb
    ))
}

/// Linux üzerinde cgroup v2 varsa slice dizinini, cgroup v1 (AlmaLinux 8 / Kernel 4.18 vb.)
/// varsa `/sys/fs/cgroup/{pids,memory,cpu}/zmax-tenant-<user>/` hiyerarşilerini ve
/// `/etc/security/limits.d/99-zmax-<user>.conf` dosyasını gerçek çekirdeğe uygular.
pub fn apply_cgroup_and_pam_limits(
    tenant_user: &str,
    limits: &TenantLimitsSpec,
    dry_run: bool,
) -> Result<CgroupApplyReport, String> {
    validate_linux_username(tenant_user)?;
    let pam_content = render_pam_limits_conf(tenant_user, limits)?;
    let pam_path = format!("/etc/security/limits.d/99-zmax-{}.conf", tenant_user);
    if dry_run {
        return Ok(CgroupApplyReport {
            tenant_user: tenant_user.to_string(),
            cgroup_version: "dry_run".to_string(),
            created_paths: Vec::new(),
            pam_limits_path: Some(pam_path),
            applied: false,
            message: "dry-run: cgroup v1/v2 ve limits.d planlandı".to_string(),
        });
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let cg = CgroupV2Limits::from(limits);
        let mut created = Vec::new();
        let is_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let cg_ver = if is_v2 { "v2" } else { "v1" };

        if is_v2 {
            let dir = PathBuf::from(format!("/sys/fs/cgroup/zmax-tenant-{}.slice", tenant_user));
            if std::fs::create_dir_all(&dir).is_ok() {
                let _ = std::fs::write(dir.join("pids.max"), format!("{}\n", cg.pids_max));
                let _ = std::fs::write(
                    dir.join("memory.max"),
                    format!("{}\n", cg.memory_max_bytes),
                );
                let _ = std::fs::write(dir.join("cpu.max"), format!("{}\n", cg.to_cpu_max_value()));
                created.push(dir.to_string_lossy().to_string());
            }
        } else {
            let group_name = format!("zmax-tenant-{}", tenant_user);
            let pids_dir = PathBuf::from("/sys/fs/cgroup/pids").join(&group_name);
            if Path::new("/sys/fs/cgroup/pids").exists() && std::fs::create_dir_all(&pids_dir).is_ok() {
                let _ = std::fs::write(pids_dir.join("pids.max"), format!("{}\n", cg.pids_max));
                created.push(pids_dir.to_string_lossy().to_string());
            }
            let mem_dir = PathBuf::from("/sys/fs/cgroup/memory").join(&group_name);
            if Path::new("/sys/fs/cgroup/memory").exists() && std::fs::create_dir_all(&mem_dir).is_ok() {
                let _ = std::fs::write(
                    mem_dir.join("memory.limit_in_bytes"),
                    format!("{}\n", cg.memory_max_bytes),
                );
                // cgroup v1 swap taşmasını önle (OOM kiracı içinde kalsın, host swap'ı tüketmesin)
                let _ = std::fs::write(
                    mem_dir.join("memory.memsw.limit_in_bytes"),
                    format!("{}\n", cg.memory_max_bytes),
                );
                let _ = std::fs::write(mem_dir.join("memory.swappiness"), "0\n");
                created.push(mem_dir.to_string_lossy().to_string());
            }
            let slice_mem_dir = PathBuf::from("/sys/fs/cgroup/memory/zmax.slice/zmax-tenant.slice")
                .join(format!("{}.slice", group_name));
            if slice_mem_dir.exists() {
                let _ = std::fs::write(
                    slice_mem_dir.join("memory.memsw.limit_in_bytes"),
                    format!("{}\n", cg.memory_max_bytes),
                );
                let _ = std::fs::write(slice_mem_dir.join("memory.swappiness"), "0\n");
            }
            let cpu_dir = PathBuf::from("/sys/fs/cgroup/cpu").join(&group_name);
            if Path::new("/sys/fs/cgroup/cpu").exists() && std::fs::create_dir_all(&cpu_dir).is_ok() {
                let _ = std::fs::write(cpu_dir.join("cpu.cfs_period_us"), "100000\n");
                let quota_us = (cg.cpu_quota_percent as u64).saturating_mul(1000);
                let _ = std::fs::write(cpu_dir.join("cpu.cfs_quota_us"), format!("{}\n", quota_us));
                created.push(cpu_dir.to_string_lossy().to_string());
            }
        }

        // PAM limits.d -> su / ssh / cron / php-fpm tum sureclerde nproc/nofile/as uygular
        if let Some(parent) = Path::new(&pam_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&pam_path, &pam_content)
            .map_err(|e| format!("{} yazılamadı: {}", pam_path, e))?;
        let _ = std::fs::set_permissions(&pam_path, std::fs::Permissions::from_mode(0o644));

        return Ok(CgroupApplyReport {
            tenant_user: tenant_user.to_string(),
            cgroup_version: cg_ver.to_string(),
            created_paths: created,
            pam_limits_path: Some(pam_path),
            applied: true,
            message: format!("cgroup {} ve PAM limits.d kiracı sınırları uygulandı", cg_ver),
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = pam_content;
        Ok(CgroupApplyReport {
            tenant_user: tenant_user.to_string(),
            cgroup_version: "non_linux".to_string(),
            created_paths: Vec::new(),
            pam_limits_path: Some(pam_path),
            applied: false,
            message: "Linux dışı platform: cgroup ve limits.d uygulanmadı".to_string(),
        })
    }
}

/// Kiracı kaldırıldığında cgroup v1/v2 dizinlerini ve PAM limits.d dosyasını temizler.
pub fn remove_cgroup_and_pam_limits(tenant_user: &str) -> Result<(), String> {
    validate_linux_username(tenant_user)?;
    #[cfg(target_os = "linux")]
    {
        let pam_path = format!("/etc/security/limits.d/99-zmax-{}.conf", tenant_user);
        let _ = std::fs::remove_file(&pam_path);
        let group_name = format!("zmax-tenant-{}", tenant_user);
        for ctrl in ["pids", "memory", "cpu"] {
            let d = PathBuf::from("/sys/fs/cgroup").join(ctrl).join(&group_name);
            if d.exists() {
                let _ = std::fs::remove_dir(&d);
            }
        }
        let v2_dir = PathBuf::from(format!("/sys/fs/cgroup/zmax-tenant-{}.slice", tenant_user));
        if v2_dir.exists() {
            let _ = std::fs::remove_dir(&v2_dir);
        }
    }
    Ok(())
}

/// Çalışan Linux çekirdeğinden (cgroup v1 veya v2) kiracının anlık sayaç özeti.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveCgroupCounters {
    pub cgroup_version: String,
    pub pids_current: Option<u64>,
    pub pids_max: Option<u64>,
    pub memory_usage_bytes: Option<u64>,
    pub memory_limit_bytes: Option<u64>,
    pub cpu_usage_usec: Option<u64>,
}

/// Linux cgroup v1 (`/sys/fs/cgroup/{pids,memory,cpu}/zmax-tenant-<user>/`) veya v2
/// (`/sys/fs/cgroup/zmax-tenant-<user>.slice/`) dizinlerinden gerçek çekirdek sayaçlarını okur.
pub fn read_live_tenant_counters(tenant_user: &str) -> Result<LiveCgroupCounters, String> {
    validate_linux_username(tenant_user)?;
    #[cfg(target_os = "linux")]
    {
        let read_u64 = |p: PathBuf| -> Option<u64> {
            std::fs::read_to_string(p).ok().and_then(|s| s.trim().parse::<u64>().ok())
        };
        if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
            let d = PathBuf::from(format!("/sys/fs/cgroup/zmax-tenant-{}.slice", tenant_user));
            let cpu_usec = std::fs::read_to_string(d.join("cpu.stat"))
                .ok()
                .and_then(|s| parse_cpu_stat(&s).ok())
                .map(|c| c.usage_usec);
            return Ok(LiveCgroupCounters {
                cgroup_version: "v2".to_string(),
                pids_current: read_u64(d.join("pids.current")),
                pids_max: read_u64(d.join("pids.max")),
                memory_usage_bytes: read_u64(d.join("memory.current")),
                memory_limit_bytes: read_u64(d.join("memory.max")),
                cpu_usage_usec: cpu_usec,
            });
        } else {
            let g = format!("zmax-tenant-{}", tenant_user);
            let cpu_ns = read_u64(
                PathBuf::from("/sys/fs/cgroup/cpuacct")
                    .join(&g)
                    .join("cpuacct.usage"),
            );
            return Ok(LiveCgroupCounters {
                cgroup_version: "v1".to_string(),
                pids_current: read_u64(PathBuf::from("/sys/fs/cgroup/pids").join(&g).join("pids.current")),
                pids_max: read_u64(PathBuf::from("/sys/fs/cgroup/pids").join(&g).join("pids.max")),
                memory_usage_bytes: read_u64(
                    PathBuf::from("/sys/fs/cgroup/memory")
                        .join(&g)
                        .join("memory.usage_in_bytes"),
                ),
                memory_limit_bytes: read_u64(
                    PathBuf::from("/sys/fs/cgroup/memory")
                        .join(&g)
                        .join("memory.limit_in_bytes"),
                ),
                cpu_usage_usec: cpu_ns.map(|ns| ns / 1000),
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(LiveCgroupCounters {
            cgroup_version: "non_linux".to_string(),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_limits_and_builds_systemd_properties() {
        let limits = TenantLimitsSpec::business();
        let cg = CgroupV2Limits::from(&limits);

        assert_eq!(cg.cpu_quota_percent, 200);
        assert_eq!(cg.to_cpu_max_value(), "200000 100000");
        assert_eq!(cg.memory_high_bytes, 1536 * 1024 * 1024);
        assert_eq!(cg.memory_max_bytes, 2048 * 1024 * 1024);
        assert_eq!(cg.memory_swap_max_bytes, 0);
        assert_eq!(cg.pids_max, 128);

        let props = cg.to_systemd_properties(Some("/dev/nvme0n1"));
        assert!(props.contains(&("CPUQuota".to_string(), "200%".to_string())));
        assert!(props.contains(&("MemorySwapMax".to_string(), "0".to_string())));
        assert!(props.contains(&("TasksMax".to_string(), "128".to_string())));
        assert!(props
            .iter()
            .any(|(k, v)| k == "IOReadBandwidthMax" && v.starts_with("/dev/nvme0n1 ")));
    }

    #[test]
    fn parses_real_cgroup_v2_stat_fixtures() {
        let cpu_stat = "\
usage_usec 4829103
user_usec 3910200
system_usec 918903
nr_periods 120
nr_throttled 7
throttled_usec 85200
";
        let mem_current = "536870912\n";
        let mem_events = "\
low 0
high 14
max 2
oom 1
oom_kill 1
oom_group_kill 0
";
        let io_stat = "\
8:0 rbytes=1048576 wbytes=524288 rios=42 wios=19 dbytes=0 dios=0
259:0 rbytes=2048 wbytes=4096 rios=1 wios=2 dbytes=0 dios=0
";
        let pids_current = "17\n";

        let stats =
            parse_cgroup_stats_from_texts(cpu_stat, mem_current, mem_events, io_stat, pids_current)
                .expect("cgroup metinleri ayrıştırılabilmeli");

        assert_eq!(stats.cpu.usage_usec, 4_829_103);
        assert_eq!(stats.cpu.nr_throttled, 7);
        assert_eq!(stats.cpu.throttled_usec, 85_200);
        assert_eq!(stats.memory_current_bytes, 536_870_912);
        assert_eq!(stats.memory_events.high, 14);
        assert_eq!(stats.memory_events.oom_kill, 1);
        assert_eq!(stats.io.devices.len(), 2);
        assert_eq!(stats.io.total_rbytes(), 1_048_576 + 2048);
        assert_eq!(stats.io.total_wbytes(), 524_288 + 4096);
        assert_eq!(stats.pids_current, 17);
    }

    #[test]
    fn handles_empty_io_stat_and_rejects_malformed_cpu_stat() {
        let empty_io = parse_io_stat("").unwrap();
        assert!(empty_io.devices.is_empty());
        assert_eq!(empty_io.total_rbytes(), 0);

        assert!(parse_cpu_stat("").is_err());
        assert!(parse_cpu_stat("usage_usec not_a_number").is_err());
        assert!(parse_single_u64("", "memory.current").is_err());
        assert_eq!(parse_single_u64("max\n", "pids.max").unwrap(), u64::MAX);
    }
}
