//! Canlı `lvetop` süreç örnekleyici ve kiracı kaynak kullanım özeti.
//!
//! Linux üzerinde `/proc/<pid>/{stat,status,io,cmdline}` dosyalarını ve kiracı cgroup
//! istatistiklerini birleştirir; diğer platformlarda ayrıştırıcı ve örnek toplama mantığı
//! doğrudan metin fixture'larıyla test edilir.

use crate::cgroup::CgroupTenantStats;
use crate::tenant_spec::TenantSpec;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Tekil kiracı sürecinin anlık kaynak örneği.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LveProcessSample {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub tenant_user: String,
    pub comm: String,
    pub cmdline: String,
    pub state: char,
    pub cpu_ticks: u64,
    pub rss_bytes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub threads: u32,
}

/// Kiracı düzeyinde birleştirilmiş canlı LVE / EP özeti.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LveTenantSummary {
    pub tenant_user: String,
    pub tenant_uid: u32,
    pub cpu_usage_percent: f64,
    pub cpu_throttled_usec: u64,
    pub mem_current_bytes: u64,
    pub mem_max_bytes: u64,
    pub oom_kills: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub pids_current: u64,
    pub pids_max: u32,
    pub entry_processes_active: u32,
    pub entry_processes_limit: u32,
    pub ep_508_faults: u64,
    pub top_processes: Vec<LveProcessSample>,
}

/// `/proc/<pid>/stat` dosyasından ayrıştırılan temel alanlar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatFields {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub ppid: u32,
    pub utime: u64,
    pub stime: u64,
    pub rss_pages: u64,
}

/// `/proc/<pid>/status` dosyasından ayrıştırılan temel alanlar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatusFields {
    pub uid: u32,
    pub rss_bytes: u64,
    pub threads: u32,
}

/// `/proc/<pid>/io` dosyasından ayrıştırılan G/Ç sayaçları.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcIoFields {
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// `/proc/<pid>/stat` satırını `(comm)` içindeki boşluk ve parantezlere dayanıklı biçimde ayrıştırır.
pub fn parse_proc_stat(content: &str) -> Result<ProcStatFields, String> {
    let trimmed = content.trim();
    let open_paren = trimmed
        .find('(')
        .ok_or_else(|| "Geçersiz /proc/<pid>/stat: '(' bulunamadı".to_string())?;
    let close_paren = trimmed
        .rfind(')')
        .ok_or_else(|| "Geçersiz /proc/<pid>/stat: ')' bulunamadı".to_string())?;
    if close_paren <= open_paren {
        return Err("Geçersiz /proc/<pid>/stat parantez sırası".to_string());
    }

    let pid: u32 = trimmed[..open_paren]
        .trim()
        .parse()
        .map_err(|e| format!("stat PID ayrıştırılamadı: {}", e))?;
    let comm = trimmed[open_paren + 1..close_paren].to_string();

    let rest = trimmed[close_paren + 1..].trim_start();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // ')' sonrası indeksler:
    // 0: state (alan 3), 1: ppid (alan 4), 11: utime (alan 14), 12: stime (alan 15), 21: rss (alan 24)
    if fields.len() < 22 {
        return Err(format!(
            "Eksik /proc/<pid>/stat alan sayısı: {} (en az 22 beklenir)",
            fields.len()
        ));
    }

    let state = fields[0].chars().next().unwrap_or('?');
    let ppid: u32 = fields[1]
        .parse()
        .map_err(|e| format!("stat PPID ayrıştırılamadı: {}", e))?;
    let utime: u64 = fields[11]
        .parse()
        .map_err(|e| format!("stat utime ayrıştırılamadı: {}", e))?;
    let stime: u64 = fields[12]
        .parse()
        .map_err(|e| format!("stat stime ayrıştırılamadı: {}", e))?;
    let rss_pages: u64 = fields[21].parse().unwrap_or(0);

    Ok(ProcStatFields {
        pid,
        comm,
        state,
        ppid,
        utime,
        stime,
        rss_pages,
    })
}

/// `/proc/<pid>/status` içeriğinden `Uid`, `VmRSS` ve `Threads` alanlarını ayrıştırır.
pub fn parse_proc_status(content: &str) -> Result<ProcStatusFields, String> {
    let mut uid: Option<u32> = None;
    let mut rss_bytes: u64 = 0;
    let mut threads: u32 = 1;

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Uid:") {
            let first = rest
                .split_whitespace()
                .next()
                .ok_or_else(|| "status Uid alanı boş".to_string())?;
            uid = Some(
                first
                    .parse()
                    .map_err(|e| format!("status Uid ayrıştırılamadı: {}", e))?,
            );
        } else if let Some(rest) = trimmed.strip_prefix("VmRSS:") {
            if let Some(kb_str) = rest.split_whitespace().next() {
                if let Ok(kb) = kb_str.parse::<u64>() {
                    rss_bytes = kb.saturating_mul(1024);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("Threads:") {
            if let Some(t_str) = rest.split_whitespace().next() {
                if let Ok(t) = t_str.parse::<u32>() {
                    threads = t.max(1);
                }
            }
        }
    }

    let uid = uid.ok_or_else(|| "/proc/<pid>/status içinde Uid bulunamadı".to_string())?;
    Ok(ProcStatusFields {
        uid,
        rss_bytes,
        threads,
    })
}

/// `/proc/<pid>/io` içeriğinden okunan/yazılan bayt sayaçlarını ayrıştırır.
pub fn parse_proc_io(content: &str) -> Result<ProcIoFields, String> {
    let mut io = ProcIoFields::default();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let val: u64 = v
                .trim()
                .parse()
                .map_err(|e| format!("io değeri ayrıştırılamadı ({}): {}", k, e))?;
            match k.trim() {
                "read_bytes" => io.read_bytes = val,
                "write_bytes" => io.write_bytes = val,
                _ => {}
            }
        }
    }
    Ok(io)
}

/// NUL (`\0`) ayraçlı `/proc/<pid>/cmdline` baytlarını okunabilir komut satırına çevirir.
pub fn parse_proc_cmdline(raw: &[u8], fallback_comm: &str) -> String {
    if raw.is_empty() {
        return format!("[{}]", fallback_comm);
    }
    let joined = raw
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        format!("[{}]", fallback_comm)
    } else {
        trimmed.chars().take(256).collect()
    }
}

/// Tek bir sürecin ham `/proc` metinlerinden `LveProcessSample` üretir.
pub fn build_process_sample_from_texts(
    stat_text: &str,
    status_text: &str,
    io_text: Option<&str>,
    cmdline_raw: &[u8],
    uid_to_tenant: &HashMap<u32, String>,
) -> Result<Option<LveProcessSample>, String> {
    let stat = parse_proc_stat(stat_text)?;
    let status = parse_proc_status(status_text)?;
    let Some(tenant_user) = uid_to_tenant.get(&status.uid) else {
        return Ok(None);
    };
    let io = io_text.map(parse_proc_io).transpose()?.unwrap_or_default();
    let rss_bytes = if status.rss_bytes > 0 {
        status.rss_bytes
    } else {
        stat.rss_pages.saturating_mul(4096)
    };
    let cmdline = parse_proc_cmdline(cmdline_raw, &stat.comm);

    Ok(Some(LveProcessSample {
        pid: stat.pid,
        ppid: stat.ppid,
        uid: status.uid,
        tenant_user: tenant_user.clone(),
        comm: stat.comm,
        cmdline,
        state: stat.state,
        cpu_ticks: stat.utime.saturating_add(stat.stime),
        rss_bytes,
        read_bytes: io.read_bytes,
        write_bytes: io.write_bytes,
        threads: status.threads,
    }))
}

/// Süreç örneklerini, kiracı limitlerini ve cgroup verilerini birleştirerek `LveTenantSummary` listesi oluşturur.
pub fn aggregate_tenant_summaries(
    samples: &[LveProcessSample],
    specs: &HashMap<String, TenantSpec>,
    cgroups: &HashMap<String, CgroupTenantStats>,
    ep_active_by_user: &HashMap<String, u32>,
    ep_faults_by_user: &HashMap<String, u64>,
) -> Vec<LveTenantSummary> {
    let mut grouped: HashMap<String, Vec<LveProcessSample>> = HashMap::new();
    for sample in samples {
        grouped
            .entry(sample.tenant_user.clone())
            .or_default()
            .push(sample.clone());
    }

    let mut summaries = Vec::with_capacity(specs.len().max(grouped.len()));
    let mut all_users: Vec<String> = specs.keys().cloned().collect();
    for user in grouped.keys() {
        if !specs.contains_key(user) {
            all_users.push(user.clone());
        }
    }

    for user in all_users {
        let mut procs = grouped.remove(&user).unwrap_or_default();
        procs.sort_by(|a, b| {
            b.rss_bytes
                .cmp(&a.rss_bytes)
                .then_with(|| b.cpu_ticks.cmp(&a.cpu_ticks))
        });

        let spec = specs.get(&user);
        let cg = cgroups.get(&user);

        let proc_rss_sum: u64 = procs.iter().map(|p| p.rss_bytes).sum();
        let proc_read_sum: u64 = procs.iter().map(|p| p.read_bytes).sum();
        let proc_write_sum: u64 = procs.iter().map(|p| p.write_bytes).sum();

        let (
            mem_current_bytes,
            cpu_throttled_usec,
            oom_kills,
            io_read_bytes,
            io_write_bytes,
            pids_current,
        ) = if let Some(c) = cg {
            (
                c.memory_current_bytes,
                c.cpu.throttled_usec,
                c.memory_events.oom_kill,
                c.io.total_rbytes().max(proc_read_sum),
                c.io.total_wbytes().max(proc_write_sum),
                c.pids_current,
            )
        } else {
            (
                proc_rss_sum,
                0,
                0,
                proc_read_sum,
                proc_write_sum,
                procs.len() as u64,
            )
        };

        let mem_max_bytes = spec
            .map(|s| s.limits.mem_max_mb.saturating_mul(1024 * 1024))
            .unwrap_or(0);
        let pids_max = spec.map(|s| s.limits.nproc_max).unwrap_or(0);
        let entry_processes_limit = spec.map(|s| s.limits.entry_processes).unwrap_or(0);
        let tenant_uid = spec
            .map(|s| s.tenant_uid)
            .or_else(|| procs.first().map(|p| p.uid))
            .unwrap_or(0);

        procs.truncate(16);

        summaries.push(LveTenantSummary {
            tenant_user: user.clone(),
            tenant_uid,
            cpu_usage_percent: 0.0,
            cpu_throttled_usec,
            mem_current_bytes,
            mem_max_bytes,
            oom_kills,
            io_read_bytes,
            io_write_bytes,
            pids_current,
            pids_max,
            entry_processes_active: *ep_active_by_user.get(&user).unwrap_or(&0),
            entry_processes_limit,
            ep_508_faults: *ep_faults_by_user.get(&user).unwrap_or(&0),
            top_processes: procs,
        });
    }

    summaries.sort_by(|a, b| {
        b.mem_current_bytes
            .cmp(&a.mem_current_bytes)
            .then_with(|| a.tenant_user.cmp(&b.tenant_user))
    });
    summaries
}

/// Linux `/proc` dosya sisteminden kiracı UID eşlemesine uyan süreçleri örnekler.
#[cfg(target_os = "linux")]
pub fn sample_proc_processes(
    uid_to_tenant: &HashMap<u32, String>,
) -> Result<Vec<LveProcessSample>, String> {
    if uid_to_tenant.is_empty() {
        return Ok(Vec::new());
    }

    let entries = std::fs::read_dir("/proc").map_err(|e| format!("/proc okunamadı: {}", e))?;
    let mut samples = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid_dir = entry.path();
        let Ok(status_text) = std::fs::read_to_string(pid_dir.join("status")) else {
            continue;
        };
        let Ok(stat_text) = std::fs::read_to_string(pid_dir.join("stat")) else {
            continue;
        };
        let io_text = std::fs::read_to_string(pid_dir.join("io")).ok();
        let cmdline_raw = std::fs::read(pid_dir.join("cmdline")).unwrap_or_default();

        if let Ok(Some(sample)) = build_process_sample_from_texts(
            &stat_text,
            &status_text,
            io_text.as_deref(),
            &cmdline_raw,
            uid_to_tenant,
        ) {
            samples.push(sample);
        }
    }

    Ok(samples)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroup::{CpuStat, IoStat, MemoryEvents};
    use crate::tenant_spec::{PanelType, TenantDomainSpec, TenantLimitsSpec};

    #[test]
    fn parses_proc_stat_with_spaces_and_parens_in_comm() {
        let stat = "4512 (php-fpm: pool (web101)) R 1200 4512 1200 0 -1 4194560 1234 0 0 0 150 45 0 0 20 0 1 0 987654 104857600 4096 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        let parsed = parse_proc_stat(stat).expect("stat ayrıştırılmalı");
        assert_eq!(parsed.pid, 4512);
        assert_eq!(parsed.comm, "php-fpm: pool (web101)");
        assert_eq!(parsed.state, 'R');
        assert_eq!(parsed.ppid, 1200);
        assert_eq!(parsed.utime, 150);
        assert_eq!(parsed.stime, 45);
        assert_eq!(parsed.rss_pages, 4096);
    }

    #[test]
    fn builds_sample_and_aggregates_tenant_summary() {
        let stat = "2001 (lsphp) S 1000 2001 1000 0 -1 4194304 10 0 0 0 80 20 0 0 20 0 2 0 1000 50000000 2048 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        let status =
            "Name:\tlsphp\nUid:\t1001\t1001\t1001\t1001\nVmRSS:\t   65536 kB\nThreads:\t2\n";
        let io = "rchar: 999\nwchar: 888\nread_bytes: 16384\nwrite_bytes: 8192\n";
        let cmdline = b"lsphp:/var/www/vhosts/example.com/httpdocs/index.php\0";

        let mut uid_map = HashMap::new();
        uid_map.insert(1001, "web101".to_string());

        let sample = build_process_sample_from_texts(stat, status, Some(io), cmdline, &uid_map)
            .unwrap()
            .expect("örnek eşleşmeli");
        assert_eq!(sample.tenant_user, "web101");
        assert_eq!(sample.rss_bytes, 65536 * 1024);
        assert_eq!(sample.cpu_ticks, 100);
        assert_eq!(sample.read_bytes, 16384);
        assert_eq!(sample.threads, 2);

        let mut specs = HashMap::new();
        specs.insert(
            "web101".to_string(),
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
                limits: TenantLimitsSpec::standard(),
                db_users: vec![],
            },
        );

        let mut cgroups = HashMap::new();
        cgroups.insert(
            "web101".to_string(),
            CgroupTenantStats {
                cpu: CpuStat {
                    throttled_usec: 12_500,
                    ..Default::default()
                },
                memory_current_bytes: 128 * 1024 * 1024,
                memory_events: MemoryEvents {
                    oom_kill: 1,
                    ..Default::default()
                },
                io: IoStat::default(),
                pids_current: 5,
            },
        );

        let mut ep_active = HashMap::new();
        ep_active.insert("web101".to_string(), 4);
        let mut ep_faults = HashMap::new();
        ep_faults.insert("web101".to_string(), 2);

        let summaries =
            aggregate_tenant_summaries(&[sample], &specs, &cgroups, &ep_active, &ep_faults);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].mem_current_bytes, 128 * 1024 * 1024);
        assert_eq!(summaries[0].oom_kills, 1);
        assert_eq!(summaries[0].entry_processes_active, 4);
        assert_eq!(summaries[0].entry_processes_limit, 20);
        assert_eq!(summaries[0].ep_508_faults, 2);
        assert_eq!(summaries[0].top_processes.len(), 1);
    }

    #[test]
    fn rejects_invalid_proc_stat_or_status() {
        assert!(parse_proc_stat("broken line").is_err());
        assert!(parse_proc_status("Name:\tphp\nVmRSS:\t100 kB\n").is_err());
        assert_eq!(parse_proc_cmdline(b"", "php-fpm"), "[php-fpm]");
    }
}
