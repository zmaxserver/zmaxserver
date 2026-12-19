//! # Kiracı Çıkış (Egress) & SMTP Spam Kalkanı (`nftables`)
//!
//! Kiracı UID ve cgroup v2 yoluna göre deterministik `nftables` kuralları üretir:
//! - Port `25, 465, 587` SMTP çıkış engeli (`block_smtp_ports`)
//! - İzin verilen çıkış portları (`allow_outbound_ports`, varsayılan `[80, 443]`)
//! - `off`, `monitor` (logla, düşürme) ve `restricted` (beyaz liste dışı düşür) modları.

use serde::{Deserialize, Serialize};
use std::fmt::Write;

/// Varsayılan olarak engellenen SMTP çıkış portları.
pub const SMTP_PORTS: &[u16] = &[25, 465, 587];
/// Varsayılan olarak izin verilen HTTP/HTTPS çıkış portları.
pub const DEFAULT_ALLOWED_OUTBOUND_PORTS: &[u16] = &[80, 443];

/// Kiracı egress kalkanı çalışma modu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    Off,
    Monitor,
    Restricted,
}

impl Default for EgressMode {
    fn default() -> Self {
        EgressMode::Restricted
    }
}

/// Kiracı bazlı egress politika tanımı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TenantEgressPolicy {
    pub tenant_user: String,
    pub tenant_uid: u32,
    pub cgroup_path: Option<String>,
    pub mode: EgressMode,
    pub block_smtp_ports: bool,
    pub allow_outbound_ports: Vec<u16>,
    pub allow_loopback: bool,
    pub allow_dns: bool,
    pub log_blocked: bool,
}

impl Default for TenantEgressPolicy {
    fn default() -> Self {
        Self {
            tenant_user: String::new(),
            tenant_uid: 1000,
            cgroup_path: None,
            mode: EgressMode::Restricted,
            block_smtp_ports: true,
            allow_outbound_ports: DEFAULT_ALLOWED_OUTBOUND_PORTS.to_vec(),
            allow_loopback: true,
            allow_dns: true,
            log_blocked: true,
        }
    }
}

/// Kural uygulama/üretim sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressApplyResult {
    pub tenant_user: String,
    pub tenant_uid: u32,
    pub mode: EgressMode,
    pub dry_run: bool,
    pub applied: bool,
    pub ruleset: String,
    pub message: String,
}

impl TenantEgressPolicy {
    /// Politika alanlarını doğrular; güvenli olmayan veya çelişkili değerleri reddeder.
    pub fn validate(&self) -> Result<(), String> {
        if self.tenant_user.trim().is_empty() {
            return Err("tenant_user boş olamaz".to_string());
        }
        if !self
            .tenant_user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!(
                "Geçersiz tenant_user karakteri (yalnız alfanümerik, '_' ve '-'): {}",
                self.tenant_user
            ));
        }
        if self.tenant_uid == 0 {
            return Err("root (UID 0) için kiracı egress kısıtlaması uygulanamaz".to_string());
        }
        if self.allow_outbound_ports.iter().any(|&p| p == 0) {
            return Err("allow_outbound_ports içinde geçersiz 0 portu bulunamaz".to_string());
        }
        if self.block_smtp_ports {
            for &p in &self.allow_outbound_ports {
                if SMTP_PORTS.contains(&p) {
                    return Err(format!(
                        "Çelişkili egress kuralı: block_smtp_ports=true iken SMTP portu {} allow_outbound_ports içinde olamaz",
                        p
                    ));
                }
            }
        }
        if let Some(ref cg) = self.cgroup_path {
            if cg.contains('\n') || cg.contains('\r') || cg.contains(';') || cg.contains('"') {
                return Err("cgroup_path geçersiz kontrol karakteri içeriyor".to_string());
            }
        }
        Ok(())
    }

    /// Tekil, sıralı ve yinelemesiz izin verilen TCP port listesini döner.
    pub fn normalized_allowed_ports(&self) -> Vec<u16> {
        let mut ports = self.allow_outbound_ports.clone();
        if self.block_smtp_ports {
            ports.retain(|p| !SMTP_PORTS.contains(p));
        }
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}

/// Tek bir kiracı için `nftables` kural metni üretir.
pub fn render_nftables_rules(policy: &TenantEgressPolicy) -> Result<String, String> {
    policy.validate()?;

    let safe_user = sanitize_identifier(&policy.tenant_user);
    let chain_name = format!("tenant_{}_{}", safe_user, policy.tenant_uid);
    let mut out = String::new();

    writeln!(
        out,
        "# ZMAX Egress Shield — tenant={} uid={} mode={:?}",
        safe_user, policy.tenant_uid, policy.mode
    )
    .ok();
    if let Some(ref cg) = policy.cgroup_path {
        writeln!(out, "# cgroup_v2={}", cg).ok();
    }

    if policy.mode == EgressMode::Off {
        writeln!(out, "# Egress kalkanı devre dışı (mode=off); kural üretilmedi.").ok();
        return Ok(out);
    }

    writeln!(out, "table inet zmax_egress {{").ok();
    writeln!(out, "    chain {} {{", chain_name).ok();

    if policy.allow_loopback {
        writeln!(out, "        oifname \"lo\" accept").ok();
    }
    writeln!(out, "        ct state established,related accept").ok();

    if policy.allow_dns {
        writeln!(out, "        udp dport 53 accept").ok();
        writeln!(out, "        tcp dport 53 accept").ok();
    }

    let smtp_set = format_port_set(SMTP_PORTS);
    match policy.mode {
        EgressMode::Off => unreachable!(),
        EgressMode::Monitor => {
            if policy.block_smtp_ports {
                writeln!(
                    out,
                    "        tcp dport {} log prefix \"ZMAX-SMTP-MONITOR-{}: \" accept",
                    smtp_set, safe_user
                )
                .ok();
            }
            let allowed = policy.normalized_allowed_ports();
            if !allowed.is_empty() {
                writeln!(
                    out,
                    "        tcp dport {} accept",
                    format_port_set(&allowed)
                )
                .ok();
            }
            if policy.log_blocked {
                writeln!(
                    out,
                    "        log prefix \"ZMAX-EGRESS-MONITOR-{}: \" accept",
                    safe_user
                )
                .ok();
            } else {
                writeln!(out, "        accept").ok();
            }
        }
        EgressMode::Restricted => {
            if policy.block_smtp_ports {
                if policy.log_blocked {
                    writeln!(
                        out,
                        "        tcp dport {} log prefix \"ZMAX-SMTP-BLOCK-{}: \" drop",
                        smtp_set, safe_user
                    )
                    .ok();
                } else {
                    writeln!(out, "        tcp dport {} drop", smtp_set).ok();
                }
            }

            let allowed = policy.normalized_allowed_ports();
            if !allowed.is_empty() {
                writeln!(
                    out,
                    "        tcp dport {} accept",
                    format_port_set(&allowed)
                )
                .ok();
            }

            if policy.log_blocked {
                writeln!(
                    out,
                    "        log prefix \"ZMAX-EGRESS-DROP-{}: \" drop",
                    safe_user
                )
                .ok();
            } else {
                writeln!(out, "        drop").ok();
            }
        }
    }

    writeln!(out, "    }}").ok();
    writeln!(out).ok();
    writeln!(out, "    chain output {{").ok();
    writeln!(
        out,
        "        type filter hook output priority 0; policy accept;"
    )
    .ok();
    if let Some(ref cg) = policy.cgroup_path {
        writeln!(
            out,
            "        # cgroup kapsamı: {}",
            cg
        )
        .ok();
    }
    writeln!(
        out,
        "        meta skuid {} jump {}",
        policy.tenant_uid, chain_name
    )
    .ok();
    writeln!(out, "    }}").ok();
    writeln!(out, "}}").ok();

    Ok(out)
}

/// Birden fazla kiracı politikasını atomik tek `nftables` betiğinde birleştirir.
pub fn render_multi_tenant_ruleset(policies: &[TenantEgressPolicy]) -> Result<String, String> {
    let mut chains = String::new();
    let mut jumps = String::new();

    for p in policies {
        p.validate()?;
        if p.mode == EgressMode::Off {
            continue;
        }
        let safe_user = sanitize_identifier(&p.tenant_user);
        let chain_name = format!("tenant_{}_{}", safe_user, p.tenant_uid);

        // Tekil kural metninden iç zinciri al
        let single = render_nftables_rules(p)?;
        if let (Some(start), Some(end)) = (
            single.find(&format!("    chain {} {{", chain_name)),
            single.find("    chain output {"),
        ) {
            chains.push_str(&single[start..end]);
        }
        if let Some(ref cg) = p.cgroup_path {
            writeln!(jumps, "        # cgroup_v2: {}", cg).ok();
        }
        writeln!(
            jumps,
            "        meta skuid {} jump {}",
            p.tenant_uid, chain_name
        )
        .ok();
    }

    let mut out = String::new();
    writeln!(out, "flush table inet zmax_egress").ok();
    writeln!(out, "table inet zmax_egress {{").ok();
    out.push_str(&chains);
    writeln!(out, "    chain output {{").ok();
    writeln!(
        out,
        "        type filter hook output priority 0; policy accept;"
    )
    .ok();
    out.push_str(&jumps);
    writeln!(out, "    }}").ok();
    writeln!(out, "}}").ok();
    Ok(out)
}

/// Üretilen `nftables` kurallarını uygular (`dry_run=true` veya Linux dışı sistemde yalnızca kural üretir).
pub fn apply_nftables_rules(
    policy: &TenantEgressPolicy,
    dry_run: bool,
) -> Result<EgressApplyResult, String> {
    let ruleset = render_nftables_rules(policy)?;
    if dry_run || policy.mode == EgressMode::Off {
        return Ok(EgressApplyResult {
            tenant_user: policy.tenant_user.clone(),
            tenant_uid: policy.tenant_uid,
            mode: policy.mode,
            dry_run: true,
            applied: false,
            ruleset,
            message: "Dry-run: nftables kural seti üretildi (çekirdeğe yazılmadı)".to_string(),
        });
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::Write as IoWrite;
        use std::process::{Command, Stdio};

        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("nft komutu başlatılamadı: {}", e))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(ruleset.as_bytes())
                .map_err(|e| format!("nft stdin yazma hatası: {}", e))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("nft süreci beklenemedi: {}", e))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("nft uygulaması başarısız: {}", err.trim()));
        }

        Ok(EgressApplyResult {
            tenant_user: policy.tenant_user.clone(),
            tenant_uid: policy.tenant_uid,
            mode: policy.mode,
            dry_run: false,
            applied: true,
            ruleset,
            message: "nftables egress kuralları başarıyla uygulandı".to_string(),
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(EgressApplyResult {
            tenant_user: policy.tenant_user.clone(),
            tenant_uid: policy.tenant_uid,
            mode: policy.mode,
            dry_run: true,
            applied: false,
            ruleset,
            message: "Linux dışı platform: nftables kuralları simülasyon modunda üretildi"
                .to_string(),
        })
    }
}

/// Kiracıya özel bağımsız `table inet zmax_egress_<uid>` kural setini üretir.
/// Çok kiracılı sunucuda her kiracı kendi tablosunda tutulur; diğer kiracıları ezmez.
/// `block_smtp_ports=true` iken `25, 465, 587` engeli, yönetim portları (`7080, 8036, 19485, 19486`)
/// ve bulut metadata (`169.254.169.254`) engeli `oifname "lo" accept` öncesinde uygulanır.
pub fn render_tenant_egress_table(policy: &TenantEgressPolicy) -> Result<String, String> {
    policy.validate()?;
    let uid = policy.tenant_uid;
    let table_name = format!("zmax_egress_{}", uid);
    let mut out = String::new();
    writeln!(out, "add table inet {}", table_name).ok();
    writeln!(out, "flush table inet {}", table_name).ok();
    if policy.mode == EgressMode::Off {
        return Ok(out);
    }

    writeln!(out, "table inet {} {{", table_name).ok();
    writeln!(out, "    chain output {{").ok();
    writeln!(
        out,
        "        type filter hook output priority 0; policy accept;"
    )
    .ok();

    // SMTP 25/465/587, loopback yonetim/ara servis portlari, metadata ve ICMP engeli
    if policy.block_smtp_ports {
        writeln!(
            out,
            "        meta skuid {} tcp dport {{ 25, 465, 587 }} reject with tcp reset",
            uid
        )
        .ok();
    }
    writeln!(
        out,
        "        meta skuid {} oifname \"lo\" tcp dport != {{ 80, 443 }} reject with tcp reset",
        uid
    )
    .ok();
    writeln!(
        out,
        "        meta skuid {} ip daddr {{ 169.254.169.254, 169.254.0.0/16 }} reject",
        uid
    )
    .ok();
    writeln!(
        out,
        "        meta skuid {} icmp type echo-request drop",
        uid
    )
    .ok();
    writeln!(
        out,
        "        meta skuid {} ct state new limit rate over 200/second drop",
        uid
    )
    .ok();

    if policy.mode == EgressMode::Restricted {
        if policy.allow_loopback {
            writeln!(out, "        meta skuid {} oifname \"lo\" accept", uid).ok();
        }
        writeln!(
            out,
            "        meta skuid {} ct state established,related accept",
            uid
        )
        .ok();
        if policy.allow_dns {
            writeln!(out, "        meta skuid {} udp dport 53 accept", uid).ok();
            writeln!(out, "        meta skuid {} tcp dport 53 accept", uid).ok();
        }
        let allowed = policy.normalized_allowed_ports();
        if !allowed.is_empty() {
            writeln!(
                out,
                "        meta skuid {} tcp dport {} accept",
                uid,
                format_port_set(&allowed)
            )
            .ok();
        }
        writeln!(out, "        meta skuid {} reject with tcp reset", uid).ok();
    }

    writeln!(out, "    }}").ok();
    writeln!(out, "}}").ok();
    Ok(out)
}

/// Kiracıya özel `table inet zmax_egress_<uid>` tablosunu atomik olarak çekirdeğe uygular.
pub fn apply_tenant_egress_table(
    policy: &TenantEgressPolicy,
    dry_run: bool,
) -> Result<EgressApplyResult, String> {
    let ruleset = render_tenant_egress_table(policy)?;
    if dry_run || policy.mode == EgressMode::Off {
        return Ok(EgressApplyResult {
            tenant_user: policy.tenant_user.clone(),
            tenant_uid: policy.tenant_uid,
            mode: policy.mode,
            dry_run: true,
            applied: false,
            ruleset,
            message: "Dry-run: kiracı nftables tablosu üretildi".to_string(),
        });
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::Write as IoWrite;
        use std::process::{Command, Stdio};

        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("nft komutu başlatılamadı: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(ruleset.as_bytes())
                .map_err(|e| format!("nft stdin yazma hatası: {}", e))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("nft süreci beklenemedi: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "nft kiracı tablosu başarısız: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        // Kalicilik icin /etc/nftables/zmax-egress-<uid>.nft dosyasina da yaz
        if std::fs::create_dir_all("/etc/nftables").is_ok() {
            let _ = std::fs::write(
                format!("/etc/nftables/zmax-egress-{}.nft", policy.tenant_uid),
                &ruleset,
            );
        }
        return Ok(EgressApplyResult {
            tenant_user: policy.tenant_user.clone(),
            tenant_uid: policy.tenant_uid,
            mode: policy.mode,
            dry_run: false,
            applied: true,
            ruleset,
            message: format!(
                "table inet zmax_egress_{} çekirdeğe uygulandı",
                policy.tenant_uid
            ),
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(EgressApplyResult {
            tenant_user: policy.tenant_user.clone(),
            tenant_uid: policy.tenant_uid,
            mode: policy.mode,
            dry_run: true,
            applied: false,
            ruleset,
            message: "Linux dışı platform: kiracı nftables tablosu uygulanmadı".to_string(),
        })
    }
}

/// Kiracı kaldırıldığında `table inet zmax_egress_<uid>` tablosunu temizler.
pub fn remove_tenant_egress_table(tenant_uid: u32, dry_run: bool) -> Result<(), String> {
    if tenant_uid == 0 || dry_run {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let table = format!("zmax_egress_{}", tenant_uid);
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "inet", &table])
            .status();
    }
    Ok(())
}

fn format_port_set(ports: &[u16]) -> String {
    if ports.len() == 1 {
        ports[0].to_string()
    } else {
        let joined: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
        format!("{{ {} }}", joined.join(", "))
    }
}

fn sanitize_identifier(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_restricted_mode_renders_smtp_block_and_allowed_ports() {
        let policy = TenantEgressPolicy {
            tenant_user: "web101".to_string(),
            tenant_uid: 1001,
            cgroup_path: Some("zmax-tenant-web101.slice".to_string()),
            mode: EgressMode::Restricted,
            block_smtp_ports: true,
            allow_outbound_ports: vec![443, 80, 443],
            allow_loopback: true,
            allow_dns: true,
            log_blocked: true,
        };

        let rules = render_nftables_rules(&policy).expect("kurallar üretilmeli");
        assert!(rules.contains("table inet zmax_egress"));
        assert!(rules.contains("chain tenant_web101_1001"));
        assert!(rules.contains("tcp dport { 25, 465, 587 } log prefix \"ZMAX-SMTP-BLOCK-web101: \" drop"));
        assert!(rules.contains("tcp dport { 80, 443 } accept"));
        assert!(rules.contains("meta skuid 1001 jump tenant_web101_1001"));
        assert!(rules.contains("log prefix \"ZMAX-EGRESS-DROP-web101: \" drop"));
    }

    #[test]
    fn test_monitor_and_off_modes() {
        let monitor = TenantEgressPolicy {
            tenant_user: "vip202".to_string(),
            tenant_uid: 2002,
            mode: EgressMode::Monitor,
            ..Default::default()
        };
        let rules_mon = render_nftables_rules(&monitor).unwrap();
        assert!(rules_mon.contains("ZMAX-SMTP-MONITOR-vip202"));
        assert!(!rules_mon.contains(" drop"));

        let off = TenantEgressPolicy {
            tenant_user: "vip202".to_string(),
            tenant_uid: 2002,
            mode: EgressMode::Off,
            ..Default::default()
        };
        let rules_off = render_nftables_rules(&off).unwrap();
        assert!(rules_off.contains("mode=Off"));
        assert!(!rules_off.contains("table inet zmax_egress"));
    }

    #[test]
    fn test_validation_rejects_invalid_and_conflicting_policies() {
        let empty_user = TenantEgressPolicy {
            tenant_user: "".to_string(),
            ..Default::default()
        };
        assert!(empty_user.validate().is_err());

        let root_uid = TenantEgressPolicy {
            tenant_user: "root".to_string(),
            tenant_uid: 0,
            ..Default::default()
        };
        assert!(root_uid.validate().is_err());

        let bad_chars = TenantEgressPolicy {
            tenant_user: "web;rm".to_string(),
            tenant_uid: 1001,
            ..Default::default()
        };
        assert!(bad_chars.validate().is_err());

        let smtp_conflict = TenantEgressPolicy {
            tenant_user: "web101".to_string(),
            tenant_uid: 1001,
            block_smtp_ports: true,
            allow_outbound_ports: vec![80, 443, 587],
            ..Default::default()
        };
        assert!(smtp_conflict.validate().is_err());
    }

    #[test]
    fn test_multi_tenant_ruleset_and_dry_run_apply() {
        let p1 = TenantEgressPolicy {
            tenant_user: "t1".to_string(),
            tenant_uid: 1001,
            ..Default::default()
        };
        let p2 = TenantEgressPolicy {
            tenant_user: "t2".to_string(),
            tenant_uid: 1002,
            allow_outbound_ports: vec![80, 443, 8443],
            ..Default::default()
        };
        let combined = render_multi_tenant_ruleset(&[p1.clone(), p2]).unwrap();
        assert!(combined.contains("flush table inet zmax_egress"));
        assert!(combined.contains("meta skuid 1001 jump tenant_t1_1001"));
        assert!(combined.contains("meta skuid 1002 jump tenant_t2_1002"));
        assert!(combined.contains("tcp dport { 80, 443, 8443 } accept"));

        let res = apply_nftables_rules(&p1, true).unwrap();
        assert!(res.dry_run);
        assert!(!res.applied);
        assert!(res.ruleset.contains("tenant_t1_1001"));
    }
}
