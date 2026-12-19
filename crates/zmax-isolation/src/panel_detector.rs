//! Evrensel kontrol paneli otomatik keşif (`PanelDetector`) ve `zmaxadm` grup eşleme modülü.
//!
//! Algılanan panellerin servis kullanıcıları (`psaadm`, `diradmin`, `cpanel` vb.) doğrudan root
//! yetkisi yerine `/run/zmax/isolator.sock` (`0660 root:zmaxadm`) erişimi için `zmaxadm` grubuna eşlenir.

use crate::tenant_spec::PanelType;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// `zmax-isolatord` soketine erişim yetkisi olan ortak sistem grubu.
pub const ZMAX_ADMIN_GROUP: &str = "zmaxadm";

/// Panel keşif yoklama tanımı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelProbeSpec {
    pub panel_type: PanelType,
    pub install_path: PathBuf,
    pub service_user: String,
    pub adapter_dir: String,
    pub default_doc_root_pattern: String,
}

/// Algılanan tekil kontrol paneli kaydı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedPanel {
    pub panel_type: PanelType,
    pub install_path: PathBuf,
    pub service_user: String,
    pub target_group: String,
    pub adapter_dir: String,
    pub default_doc_root_pattern: String,
}

/// Panel servis kullanıcısının `zmaxadm` grubuna üyelik durumu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceGroupMapping {
    pub panel_type: PanelType,
    pub service_user: String,
    pub target_group: String,
    pub in_zmaxadm_group: Option<bool>,
}

/// Otomatik panel keşfi ve grup eşleme raporu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelDetectionReport {
    pub primary: PanelType,
    pub detected: Vec<DetectedPanel>,
    pub zmaxadm_group: String,
    pub group_mappings: Vec<ServiceGroupMapping>,
}

/// `PanelDetector` tarafından üretilen grup üyeliği planı (doğrudan shell çalıştırmaz).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMembershipPlan {
    pub service_user: String,
    pub group: String,
    pub binary: String,
    pub args: Vec<String>,
}

/// Çoklu kontrol paneli keşif motoru.
pub struct PanelDetector;

impl PanelDetector {
    /// Standart Linux panel kurulum yollarını döndürür.
    pub fn default_probe_specs() -> Vec<PanelProbeSpec> {
        vec![
            PanelProbeSpec {
                panel_type: PanelType::Plesk,
                install_path: PathBuf::from("/usr/local/psa"),
                service_user: "psaadm".to_string(),
                adapter_dir: "adapters/plesk".to_string(),
                default_doc_root_pattern: "/var/www/vhosts/<domain>/httpdocs".to_string(),
            },
            PanelProbeSpec {
                panel_type: PanelType::Cpanel,
                install_path: PathBuf::from("/usr/local/cpanel"),
                service_user: "cpanel".to_string(),
                adapter_dir: "adapters/cpanel".to_string(),
                default_doc_root_pattern: "/home/<user>/public_html".to_string(),
            },
            PanelProbeSpec {
                panel_type: PanelType::DirectAdmin,
                install_path: PathBuf::from("/usr/local/directadmin"),
                service_user: "diradmin".to_string(),
                adapter_dir: "adapters/directadmin".to_string(),
                default_doc_root_pattern: "/home/<user>/domains/<domain>/public_html".to_string(),
            },
            PanelProbeSpec {
                panel_type: PanelType::HestiaCp,
                install_path: PathBuf::from("/usr/local/hestia"),
                service_user: "hestiaweb".to_string(),
                adapter_dir: "adapters/hestiacp".to_string(),
                default_doc_root_pattern: "/home/<user>/web/<domain>/public_html".to_string(),
            },
            PanelProbeSpec {
                panel_type: PanelType::AaPanel,
                install_path: PathBuf::from("/www/server/panel"),
                service_user: "www".to_string(),
                adapter_dir: "adapters/aapanel".to_string(),
                default_doc_root_pattern: "/www/wwwroot/<domain>".to_string(),
            },
            PanelProbeSpec {
                panel_type: PanelType::CyberPanel,
                install_path: PathBuf::from("/usr/local/CyberCP"),
                service_user: "cyberpanel".to_string(),
                adapter_dir: "adapters/common".to_string(),
                default_doc_root_pattern: "/home/<domain>/public_html".to_string(),
            },
        ]
    }

    /// Mevcut işletim sistemindeki standart panel yollarını yoklayarak rapor üretir.
    pub fn detect() -> PanelDetectionReport {
        let probes = Self::default_probe_specs();
        #[cfg(target_os = "linux")]
        let group_content = std::fs::read_to_string("/etc/group").ok();
        #[cfg(not(target_os = "linux"))]
        let group_content: Option<String> = None;

        Self::detect_with_paths(&probes, group_content.as_deref())
    }

    /// Test edilebilir keşif: verilen yoklama listesi ve isteğe bağlı `/etc/group` içeriğiyle çalışır.
    pub fn detect_with_paths(
        probes: &[PanelProbeSpec],
        etc_group_content: Option<&str>,
    ) -> PanelDetectionReport {
        let zmaxadm_members = etc_group_content
            .map(|content| parse_group_members(content, ZMAX_ADMIN_GROUP))
            .unwrap_or_default();
        let has_group_snapshot = etc_group_content.is_some();

        let mut detected = Vec::new();
        let mut group_mappings = Vec::new();

        for probe in probes {
            if probe.install_path.exists() {
                let item = DetectedPanel {
                    panel_type: probe.panel_type,
                    install_path: probe.install_path.clone(),
                    service_user: probe.service_user.clone(),
                    target_group: ZMAX_ADMIN_GROUP.to_string(),
                    adapter_dir: probe.adapter_dir.clone(),
                    default_doc_root_pattern: probe.default_doc_root_pattern.clone(),
                };
                let in_group = if has_group_snapshot {
                    Some(zmaxadm_members.iter().any(|m| m == &probe.service_user))
                } else {
                    None
                };
                group_mappings.push(ServiceGroupMapping {
                    panel_type: probe.panel_type,
                    service_user: probe.service_user.clone(),
                    target_group: ZMAX_ADMIN_GROUP.to_string(),
                    in_zmaxadm_group: in_group,
                });
                detected.push(item);
            }
        }

        let primary = detected
            .first()
            .map(|p| p.panel_type)
            .unwrap_or(PanelType::Standalone);

        PanelDetectionReport {
            primary,
            detected,
            zmaxadm_group: ZMAX_ADMIN_GROUP.to_string(),
            group_mappings,
        }
    }

    /// Verilen kök dizin altındaki standart panel yollarını yoklar (entegre fixture testleri için).
    pub fn detect_under_root(root: &Path, etc_group_content: Option<&str>) -> PanelDetectionReport {
        let probes: Vec<PanelProbeSpec> = Self::default_probe_specs()
            .into_iter()
            .map(|mut spec| {
                let rel = spec
                    .install_path
                    .to_string_lossy()
                    .trim_start_matches('/')
                    .to_string();
                spec.install_path = root.join(rel);
                spec
            })
            .collect();
        Self::detect_with_paths(&probes, etc_group_content)
    }

    /// `zmaxadm` grubuna henüz eklenmemiş servis kullanıcıları için argüman bazlı `usermod` planı üretir.
    pub fn plan_group_membership(report: &PanelDetectionReport) -> Vec<GroupMembershipPlan> {
        report
            .group_mappings
            .iter()
            .filter(|m| m.in_zmaxadm_group != Some(true))
            .map(|m| GroupMembershipPlan {
                service_user: m.service_user.clone(),
                group: m.target_group.clone(),
                binary: "/usr/sbin/usermod".to_string(),
                args: vec![
                    "-aG".to_string(),
                    m.target_group.clone(),
                    m.service_user.clone(),
                ],
            })
            .collect()
    }
}

/// `/etc/group` içeriğinden belirtilen grubun üye listesini ayrıştırır.
pub fn parse_group_members(etc_group_content: &str, group_name: &str) -> Vec<String> {
    for line in etc_group_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split(':');
        let name = parts.next().unwrap_or_default();
        let _passwd = parts.next();
        let _gid = parts.next();
        let members = parts.next().unwrap_or_default();
        if name == group_name {
            return members
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "zmax_panel_detector_{}_{}_{}",
            label,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_plesk_and_maps_psaadm_to_zmaxadm() {
        let root = unique_temp_dir("plesk");
        fs::create_dir_all(root.join("usr/local/psa")).unwrap();

        let etc_group = "root:x:0:\nzmaxadm:x:990:psaadm\n";
        let report = PanelDetector::detect_under_root(&root, Some(etc_group));

        assert_eq!(report.primary, PanelType::Plesk);
        assert_eq!(report.detected.len(), 1);
        assert_eq!(report.detected[0].service_user, "psaadm");
        assert_eq!(report.detected[0].target_group, "zmaxadm");
        assert_eq!(report.group_mappings[0].in_zmaxadm_group, Some(true));
        assert!(PanelDetector::plan_group_membership(&report).is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_directadmin_missing_from_group_and_builds_plan() {
        let root = unique_temp_dir("da");
        fs::create_dir_all(root.join("usr/local/directadmin")).unwrap();

        let etc_group = "root:x:0:\nzmaxadm:x:990:\n";
        let report = PanelDetector::detect_under_root(&root, Some(etc_group));

        assert_eq!(report.primary, PanelType::DirectAdmin);
        assert_eq!(report.group_mappings[0].service_user, "diradmin");
        assert_eq!(report.group_mappings[0].in_zmaxadm_group, Some(false));

        let plans = PanelDetector::plan_group_membership(&report);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].args, vec!["-aG", "zmaxadm", "diradmin"]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_all_supported_panels_and_falls_back_to_standalone() {
        let empty_root = unique_temp_dir("empty");
        let empty_report = PanelDetector::detect_under_root(&empty_root, None);
        assert_eq!(empty_report.primary, PanelType::Standalone);
        assert!(empty_report.detected.is_empty());
        let _ = fs::remove_dir_all(&empty_root);

        let multi_root = unique_temp_dir("multi");
        for rel in [
            "usr/local/cpanel",
            "usr/local/hestia",
            "www/server/panel",
            "usr/local/CyberCP",
        ] {
            fs::create_dir_all(multi_root.join(rel)).unwrap();
        }
        let multi_report = PanelDetector::detect_under_root(&multi_root, None);
        assert_eq!(multi_report.detected.len(), 4);
        assert_eq!(multi_report.primary, PanelType::Cpanel);
        let _ = fs::remove_dir_all(&multi_root);
    }
}
