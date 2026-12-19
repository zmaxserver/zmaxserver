//! # eBPF / Tetragon Çekirdek Seviyesi Savunma Politikaları
//!
//! Linux 5.8+ / BTF / LSM / cgroup-skb tespit modeli, Tetragon `TracingPolicy` YAML üretimi
//! (`php-fpm` / `lsphp` süreçlerinden `/bin/sh`, `curl`, `wget`, `nc` türetme ve vhost dışı
//! `.env` / `wp-config.php` okuma `SIGKILL` engellemesi), `EbpfAuditEvent` olay kaydı ve
//! BTF/Tetragon yokluğunda `seccomp + nftables` güvenli geri dönüş (fallback) planı sağlar.

use crate::cage::PHP_WORKER_SECCOMP_PROFILE;
use crate::tenant_spec::{contains_shell_metachar, validate_cli_binary_name, validate_safe_abs_path, validate_safe_identifier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// eBPF politika uygulama modu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EbpfPolicyMode {
    Audit,
    Enforce,
    Disabled,
}

impl EbpfPolicyMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "audit" => Ok(Self::Audit),
            "enforce" => Ok(Self::Enforce),
            "disabled" | "off" => Ok(Self::Disabled),
            other => Err(format!("Geçersiz eBPF modu: {}", other)),
        }
    }
}

/// eBPF kural kategorileri.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfRuleKind {
    ExecveBlock,
    PtraceBlock,
    RawSocketBlock,
    SensitivePathRead,
}

/// Tetragon politika tanımı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TetragonPolicySpec {
    pub policy_id: String,
    pub mode: EbpfPolicyMode,
    pub rules: Vec<EbpfRuleKind>,
    pub target_cgroup_prefix: String,
    #[serde(default = "default_parent_binaries")]
    pub monitored_parents: Vec<String>,
    #[serde(default = "default_blocked_children")]
    pub blocked_child_binaries: Vec<String>,
    #[serde(default = "default_sensitive_files")]
    pub sensitive_filenames: Vec<String>,
    #[serde(default)]
    pub allowed_vhost_root: Option<String>,
}

/// Kurumsal API uyumluluğu için eBPF politika spesifikasyonu takma adı.
pub type EbpfPolicySpec = TetragonPolicySpec;

fn default_parent_binaries() -> Vec<String> {
    vec![
        "/usr/sbin/php-fpm".to_string(),
        "/usr/local/lsws/lsphp84/bin/lsphp".to_string(),
    ]
}

fn default_blocked_children() -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "/usr/bin/curl".to_string(),
        "/usr/bin/wget".to_string(),
        "/usr/bin/nc".to_string(),
    ]
}

fn default_sensitive_files() -> Vec<String> {
    vec![".env".to_string(), "wp-config.php".to_string()]
}

impl Default for TetragonPolicySpec {
    fn default() -> Self {
        Self {
            policy_id: "default_php_hardening".to_string(),
            mode: EbpfPolicyMode::Enforce,
            rules: vec![
                EbpfRuleKind::ExecveBlock,
                EbpfRuleKind::SensitivePathRead,
            ],
            target_cgroup_prefix: "/sys/fs/cgroup/zmax.slice".to_string(),
            monitored_parents: default_parent_binaries(),
            blocked_child_binaries: default_blocked_children(),
            sensitive_filenames: default_sensitive_files(),
            allowed_vhost_root: None,
        }
    }
}

impl TetragonPolicySpec {
    /// Politika kimliği, cgroup öneki, ikili listeleri ve vhost kökünü doğrular.
    pub fn validate(&self) -> Result<(), String> {
        validate_safe_identifier("policy_id", &self.policy_id)?;
        if self.target_cgroup_prefix.contains("..")
            || contains_shell_metachar(&self.target_cgroup_prefix)
        {
            return Err("cgroup öneki yol geçişi veya güvensiz karakter içeremez".to_string());
        }
        if self.rules.is_empty() && self.mode != EbpfPolicyMode::Disabled {
            return Err("Aktif eBPF politikası en az bir kural içermelidir".to_string());
        }
        for parent in &self.monitored_parents {
            validate_safe_abs_path("monitored_parent", parent)?;
        }
        for child in &self.blocked_child_binaries {
            if child.starts_with('/') {
                validate_safe_abs_path("blocked_child_binary", child)?;
            } else {
                validate_cli_binary_name(child)?;
            }
        }
        for fname in &self.sensitive_filenames {
            if fname.is_empty()
                || fname.contains("..")
                || fname.contains('/')
                || contains_shell_metachar(fname)
            {
                return Err(format!("Geçersiz hassas dosya adı: {}", fname));
            }
        }
        if let Some(ref vhost) = self.allowed_vhost_root {
            validate_safe_abs_path("allowed_vhost_root", vhost)?;
        }
        Ok(())
    }
}

/// Çekirdek / BTF / LSM / cgroup-skb uyumluluk raporu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfCapabilityReport {
    pub supported_platform: bool,
    pub kernel_release: String,
    pub btf_available: bool,
    pub lsm_bpf_enabled: bool,
    pub cgroup_skb_supported: bool,
    pub tetragon_socket_present: bool,
    pub active_policies: usize,
    pub fallback_required: bool,
}

/// Kurumsal API uyumluluğu için eBPF yetenek modeli takma adı.
pub type EbpfCapabilities = EbpfCapabilityReport;

/// eBPF / Tetragon denetim olay bildirimi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfAlertEvent {
    pub policy_id: String,
    pub tenant_id: String,
    pub rule: EbpfRuleKind,
    pub process_name: String,
    pub parent_process: Option<String>,
    pub target_path: Option<String>,
    pub action_taken: String,
    pub timestamp_unix: u64,
}

/// Kurumsal API uyumluluğu için denetim olayı takma adı.
pub type EbpfAuditEvent = EbpfAlertEvent;

/// BTF / Tetragon bulunmadığında üretilen `seccomp + nftables` güvenli geri dönüş planı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfFallbackPlan {
    pub reason: String,
    pub seccomp_profile: String,
    pub nftables_ruleset: String,
    pub block_raw_sockets: bool,
    pub block_php_execve: bool,
}

/// eBPF / Tetragon politika yöneticisi.
#[derive(Debug, Clone, Default)]
pub struct EbpfManager {
    policies: BTreeMap<String, TetragonPolicySpec>,
    events: Vec<EbpfAlertEvent>,
}

impl EbpfManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Politikayı doğrular ve kaydeder.
    pub fn apply_policy(&mut self, spec: TetragonPolicySpec) -> Result<TetragonPolicySpec, String> {
        spec.validate()?;
        self.policies.insert(spec.policy_id.clone(), spec.clone());
        Ok(spec)
    }

    pub fn list_policies(&self) -> Vec<TetragonPolicySpec> {
        self.policies.values().cloned().collect()
    }

    pub fn record_event(&mut self, ev: EbpfAlertEvent) {
        if self.events.len() >= 256 {
            self.events.remove(0);
        }
        self.events.push(ev);
    }

    pub fn recent_events(&self) -> &[EbpfAlertEvent] {
        &self.events
    }

    /// Tetragon Kubernetes/Linux `TracingPolicy` YAML çıktısını üretir.
    ///
    /// `php-fpm`/`lsphp` süreçlerinden `/bin/sh`, `curl`, `wget`, `nc` türetme ve
    /// vhost dışı `.env`/`wp-config.php` okuma girişimleri için `Sigkill` aksiyonu üretir.
    pub fn render_tracing_policy_yaml(&self, policy_id: &str) -> Result<String, String> {
        let spec = self
            .policies
            .get(policy_id)
            .ok_or_else(|| format!("Politika bulunamadı: {}", policy_id))?;
        let action = match spec.mode {
            EbpfPolicyMode::Enforce => "Sigkill",
            EbpfPolicyMode::Audit | EbpfPolicyMode::Disabled => "Post",
        };
        let mut yaml = format!(
            "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: zmax-{}\nspec:\n  kprobes:\n",
            spec.policy_id
        );
        for rule in &spec.rules {
            match rule {
                EbpfRuleKind::ExecveBlock => {
                    yaml.push_str("    - call: \"sys_execve\"\n      syscall: true\n      args:\n        - index: 0\n          type: \"string\"\n      selectors:\n");
                    if !spec.monitored_parents.is_empty() {
                        yaml.push_str("        - matchBinaries:\n            - operator: \"In\"\n              values:\n");
                        for p in &spec.monitored_parents {
                            yaml.push_str(&format!("                - \"{}\"\n", p));
                        }
                    } else {
                        yaml.push_str("        - matchArgs:\n");
                    }
                    if !spec.blocked_child_binaries.is_empty() {
                        yaml.push_str("          matchArgs:\n            - index: 0\n              operator: \"In\"\n              values:\n");
                        for b in &spec.blocked_child_binaries {
                            yaml.push_str(&format!("                - \"{}\"\n", b));
                        }
                    }
                    yaml.push_str(&format!(
                        "          matchActions:\n            - action: \"{}\"\n",
                        action
                    ));
                }
                EbpfRuleKind::PtraceBlock => {
                    yaml.push_str(&format!(
                        "    - call: \"sys_ptrace\"\n      syscall: true\n      selectors:\n        - matchActions:\n            - action: \"{}\"\n",
                        action
                    ));
                }
                EbpfRuleKind::RawSocketBlock => {
                    yaml.push_str(&format!(
                        "    - call: \"security_socket_create\"\n      syscall: false\n      selectors:\n        - matchActions:\n            - action: \"{}\"\n",
                        action
                    ));
                }
                EbpfRuleKind::SensitivePathRead => {
                    yaml.push_str("    - call: \"security_file_open\"\n      syscall: false\n      args:\n        - index: 0\n          type: \"file\"\n      selectors:\n        - matchArgs:\n            - index: 0\n              operator: \"Postfix\"\n              values:\n");
                    for f in &spec.sensitive_filenames {
                        yaml.push_str(&format!("                - \"/{}\"\n", f));
                    }
                    if let Some(ref vhost) = spec.allowed_vhost_root {
                        yaml.push_str(&format!(
                            "            - index: 0\n              operator: \"NotPrefix\"\n              values:\n                - \"{}/\"\n",
                            vhost.trim_end_matches('/')
                        ));
                    }
                    yaml.push_str(&format!(
                        "          matchActions:\n            - action: \"{}\"\n",
                        action
                    ));
                }
            }
        }
        Ok(yaml)
    }

    /// Sistem kernel/BTF/LSM/cgroup-skb yetenek raporunu döner.
    pub fn probe_capabilities(&self) -> EbpfCapabilityReport {
        #[cfg(target_os = "linux")]
        let (kernel_release, btf, lsm_bpf, cgroup_skb, tetragon) = {
            let kr = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            let btf_ok = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
            let lsm_ok = std::fs::read_to_string("/sys/kernel/security/lsm")
                .map(|s| s.split(',').any(|m| m.trim() == "bpf"))
                .unwrap_or(false);
            let cg_ok = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
            let tet_ok = std::path::Path::new("/var/run/cilium/tetragon/tetragon.sock").exists();
            (kr, btf_ok, lsm_ok, cg_ok, tet_ok)
        };
        #[cfg(not(target_os = "linux"))]
        let (kernel_release, btf, lsm_bpf, cgroup_skb, tetragon) = (
            format!("{}-non-linux", std::env::consts::OS),
            false,
            false,
            false,
            false,
        );

        let fallback_required = !(cfg!(target_os = "linux") && btf && tetragon);

        EbpfCapabilityReport {
            supported_platform: cfg!(target_os = "linux"),
            kernel_release,
            btf_available: btf,
            lsm_bpf_enabled: lsm_bpf,
            cgroup_skb_supported: cgroup_skb,
            tetragon_socket_present: tetragon,
            active_policies: self
                .policies
                .values()
                .filter(|p| p.mode != EbpfPolicyMode::Disabled)
                .count(),
            fallback_required,
        }
    }

    /// BTF / Tetragon olmadığında kiracı için `seccomp + nftables` fallback planı üretir.
    pub fn build_fallback_plan(
        &self,
        cap: &EbpfCapabilities,
        tenant_uid: u32,
    ) -> Result<EbpfFallbackPlan, String> {
        if tenant_uid == 0 {
            return Err("root UID (0) için eBPF fallback kuralı üretilemez".to_string());
        }
        let reason = if !cap.supported_platform {
            "Linux dışı platform: kullanıcı alanı seccomp+nftables planı üretildi".to_string()
        } else if !cap.btf_available {
            "Çekirdek BTF (/sys/kernel/btf/vmlinux) bulunamadı: seccomp+nftables fallback aktif"
                .to_string()
        } else if !cap.tetragon_socket_present {
            "Tetragon soketi bulunamadı: seccomp+nftables fallback aktif".to_string()
        } else {
            "Tetragon etkin; yedek seccomp+nftables derin savunma profili hazır".to_string()
        };

        let nftables_ruleset = format!(
            "table inet zmax_ebpf_fallback_{uid} {{\n\
  chain output {{\n\
    type filter hook output priority 0; policy accept;\n\
    meta skuid {uid} tcp dport {{ 25, 465, 587 }} drop\n\
    meta skuid {uid} ip protocol icmp drop\n\
  }}\n\
}}\n",
            uid = tenant_uid
        );

        Ok(EbpfFallbackPlan {
            reason,
            seccomp_profile: PHP_WORKER_SECCOMP_PROFILE.to_string(),
            nftables_ruleset,
            block_raw_sockets: true,
            block_php_execve: true,
        })
    }

    /// Tetragon mevcutsa `TracingPolicy` YAML'ını canlı uygular; BTF/Tetragon yoksa
    /// otomatik olarak `nftables` fallback kurallarını çekirdeğe yazar (`shell=false`).
    pub fn apply_ebpf_or_fallback_live(
        &self,
        policy_id: &str,
        tenant_uid: u32,
        dry_run: bool,
    ) -> Result<EbpfLiveResult, String> {
        let yaml = self.render_tracing_policy_yaml(policy_id)?;
        let cap = self.probe_capabilities();
        let fallback = self.build_fallback_plan(&cap, tenant_uid)?;
        let yaml_path = format!("/etc/tetragon/tetragon.tp.d/zmax-{}.yaml", policy_id);

        if dry_run {
            return Ok(EbpfLiveResult {
                policy_id: policy_id.to_string(),
                mode_used: if cap.fallback_required {
                    "nftables_seccomp_fallback".to_string()
                } else {
                    "tetragon_ebpf".to_string()
                },
                yaml_path,
                applied: false,
                dry_run: true,
                message: format!("dry-run: {}", fallback.reason),
            });
        }

        #[cfg(target_os = "linux")]
        {
            if !cap.fallback_required {
                if let Some(p) = std::path::Path::new(&yaml_path).parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                std::fs::write(&yaml_path, &yaml)
                    .map_err(|e| format!("Tetragon YAML yazılamadı ({}): {}", yaml_path, e))?;
                let st = std::process::Command::new("tetra")
                    .args(["tracingpolicy", "add", &yaml_path])
                    .status()
                    .map_err(|e| format!("tetra tracingpolicy add hatası: {}", e))?;
                if !st.success() {
                    return Err(format!("tetra tracingpolicy add başarısız: {}", st));
                }
                return Ok(EbpfLiveResult {
                    policy_id: policy_id.to_string(),
                    mode_used: "tetragon_ebpf".to_string(),
                    yaml_path,
                    applied: true,
                    dry_run: false,
                    message: "Tetragon eBPF TracingPolicy çekirdeğe yüklendi".to_string(),
                });
            }

            // Fallback: nftables kuralını stdin üzerinden atomik uygula
            use std::io::Write;
            let mut child = std::process::Command::new("nft")
                .args(["-f", "-"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| format!("nft çalıştırılamadı (nftables kurulu mu?): {}", e))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(fallback.nftables_ruleset.as_bytes())
                    .map_err(|e| format!("nft stdin yazma hatası: {}", e))?;
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("nft çıkış beklenirken hata: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "nft fallback kuralı başarısız: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            return Ok(EbpfLiveResult {
                policy_id: policy_id.to_string(),
                mode_used: "nftables_seccomp_fallback".to_string(),
                yaml_path,
                applied: true,
                dry_run: false,
                message: format!("BTF/Tetragon yok — nftables fallback uygulandı ({})", fallback.reason),
            });
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&yaml, &fallback);
            Ok(EbpfLiveResult {
                policy_id: policy_id.to_string(),
                mode_used: "nftables_seccomp_fallback".to_string(),
                yaml_path,
                applied: false,
                dry_run: false,
                message: "Linux dışı platform: eBPF/nftables canlı uygulanmadı".to_string(),
            })
        }
    }
}

/// eBPF / Tetragon veya nftables fallback canlı uygulama sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfLiveResult {
    pub policy_id: String,
    pub mode_used: String,
    pub yaml_path: String,
    pub applied: bool,
    pub dry_run: bool,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_policy_and_render_tetragon_yaml() {
        let mut mgr = EbpfManager::new();
        let spec = EbpfPolicySpec {
            policy_id: "php_hardening".to_string(),
            mode: EbpfPolicyMode::Enforce,
            rules: vec![
                EbpfRuleKind::ExecveBlock,
                EbpfRuleKind::PtraceBlock,
                EbpfRuleKind::SensitivePathRead,
            ],
            target_cgroup_prefix: "/sys/fs/cgroup/zmax.slice".to_string(),
            monitored_parents: vec![
                "/usr/sbin/php-fpm".to_string(),
                "/usr/local/lsws/lsphp84/bin/lsphp".to_string(),
            ],
            blocked_child_binaries: vec![
                "/bin/sh".to_string(),
                "/usr/bin/curl".to_string(),
                "/usr/bin/wget".to_string(),
                "/usr/bin/nc".to_string(),
            ],
            sensitive_filenames: vec![".env".to_string(), "wp-config.php".to_string()],
            allowed_vhost_root: Some("/var/www/vhosts/example.com".to_string()),
        };
        mgr.apply_policy(spec).unwrap();
        let yaml = mgr.render_tracing_policy_yaml("php_hardening").unwrap();
        assert!(yaml.contains("sys_execve"));
        assert!(yaml.contains("/usr/sbin/php-fpm"));
        assert!(yaml.contains("/usr/bin/curl"));
        assert!(yaml.contains("security_file_open"));
        assert!(yaml.contains("/.env"));
        assert!(yaml.contains("/wp-config.php"));
        assert!(yaml.contains("NotPrefix"));
        assert!(yaml.contains("Sigkill"));
    }

    #[test]
    fn test_fallback_seccomp_nftables_and_validation() {
        let mgr = EbpfManager::new();
        let caps = EbpfCapabilities {
            supported_platform: true,
            kernel_release: "6.8.0".to_string(),
            btf_available: false,
            lsm_bpf_enabled: false,
            cgroup_skb_supported: true,
            tetragon_socket_present: false,
            active_policies: 1,
            fallback_required: true,
        };
        let plan = mgr.build_fallback_plan(&caps, 1001).unwrap();
        assert_eq!(plan.seccomp_profile, PHP_WORKER_SECCOMP_PROFILE);
        assert!(plan.nftables_ruleset.contains("meta skuid 1001"));
        assert!(plan.block_php_execve);
        assert!(mgr.build_fallback_plan(&caps, 0).is_err());

        let bad = TetragonPolicySpec {
            policy_id: "empty".to_string(),
            mode: EbpfPolicyMode::Enforce,
            rules: vec![],
            target_cgroup_prefix: "/sys/fs/cgroup/zmax.slice".to_string(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn test_apply_ebpf_or_fallback_live_dry_run() {
        let mut mgr = EbpfManager::new();
        let spec = TetragonPolicySpec {
            policy_id: "live_fb".to_string(),
            mode: EbpfPolicyMode::Enforce,
            ..Default::default()
        };
        mgr.apply_policy(spec).unwrap();
        let rep = mgr.apply_ebpf_or_fallback_live("live_fb", 1001, true).unwrap();
        assert!(rep.dry_run);
        assert!(!rep.applied);
        assert_eq!(rep.policy_id, "live_fb");
    }
}
