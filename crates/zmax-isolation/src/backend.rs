//! Platform soyutlamalı izolasyon yürütme arka ucu (`IsolationBackend`).
//!
//! Linux hedeflerinde gerçek `systemd` + `cgroups v2` + `/proc` + `sysctl` çağrılarını
//! çalıştıran `LinuxBackend`, Windows ve test ortamlarında ise tam durum tutan
//! `MockIsolationBackend` kullanılır.

use crate::cgroup::tenant_slice_cgroup_path;
use crate::lvetop::LveTenantSummary;
use crate::sysctl::SysctlAuditReport;
use crate::systemd::SystemdUnitGenerator;
use crate::tenant_spec::{validate_linux_username, TenantSpec};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

#[cfg(target_os = "linux")]
use crate::cgroup::{read_cgroup_stats_from_dir, CgroupTenantStats};
#[cfg(target_os = "linux")]
use crate::lvetop::{aggregate_tenant_summaries, sample_proc_processes};
#[cfg(target_os = "linux")]
use crate::sysctl::{audit_linux_host, repair_linux_host};
#[cfg(target_os = "linux")]
use crate::systemd::{apply_systemd_units, remove_systemd_units};
#[cfg(target_os = "linux")]
use std::collections::HashMap;

/// Nesne-güvenli (object-safe) async trait dönüş tipi.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// İzolasyon arka ucu hata türleri.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationError {
    Validation(String),
    NotFound(String),
    PermissionDenied(String),
    Io(String),
    Systemd(String),
    Cgroup(String),
    Unsupported(String),
}

impl fmt::Display for IsolationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(msg) => write!(f, "Doğrulama hatası: {}", msg),
            Self::NotFound(msg) => write!(f, "Kayıt bulunamadı: {}", msg),
            Self::PermissionDenied(msg) => write!(f, "Yetki reddedildi: {}", msg),
            Self::Io(msg) => write!(f, "G/Ç hatası: {}", msg),
            Self::Systemd(msg) => write!(f, "Systemd hatası: {}", msg),
            Self::Cgroup(msg) => write!(f, "Cgroup hatası: {}", msg),
            Self::Unsupported(msg) => write!(f, "Desteklenmeyen işlem: {}", msg),
        }
    }
}

impl std::error::Error for IsolationError {}

/// Kiracı izolasyon politikası uygulandıktan sonra dönen özet sonuç.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyTenantResult {
    pub tenant_user: String,
    pub slice_unit: String,
    pub worker_units: Vec<String>,
    pub cgroup_path: PathBuf,
    pub applied_profile: String,
}

/// Evrensel izolasyon arka ucu sözleşmesi.
pub trait IsolationBackend: Send + Sync {
    /// Arka uç tanıtıcı adını döndürür (`"linux"` veya `"mock"`).
    fn backend_name(&self) -> &'static str;

    /// Kiracıya ait slice, worker drop-in ve kaynak kotalarını uygular.
    fn apply_tenant<'a>(
        &'a self,
        spec: &'a TenantSpec,
    ) -> BoxFuture<'a, Result<ApplyTenantResult, IsolationError>>;

    /// Kiracının izolasyon birimlerini ve aktif kayıtlarını kaldırır.
    fn remove_tenant<'a>(
        &'a self,
        tenant_user: &'a str,
    ) -> BoxFuture<'a, Result<(), IsolationError>>;

    /// Kiracının anlık cgroup + `/proc` tabanlı LVE telemetri özetini okur.
    fn read_tenant_stats<'a>(
        &'a self,
        tenant_user: &'a str,
    ) -> BoxFuture<'a, Result<LveTenantSummary, IsolationError>>;

    /// Çekirdek `sysctl` ve `/tmp` bağlama güvenliğini denetler.
    fn audit_sysctl<'a>(&'a self) -> BoxFuture<'a, Result<SysctlAuditReport, IsolationError>>;

    /// Eksik `sysctl` / `/tmp` güvenlik ayarlarını onarır.
    fn repair_sysctl<'a>(&'a self) -> BoxFuture<'a, Result<SysctlAuditReport, IsolationError>>;
}

/// Linux çekirdeği (`cgroups v2`, `systemd`, `/proc`, `sysctl`) üzerinde çalışan gerçek arka uç.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct LinuxBackend {
    tenants: DashMap<String, TenantSpec>,
    block_device: Option<String>,
}

#[cfg(target_os = "linux")]
impl LinuxBackend {
    pub fn new(block_device: Option<String>) -> Self {
        Self {
            tenants: DashMap::new(),
            block_device,
        }
    }
}

#[cfg(target_os = "linux")]
impl IsolationBackend for LinuxBackend {
    fn backend_name(&self) -> &'static str {
        "linux"
    }

    fn apply_tenant<'a>(
        &'a self,
        spec: &'a TenantSpec,
    ) -> BoxFuture<'a, Result<ApplyTenantResult, IsolationError>> {
        Box::pin(async move {
            spec.validate().map_err(IsolationError::Validation)?;
            let units =
                SystemdUnitGenerator::generate_for_tenant(spec, self.block_device.as_deref())
                    .map_err(IsolationError::Systemd)?;

            let units_clone = units.clone();
            tokio::task::spawn_blocking(move || apply_systemd_units(&units_clone))
                .await
                .map_err(|e| IsolationError::Systemd(format!("Görev panikledi: {}", e)))?
                .map_err(IsolationError::Systemd)?;

            let cgroup_path =
                tenant_slice_cgroup_path(&spec.tenant_user).map_err(IsolationError::Cgroup)?;
            self.tenants.insert(spec.tenant_user.clone(), spec.clone());

            Ok(ApplyTenantResult {
                tenant_user: spec.tenant_user.clone(),
                slice_unit: units.slice_unit_name,
                worker_units: units
                    .worker_units
                    .into_iter()
                    .map(|w| w.service_unit_name)
                    .collect(),
                cgroup_path,
                applied_profile: spec.limits.profile.clone(),
            })
        })
    }

    fn remove_tenant<'a>(
        &'a self,
        tenant_user: &'a str,
    ) -> BoxFuture<'a, Result<(), IsolationError>> {
        Box::pin(async move {
            validate_linux_username(tenant_user).map_err(IsolationError::Validation)?;
            let user_owned = tenant_user.to_string();
            tokio::task::spawn_blocking(move || remove_systemd_units(&user_owned))
                .await
                .map_err(|e| IsolationError::Systemd(format!("Görev panikledi: {}", e)))?
                .map_err(IsolationError::Systemd)?;

            self.tenants.remove(tenant_user);
            Ok(())
        })
    }

    fn read_tenant_stats<'a>(
        &'a self,
        tenant_user: &'a str,
    ) -> BoxFuture<'a, Result<LveTenantSummary, IsolationError>> {
        Box::pin(async move {
            validate_linux_username(tenant_user).map_err(IsolationError::Validation)?;
            let spec = self
                .tenants
                .get(tenant_user)
                .map(|r| r.value().clone())
                .ok_or_else(|| {
                    IsolationError::NotFound(format!(
                        "Kiracı '{}' etkin bellekte bulunamadı",
                        tenant_user
                    ))
                })?;

            let cg_path = tenant_slice_cgroup_path(tenant_user).map_err(IsolationError::Cgroup)?;
            let user_owned = tenant_user.to_string();

            tokio::task::spawn_blocking(move || {
                let mut uid_map = HashMap::new();
                uid_map.insert(spec.tenant_uid, user_owned.clone());
                let samples = sample_proc_processes(&uid_map).unwrap_or_default();

                let mut cgroups: HashMap<String, CgroupTenantStats> = HashMap::new();
                if cg_path.exists() {
                    if let Ok(cg) = read_cgroup_stats_from_dir(&cg_path) {
                        cgroups.insert(user_owned.clone(), cg);
                    }
                }

                let mut specs = HashMap::new();
                specs.insert(user_owned.clone(), spec);
                let empty_u32 = HashMap::new();
                let empty_u64 = HashMap::new();

                let mut list =
                    aggregate_tenant_summaries(&samples, &specs, &cgroups, &empty_u32, &empty_u64);
                list.pop().ok_or_else(|| {
                    IsolationError::NotFound(format!(
                        "Kiracı '{}' istatistiği üretilemedi",
                        user_owned
                    ))
                })
            })
            .await
            .map_err(|e| IsolationError::Io(format!("Görev panikledi: {}", e)))?
        })
    }

    fn audit_sysctl<'a>(&'a self) -> BoxFuture<'a, Result<SysctlAuditReport, IsolationError>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(audit_linux_host)
                .await
                .map_err(|e| IsolationError::Io(format!("Görev panikledi: {}", e)))
        })
    }

    fn repair_sysctl<'a>(&'a self) -> BoxFuture<'a, Result<SysctlAuditReport, IsolationError>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(repair_linux_host)
                .await
                .map_err(|e| IsolationError::Io(format!("Görev panikledi: {}", e)))
        })
    }
}

/// Windows geliştirme ve otomatik test ortamları için tam durum tutan bellek-içi sahte arka uç.
#[derive(Debug)]
pub struct MockIsolationBackend {
    tenants: DashMap<String, TenantSpec>,
    stats: DashMap<String, LveTenantSummary>,
    sysctl_state: RwLock<SysctlAuditReport>,
    apply_calls: AtomicU64,
    remove_calls: AtomicU64,
}

impl Default for MockIsolationBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockIsolationBackend {
    /// Varsayılan sağlıklı sysctl durumu ile yeni `MockIsolationBackend` oluşturur.
    pub fn new() -> Self {
        Self {
            tenants: DashMap::new(),
            stats: DashMap::new(),
            sysctl_state: RwLock::new(SysctlAuditReport::healthy_default()),
            apply_calls: AtomicU64::new(0),
            remove_calls: AtomicU64::new(0),
        }
    }

    /// Test senaryoları için başlangıç `sysctl` durumunu ayarlar.
    pub fn set_mock_sysctl(&self, report: SysctlAuditReport) {
        if let Ok(mut guard) = self.sysctl_state.write() {
            *guard = report;
        }
    }

    /// Test senaryoları için belirli bir kiracının mock LVE özetini günceller.
    pub fn set_mock_stats(&self, tenant_user: &str, summary: LveTenantSummary) {
        self.stats.insert(tenant_user.to_string(), summary);
    }

    /// Bellekte kayıtlı tüm kiracıların listesini döndürür.
    pub fn list_tenants(&self) -> Vec<TenantSpec> {
        self.tenants.iter().map(|r| r.value().clone()).collect()
    }

    /// Bellekte kayıtlı tekil kiracı sözleşmesini döndürür.
    pub fn get_tenant(&self, tenant_user: &str) -> Option<TenantSpec> {
        self.tenants.get(tenant_user).map(|r| r.value().clone())
    }

    /// `apply_tenant` çağrı sayacını döndürür.
    pub fn apply_count(&self) -> u64 {
        self.apply_calls.load(Ordering::Relaxed)
    }

    /// `remove_tenant` çağrı sayacını döndürür.
    pub fn remove_count(&self) -> u64 {
        self.remove_calls.load(Ordering::Relaxed)
    }
}

impl IsolationBackend for MockIsolationBackend {
    fn backend_name(&self) -> &'static str {
        "mock"
    }

    fn apply_tenant<'a>(
        &'a self,
        spec: &'a TenantSpec,
    ) -> BoxFuture<'a, Result<ApplyTenantResult, IsolationError>> {
        Box::pin(async move {
            spec.validate().map_err(IsolationError::Validation)?;
            let units = SystemdUnitGenerator::generate_for_tenant(spec, None)
                .map_err(IsolationError::Systemd)?;
            let cgroup_path =
                tenant_slice_cgroup_path(&spec.tenant_user).map_err(IsolationError::Cgroup)?;

            self.tenants.insert(spec.tenant_user.clone(), spec.clone());
            self.stats
                .entry(spec.tenant_user.clone())
                .and_modify(|existing| {
                    existing.mem_max_bytes = spec.limits.mem_max_mb.saturating_mul(1024 * 1024);
                    existing.pids_max = spec.limits.nproc_max;
                    existing.entry_processes_limit = spec.limits.entry_processes;
                })
                .or_insert_with(|| LveTenantSummary {
                    tenant_user: spec.tenant_user.clone(),
                    tenant_uid: spec.tenant_uid,
                    cpu_usage_percent: 0.0,
                    cpu_throttled_usec: 0,
                    mem_current_bytes: 0,
                    mem_max_bytes: spec.limits.mem_max_mb.saturating_mul(1024 * 1024),
                    oom_kills: 0,
                    io_read_bytes: 0,
                    io_write_bytes: 0,
                    pids_current: 0,
                    pids_max: spec.limits.nproc_max,
                    entry_processes_active: 0,
                    entry_processes_limit: spec.limits.entry_processes,
                    ep_508_faults: 0,
                    top_processes: Vec::new(),
                });

            self.apply_calls.fetch_add(1, Ordering::Relaxed);

            Ok(ApplyTenantResult {
                tenant_user: spec.tenant_user.clone(),
                slice_unit: units.slice_unit_name,
                worker_units: units
                    .worker_units
                    .into_iter()
                    .map(|w| w.service_unit_name)
                    .collect(),
                cgroup_path,
                applied_profile: spec.limits.profile.clone(),
            })
        })
    }

    fn remove_tenant<'a>(
        &'a self,
        tenant_user: &'a str,
    ) -> BoxFuture<'a, Result<(), IsolationError>> {
        Box::pin(async move {
            validate_linux_username(tenant_user).map_err(IsolationError::Validation)?;
            let removed = self.tenants.remove(tenant_user);
            self.stats.remove(tenant_user);
            if removed.is_none() {
                return Err(IsolationError::NotFound(format!(
                    "Kiracı '{}' bulunamadı",
                    tenant_user
                )));
            }
            self.remove_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
    }

    fn read_tenant_stats<'a>(
        &'a self,
        tenant_user: &'a str,
    ) -> BoxFuture<'a, Result<LveTenantSummary, IsolationError>> {
        Box::pin(async move {
            validate_linux_username(tenant_user).map_err(IsolationError::Validation)?;
            self.stats
                .get(tenant_user)
                .map(|r| r.value().clone())
                .ok_or_else(|| {
                    IsolationError::NotFound(format!(
                        "Kiracı '{}' için LVE istatistiği bulunamadı",
                        tenant_user
                    ))
                })
        })
    }

    fn audit_sysctl<'a>(&'a self) -> BoxFuture<'a, Result<SysctlAuditReport, IsolationError>> {
        Box::pin(async move {
            let guard = self
                .sysctl_state
                .read()
                .map_err(|_| IsolationError::Io("Mock sysctl kilidi bozuldu".to_string()))?;
            Ok(guard.clone())
        })
    }

    fn repair_sysctl<'a>(&'a self) -> BoxFuture<'a, Result<SysctlAuditReport, IsolationError>> {
        Box::pin(async move {
            let mut guard = self
                .sysctl_state
                .write()
                .map_err(|_| IsolationError::Io("Mock sysctl kilidi bozuldu".to_string()))?;

            let mut repaired_keys = Vec::new();
            for check in &guard.checks {
                if !check.passed {
                    repaired_keys.push(check.key.clone());
                }
            }
            let mut updated = SysctlAuditReport::healthy_default();
            updated.repaired_keys = repaired_keys;
            *guard = updated.clone();
            Ok(updated)
        })
    }
}

/// Çalışma platformuna göre varsayılan `IsolationBackend` örneğini oluşturur.
pub fn create_default_backend() -> Arc<dyn IsolationBackend> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxBackend::new(None))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Arc::new(MockIsolationBackend::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysctl::audit_from_snapshots;
    use crate::tenant_spec::{PanelType, TenantDomainSpec, TenantLimitsSpec};

    fn valid_spec() -> TenantSpec {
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
            db_users: vec!["web101_wp".to_string()],
        }
    }

    #[tokio::test]
    async fn mock_backend_applies_reads_and_removes_tenant() {
        let backend = MockIsolationBackend::new();
        let spec = valid_spec();

        let applied = backend.apply_tenant(&spec).await.unwrap();
        assert_eq!(applied.tenant_user, "web101");
        assert_eq!(applied.slice_unit, "zmax-tenant-web101.slice");
        assert_eq!(applied.worker_units, vec!["zmax-lsphp@web101.service"]);
        assert_eq!(backend.apply_count(), 1);
        assert_eq!(backend.list_tenants().len(), 1);

        let stats = backend.read_tenant_stats("web101").await.unwrap();
        assert_eq!(stats.entry_processes_limit, 20);
        assert_eq!(stats.pids_max, 64);

        backend.remove_tenant("web101").await.unwrap();
        assert_eq!(backend.remove_count(), 1);
        assert!(backend.list_tenants().is_empty());
        assert!(matches!(
            backend.read_tenant_stats("web101").await,
            Err(IsolationError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn mock_backend_rejects_invalid_spec_and_missing_remove() {
        let backend = MockIsolationBackend::new();
        let mut bad = valid_spec();
        bad.tenant_user = "root".to_string();

        assert!(matches!(
            backend.apply_tenant(&bad).await,
            Err(IsolationError::Validation(_))
        ));
        assert!(matches!(
            backend.remove_tenant("nonexistent").await,
            Err(IsolationError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn mock_backend_audits_and_repairs_sysctl() {
        let backend = MockIsolationBackend::new();
        let unhealthy = audit_from_snapshots(Some("0"), Some("1"), "/dev/sda1 / ext4 rw 0 0\n");
        assert!(!unhealthy.healthy);
        backend.set_mock_sysctl(unhealthy);

        let audit = backend.audit_sysctl().await.unwrap();
        assert!(!audit.healthy);

        let repaired = backend.repair_sysctl().await.unwrap();
        assert!(repaired.healthy);
        assert!(repaired
            .repaired_keys
            .contains(&"fs.protected_symlinks".to_string()));
        assert!(repaired.repaired_keys.contains(&"mount:/tmp".to_string()));
    }
}
