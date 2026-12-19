use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use crate::core::state::ServerState;
use crate::pipeline::l7_handlers::upstream::{
    TenantEpLimiter, TenantEpSnapshot, GLOBAL_TENANT_EP_LIMITER,
};

/// Arka plan bakım döngüsü tarafından örneklenen anlık kiracı EP ve 508 telemetrisi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpMetricsSample {
    pub active_tenants: usize,
    pub total_active_ep: usize,
    pub total_tenant_508_faults: u64,
    pub global_ep_508_faults: u64,
    pub tenants: Vec<TenantEpSnapshot>,
}

/// Belirtilen `TenantEpLimiter` ve `ServerState` üzerinden kiracı EP ve 508 sayaçlarını örnekler.
pub fn sample_ep_metrics_snapshot_from(
    limiter: &TenantEpLimiter,
    state: &ServerState,
) -> EpMetricsSample {
    let tenants = limiter.snapshot();
    let active_tenants = tenants.iter().filter(|t| t.active_ep > 0).count();
    let total_active_ep = tenants.iter().map(|t| t.active_ep).sum();
    let total_tenant_508_faults = tenants.iter().map(|t| t.ep_508_faults).sum();
    let global_ep_508_faults = state.stats.ep_508_faults.load(Ordering::Relaxed);

    EpMetricsSample {
        active_tenants,
        total_active_ep,
        total_tenant_508_faults,
        global_ep_508_faults,
        tenants,
    }
}

/// Global kiracı EP sınırlayıcısından (`GLOBAL_TENANT_EP_LIMITER`) ve `state.stats.ep_508_faults`
/// sayacından anlık EP özetini okur; aktif yoğunluk veya 508 hatası varsa telemetri günlüğüne yazar.
pub fn sample_ep_metrics_snapshot(state: &ServerState) -> EpMetricsSample {
    let sample = sample_ep_metrics_snapshot_from(&GLOBAL_TENANT_EP_LIMITER, state);
    if sample.total_active_ep > 0
        || sample.total_tenant_508_faults > 0
        || sample.global_ep_508_faults > 0
    {
        println!(
            "[BAKIM/EP] aktif_kiraci={} toplam_aktif_ep={} kiraci_508={} global_508={}",
            sample.active_tenants,
            sample.total_active_ep,
            sample.total_tenant_508_faults,
            sample.global_ep_508_faults
        );
    }
    sample
}

/// Arka plan bellek, havuz ve güvenlik bakım görevini başlatır.
pub fn spawn_background_tasks(state: Arc<ServerState>) {
    let maint_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = maint_state.upstream_pool.purge_expired();
            let _ = maint_state.limiter.read().await.purge_expired();
            let _ = maint_state.ban_manager.list_banned();
            let _ = sample_ep_metrics_snapshot(&maint_state);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::compute_effective_auth;
    use crate::core::state::{RuntimeState, ServerStats};
    use crate::modules_runtime::compile_policies;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::sync::Mutex;
    use std::time::Instant;
    use tokio::sync::RwLock;
    use zmax_config::{LoadedModules, ZMaxConfig};

    fn build_tasks_test_state() -> ServerState {
        let cfg = ZMaxConfig::parse_toml("").unwrap();
        let modules = LoadedModules::default();
        let policies = compile_policies(&cfg, &modules);
        let auth = compute_effective_auth(&cfg);

        ServerState {
            base_dir: PathBuf::from("."),
            cache: zmax_cache::ZMaxCache::new(1024 * 1024, 60),
            limiter: RwLock::new(zmax_security::RateLimiter::new(1000)),
            ban_manager: Arc::new(zmax_security::IpBanManager::new()),
            wp_guard: Arc::new(zmax_security::WpBruteForceGuard::default()),
            basic_auth: Arc::new(zmax_security::BasicAuthManager::new()),
            buffer_pool: Arc::new(zmax_pool::BufferPool::default()),
            upstream_pool: Arc::new(zmax_pool::UpstreamSocketPool::default()),
            runtime: RwLock::new(RuntimeState {
                config: cfg,
                vhosts: Vec::new(),
                modules,
                policies,
                redis_client: None,
                auth,
                conf_path: PathBuf::from("conf/zmax.toml"),
                vhosts_dir: PathBuf::from("conf/vhosts"),
                modules_dir: PathBuf::from("modules"),
            }),
            admin_static_handler: RwLock::new(zmax_static::StaticFileHandler::new(
                PathBuf::from("."),
            )),
            tls: Arc::new(zmax_tls::SniResolver::new()),
            admin_tls: Arc::new(zmax_tls::SniResolver::new()),
            api_tls: Arc::new(zmax_tls::SniResolver::new()),
            log_manager: Arc::new(crate::logger::AsyncLogManager::new(
                PathBuf::from("."),
                PathBuf::from("logs/access.log"),
                PathBuf::from("logs/error.log"),
                250,
                64,
            )),
            htaccess_resolver: Arc::new(zmax_rewrite::HtAccessResolver::new()),
            shutdown: Arc::new(zmax_runtime::ShutdownCoordinator::new()),
            waf_events: Arc::new(zmax_security::waf_events::WafEventStore::new()),
            access_logs: Mutex::new(VecDeque::new()),
            stats: ServerStats {
                start_time: Instant::now(),
                total_requests: AtomicU64::new(0),
                cache_hits: AtomicU64::new(0),
                cache_misses: AtomicU64::new(0),
                ep_508_faults: AtomicU64::new(0),
            },
        }
    }

    #[tokio::test]
    async fn sample_ep_metrics_snapshot_aggregates_tenants_and_global_508_faults() {
        let state = build_tasks_test_state();
        let limiter = TenantEpLimiter::new();

        let _g1 = limiter
            .acquire_or_limit("kiraci-a.test", 1, Duration::from_millis(10))
            .await
            .unwrap();
        let _g2 = limiter
            .acquire_or_limit("kiraci-b.test", 2, Duration::from_millis(10))
            .await
            .unwrap();

        // kiraci-a doluyken 508 hatası üret
        let overflow = limiter
            .acquire_or_limit("kiraci-a.test", 1, Duration::from_millis(5))
            .await;
        assert!(overflow.is_err());
        state.stats.ep_508_faults.fetch_add(1, Ordering::Relaxed);

        let sample = sample_ep_metrics_snapshot_from(&limiter, &state);
        assert_eq!(sample.active_tenants, 2);
        assert_eq!(sample.total_active_ep, 2);
        assert_eq!(sample.total_tenant_508_faults, 1);
        assert_eq!(sample.global_ep_508_faults, 1);
        assert_eq!(sample.tenants.len(), 2);

        // Global kanca fonksiyonunun da paniklemeden `state.stats.ep_508_faults` okuduğunu doğrula
        let global_sample = sample_ep_metrics_snapshot(&state);
        assert_eq!(global_sample.global_ep_508_faults, 1);
    }
}
