//! L7 — Upstream Katmanı
//! Arka uç havuzu, yük dengeleme (`UpstreamBalancer`), PHP backend haritası,
//! bağlantı semaforları ve kiracı bazlı dinamik Entry Process (`TenantEpLimiter`) denetimi.

pub use zmax_pool::{LbPolicy, UpstreamBalancer};

use dashmap::DashMap;
use serde::Serialize;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};

/// Arka uç adreslerine göre eşzamanlı istek sınırını denetleyen semafor haritası.
#[derive(Clone, Default)]
pub struct BackendSemaphores {
    semaphores: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
}

/// Global arka uç semafor yöneticisi (ZMX-002: PHP-FPM aşırı yük ve boğulma kalkanı)
pub static GLOBAL_BACKEND_SEMAPHORES: LazyLock<BackendSemaphores> =
    LazyLock::new(BackendSemaphores::new);

impl BackendSemaphores {
    pub fn new() -> Self {
        Self {
            semaphores: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Belirtilen arka uç adresi için semafor döner veya sınır değeriyle oluşturur.
    pub fn get_or_create(&self, addr: &str, max_conns: usize) -> Arc<Semaphore> {
        let mut map = self.semaphores.lock().unwrap_or_else(|p| p.into_inner());
        map.entry(addr.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(max_conns.max(1))))
            .clone()
    }
}

/// Kiracı/vHost Entry Process (EP) sınırı aşıldığında dönülen hata bilgisi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpLimitExceeded {
    /// Etkin eşzamanlı EP limiti.
    pub limit: usize,
    /// Aşım anındaki aktif eşzamanlı EP sayısı.
    pub active: usize,
}

impl fmt::Display for EpLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Kiraci EP siniri asildi (aktif: {}, limit: {})",
            self.active, self.limit
        )
    }
}

impl std::error::Error for EpLimitExceeded {}

/// A10 API ve canlı `lvetop` telemetrisi için kiracı bazlı anlık EP özeti.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TenantEpSnapshot {
    pub tenant_key: String,
    pub active_ep: usize,
    pub max_ep: usize,
    pub total_requests: u64,
    pub ep_508_faults: u64,
}

#[derive(Debug)]
struct TenantSlotState {
    active_ep: usize,
    max_ep: usize,
}

#[derive(Debug)]
struct TenantBucket {
    state: Mutex<TenantSlotState>,
    notify: Notify,
    total_requests: AtomicU64,
    ep_508_faults: AtomicU64,
}

impl TenantBucket {
    fn new(max_ep: usize) -> Self {
        Self {
            state: Mutex::new(TenantSlotState {
                active_ep: 0,
                max_ep: max_ep.max(1),
            }),
            notify: Notify::new(),
            total_requests: AtomicU64::new(0),
            ep_508_faults: AtomicU64::new(0),
        }
    }
}

/// Kiracı EP izni; `Drop` edildiğinde aktif EP sayacını güvenli biçimde düşürür
/// ve kuyrukta bekleyen görevleri uyandırır.
#[derive(Debug)]
pub struct TenantEpGuard {
    bucket: Arc<TenantBucket>,
}

impl Drop for TenantEpGuard {
    fn drop(&mut self) {
        {
            let mut st = self
                .bucket
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            st.active_ep = st.active_ep.saturating_sub(1);
        }
        self.bucket.notify.notify_waiters();
    }
}

/// Kiracı/vHost bazlı, reload sırasında `entry_processes` değişimlerini
/// mevcut izinleri bozmadan dinamik uygulayan EP sınırlayıcısı.
#[derive(Clone, Default)]
pub struct TenantEpLimiter {
    buckets: Arc<DashMap<String, Arc<TenantBucket>>>,
}

/// Global kiracı/vHost EP sınırlayıcısı (HTTP 508 Resource Limit Is Reached koruması).
pub static GLOBAL_TENANT_EP_LIMITER: LazyLock<TenantEpLimiter> =
    LazyLock::new(TenantEpLimiter::new);

impl TenantEpLimiter {
    /// Boş bir `TenantEpLimiter` oluşturur.
    pub fn new() -> Self {
        Self {
            buckets: Arc::new(DashMap::new()),
        }
    }

    fn normalize_key(tenant_key: &str) -> String {
        let trimmed = tenant_key.trim();
        if trimmed.is_empty() {
            "default".to_string()
        } else {
            trimmed.to_string()
        }
    }

    fn get_or_create_bucket(&self, tenant_key: &str, max_ep: usize) -> Arc<TenantBucket> {
        let key = Self::normalize_key(tenant_key);
        let effective_max = max_ep.max(1);
        if let Some(existing) = self.buckets.get(&key) {
            return Arc::clone(existing.value());
        }
        Arc::clone(
            self.buckets
                .entry(key)
                .or_insert_with(|| Arc::new(TenantBucket::new(effective_max)))
                .value(),
        )
    }

    /// Belirtilen kiracı için `entry_processes` sınırını dinamik günceller.
    /// Kapasite yükselmişse bekleyen istekleri anında uyandırır; düşmüşse
    /// çalışan mevcut izinler güvenle tamamlanıp düştükçe yeni sınır uygulanır.
    pub fn update_limit(&self, tenant_key: &str, max_ep: usize) {
        let bucket = self.get_or_create_bucket(tenant_key, max_ep);
        let effective_max = max_ep.max(1);
        let increased = {
            let mut st = bucket.state.lock().unwrap_or_else(|p| p.into_inner());
            let prev = st.max_ep;
            st.max_ep = effective_max;
            effective_max > prev
        };
        if increased {
            bucket.notify.notify_waiters();
        }
    }

    /// Kiracı için bir EP izni almaya çalışır; `timeout` içinde yer açılmazsa
    /// kiracının `ep_508_faults` sayacını artırır ve `Err(EpLimitExceeded)` döner.
    pub async fn acquire_or_limit(
        &self,
        tenant_key: &str,
        max_ep: usize,
        timeout: Duration,
    ) -> Result<TenantEpGuard, EpLimitExceeded> {
        let bucket = self.get_or_create_bucket(tenant_key, max_ep);
        let effective_max = max_ep.max(1);
        bucket.total_requests.fetch_add(1, Ordering::Relaxed);

        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(86_400));
        // İstek başında verilen `effective_max` değeri yalnızca ilk girişte uygulanır;
        // bekleyen görev uyandığında sonradan `update_limit` veya yeni isteklerle
        // güncellenmiş sınırı eski değerle ezmemelidir.
        let mut apply_caller_limit = true;

        loop {
            // Kayıp uyandırma (lost wakeup) olmaması için bildirimi kilit öncesinde kaydet.
            let notified = bucket.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let (increased, snapshot_limit, snapshot_active) = {
                let mut st = bucket.state.lock().unwrap_or_else(|p| p.into_inner());
                let prev_max = st.max_ep;
                if apply_caller_limit {
                    st.max_ep = effective_max;
                    apply_caller_limit = false;
                }
                let increased = st.max_ep > prev_max;
                if st.active_ep < st.max_ep {
                    st.active_ep += 1;
                    let guard = TenantEpGuard {
                        bucket: Arc::clone(&bucket),
                    };
                    drop(st);
                    if increased {
                        bucket.notify.notify_waiters();
                    }
                    return Ok(guard);
                }
                (increased, st.max_ep, st.active_ep)
            };

            if increased {
                bucket.notify.notify_waiters();
            }

            if tokio::time::Instant::now() >= deadline {
                bucket.ep_508_faults.fetch_add(1, Ordering::Relaxed);
                return Err(EpLimitExceeded {
                    limit: snapshot_limit,
                    active: snapshot_active,
                });
            }

            if tokio::time::timeout_at(deadline, &mut notified)
                .await
                .is_err()
            {
                // Süre sınırında serbest kalan bir yuva varsa son kez kontrol et (güncel sınırı koru).
                let mut st = bucket.state.lock().unwrap_or_else(|p| p.into_inner());
                if st.active_ep < st.max_ep {
                    st.active_ep += 1;
                    return Ok(TenantEpGuard {
                        bucket: Arc::clone(&bucket),
                    });
                }
                let err = EpLimitExceeded {
                    limit: st.max_ep,
                    active: st.active_ep,
                };
                drop(st);
                bucket.ep_508_faults.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        }
    }

    /// Tüm izlenen kiracılar için anlık EP telemetri özetini döndürür.
    pub fn snapshot(&self) -> Vec<TenantEpSnapshot> {
        let mut list: Vec<TenantEpSnapshot> = self
            .buckets
            .iter()
            .map(|entry| {
                let b = entry.value();
                let (active_ep, max_ep) = {
                    let st = b.state.lock().unwrap_or_else(|p| p.into_inner());
                    (st.active_ep, st.max_ep)
                };
                TenantEpSnapshot {
                    tenant_key: entry.key().clone(),
                    active_ep,
                    max_ep,
                    total_requests: b.total_requests.load(Ordering::Relaxed),
                    ep_508_faults: b.ep_508_faults.load(Ordering::Relaxed),
                }
            })
            .collect();
        list.sort_by(|a, b| a.tenant_key.cmp(&b.tenant_key));
        list
    }

    /// Belirli bir kiracı için anlık EP telemetri özetini döndürür.
    pub fn tenant_snapshot(&self, tenant_key: &str) -> Option<TenantEpSnapshot> {
        let key = Self::normalize_key(tenant_key);
        self.buckets.get(&key).map(|entry| {
            let b = entry.value();
            let (active_ep, max_ep) = {
                let st = b.state.lock().unwrap_or_else(|p| p.into_inner());
                (st.active_ep, st.max_ep)
            };
            TenantEpSnapshot {
                tenant_key: key,
                active_ep,
                max_ep,
                total_requests: b.total_requests.load(Ordering::Relaxed),
                ep_508_faults: b.ep_508_faults.load(Ordering::Relaxed),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ep_limiter_allows_up_to_limit_and_rejects_overflow() {
        let limiter = TenantEpLimiter::new();
        let mut handles = Vec::new();
        for _ in 0..20 {
            let l = limiter.clone();
            handles.push(tokio::spawn(async move {
                match l
                    .acquire_or_limit("web101", 5, Duration::from_millis(25))
                    .await
                {
                    Ok(_guard) => {
                        tokio::time::sleep(Duration::from_millis(90)).await;
                        true
                    }
                    Err(err) => {
                        assert_eq!(err.limit, 5);
                        assert_eq!(err.active, 5);
                        false
                    }
                }
            }));
        }

        let mut ok_count = 0usize;
        let mut err_count = 0usize;
        for h in handles {
            if h.await.expect("gorev paniklememeli") {
                ok_count += 1;
            } else {
                err_count += 1;
            }
        }

        assert_eq!(ok_count, 5);
        assert_eq!(err_count, 15);

        let snap = limiter
            .tenant_snapshot("web101")
            .expect("web101 snapshot mevcut olmali");
        assert_eq!(snap.active_ep, 0);
        assert_eq!(snap.max_ep, 5);
        assert_eq!(snap.total_requests, 20);
        assert_eq!(snap.ep_508_faults, 15);
    }

    #[tokio::test]
    async fn ep_limiter_isolates_independent_tenants() {
        let limiter = TenantEpLimiter::new();
        let _a1 = limiter
            .acquire_or_limit("site-a.test", 2, Duration::from_millis(20))
            .await
            .unwrap();
        let _a2 = limiter
            .acquire_or_limit("site-a.test", 2, Duration::from_millis(20))
            .await
            .unwrap();

        let a_over = limiter
            .acquire_or_limit("site-a.test", 2, Duration::from_millis(10))
            .await;
        assert!(a_over.is_err());

        // B kiracisi A'nin doluluğundan etkilenmemeli.
        let _b1 = limiter
            .acquire_or_limit("site-b.test", 2, Duration::from_millis(10))
            .await
            .expect("site-b izni alinabilmeli");

        let snaps = limiter.snapshot();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].tenant_key, "site-a.test");
        assert_eq!(snaps[0].active_ep, 2);
        assert_eq!(snaps[0].ep_508_faults, 1);
        assert_eq!(snaps[1].tenant_key, "site-b.test");
        assert_eq!(snaps[1].active_ep, 1);
        assert_eq!(snaps[1].ep_508_faults, 0);
    }

    #[tokio::test]
    async fn ep_limiter_dynamic_decrease_drains_inflight_safely() {
        let limiter = TenantEpLimiter::new();
        let g1 = limiter
            .acquire_or_limit("tenant-down", 4, Duration::from_millis(20))
            .await
            .unwrap();
        let g2 = limiter
            .acquire_or_limit("tenant-down", 4, Duration::from_millis(20))
            .await
            .unwrap();
        let g3 = limiter
            .acquire_or_limit("tenant-down", 4, Duration::from_millis(20))
            .await
            .unwrap();
        let g4 = limiter
            .acquire_or_limit("tenant-down", 4, Duration::from_millis(20))
            .await
            .unwrap();

        // Reload sonrasi limit 4 -> 2'ye dustu; 4 izin hala acik oldugundan yeni istek reddedilmeli.
        let err = limiter
            .acquire_or_limit("tenant-down", 2, Duration::from_millis(15))
            .await
            .expect_err("aktif=4 >= limit=2 iken reddedilmeli");
        assert_eq!(err, EpLimitExceeded { limit: 2, active: 4 });

        drop(g1);
        drop(g2);
        // Simdi aktif=2 == limit=2; hala yeni izin acilmamis olmali.
        let err2 = limiter
            .acquire_or_limit("tenant-down", 2, Duration::from_millis(15))
            .await
            .expect_err("aktif=2 >= limit=2 iken reddedilmeli");
        assert_eq!(err2, EpLimitExceeded { limit: 2, active: 2 });

        // Bir izin daha dusunce (aktif=1 < limit=2) yeni istek kabul edilmeli.
        drop(g3);
        let g5 = limiter
            .acquire_or_limit("tenant-down", 2, Duration::from_millis(20))
            .await
            .expect("aktif=1 < limit=2 iken izin verilmeli");

        drop(g4);
        drop(g5);
        let snap = limiter.tenant_snapshot("tenant-down").unwrap();
        assert_eq!(snap.active_ep, 0);
        assert_eq!(snap.max_ep, 2);
        assert_eq!(snap.ep_508_faults, 2);
    }

    #[tokio::test]
    async fn ep_limiter_dynamic_increase_wakes_waiters_on_reload() {
        let limiter = TenantEpLimiter::new();
        let g1 = limiter
            .acquire_or_limit("tenant-up", 2, Duration::from_millis(20))
            .await
            .unwrap();
        let g2 = limiter
            .acquire_or_limit("tenant-up", 2, Duration::from_millis(20))
            .await
            .unwrap();

        let l1 = limiter.clone();
        let w1 = tokio::spawn(async move {
            l1.acquire_or_limit("tenant-up", 2, Duration::from_millis(500))
                .await
        });
        let l2 = limiter.clone();
        let w2 = tokio::spawn(async move {
            l2.acquire_or_limit("tenant-up", 2, Duration::from_millis(500))
                .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        // Reload ile EP limiti 2 -> 4'e cikariliyor; bekleyen 2 istek uyanmali.
        limiter.update_limit("tenant-up", 4);

        let g3 = w1.await.unwrap().expect("bekleyen 1 uyanmali");
        let g4 = w2.await.unwrap().expect("bekleyen 2 uyanmali");

        let snap = limiter.tenant_snapshot("tenant-up").unwrap();
        assert_eq!(snap.active_ep, 4);
        assert_eq!(snap.max_ep, 4);
        assert_eq!(snap.ep_508_faults, 0);

        drop(g1);
        drop(g2);
        drop(g3);
        drop(g4);
        assert_eq!(limiter.tenant_snapshot("tenant-up").unwrap().active_ep, 0);
    }

    #[tokio::test]
    async fn ep_limiter_serves_queued_request_when_slot_frees() {
        let limiter = TenantEpLimiter::new();
        let g1 = limiter
            .acquire_or_limit("tenant-queue", 1, Duration::from_millis(20))
            .await
            .unwrap();

        let l_wait = limiter.clone();
        let waiter = tokio::spawn(async move {
            l_wait
                .acquire_or_limit("tenant-queue", 1, Duration::from_millis(400))
                .await
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(g1);

        let g2 = waiter
            .await
            .unwrap()
            .expect("yuvanin bosalmasiyla izin alinmali");
        drop(g2);

        let snap = limiter.tenant_snapshot("tenant-queue").unwrap();
        assert_eq!(snap.active_ep, 0);
        assert_eq!(snap.total_requests, 2);
        assert_eq!(snap.ep_508_faults, 0);
    }

    #[tokio::test]
    async fn ep_limiter_clamps_zero_limit_and_normalizes_empty_key() {
        let limiter = TenantEpLimiter::new();
        let g1 = limiter
            .acquire_or_limit("   ", 0, Duration::ZERO)
            .await
            .expect("0 limiti 1'e cekilmeli ve ilk istege izin vermeli");
        let over = limiter
            .acquire_or_limit("", 0, Duration::ZERO)
            .await
            .expect_err("ikinci istek sifir zaman asiminda hemen reddedilmeli");
        assert_eq!(over, EpLimitExceeded { limit: 1, active: 1 });
        drop(g1);

        let snap = limiter.tenant_snapshot("default").unwrap();
        assert_eq!(snap.max_ep, 1);
        assert_eq!(snap.active_ep, 0);
        assert_eq!(snap.ep_508_faults, 1);
    }

    #[tokio::test]
    async fn ep_limiter_reload_via_new_request_does_not_clobber_waiters() {
        let limiter = TenantEpLimiter::new();
        let g1 = limiter
            .acquire_or_limit("tenant-reload", 2, Duration::from_millis(20))
            .await
            .unwrap();
        let g2 = limiter
            .acquire_or_limit("tenant-reload", 2, Duration::from_millis(20))
            .await
            .unwrap();

        // Reload oncesi eski max_ep=2 ile beklemeye giren istek.
        let l_old = limiter.clone();
        let old_waiter = tokio::spawn(async move {
            l_old
                .acquire_or_limit("tenant-reload", 2, Duration::from_millis(500))
                .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        // Reload sonrasi yeni istek max_ep=4 ile geliyor; bekleyen eski gorev limiti 2'ye geri cekmemeli.
        let g3 = limiter
            .acquire_or_limit("tenant-reload", 4, Duration::from_millis(50))
            .await
            .expect("yeni limit=4 ile g3 alinabilmeli");
        let g4 = old_waiter
            .await
            .unwrap()
            .expect("bekleyen eski gorev de yeni limit=4 ile uyanmali");

        let snap = limiter.tenant_snapshot("tenant-reload").unwrap();
        assert_eq!(snap.max_ep, 4);
        assert_eq!(snap.active_ep, 4);
        assert_eq!(snap.ep_508_faults, 0);

        drop(g1);
        drop(g2);
        drop(g3);
        drop(g4);
        assert_eq!(limiter.tenant_snapshot("tenant-reload").unwrap().active_ep, 0);
    }

    #[tokio::test]
    async fn ep_limiter_20_parallel_5_limit_508_recovery_and_vhost_isolation() {
        use std::sync::atomic::AtomicUsize;

        let pid = std::process::id();
        let tenant_a = format!("g10-load-vhost-a-{}.test", pid);
        let tenant_b = format!("g10-load-vhost-b-{}.test", pid);
        let max_ep = 5usize;
        let ep_queue_timeout = Duration::from_millis(60);

        let barrier = Arc::new(tokio::sync::Barrier::new(20));
        let active_now = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(20);

        // Aynı anda 20 paralel görev: en fazla 5'i aktif olabilir, taşan 15'i
        // `ep_queue_timeout_ms` sonrasında HTTP 508 döndürmelidir.
        for _ in 0..20 {
            let tenant = tenant_a.clone();
            let b = Arc::clone(&barrier);
            let active_ctr = Arc::clone(&active_now);
            let max_ctr = Arc::clone(&max_concurrent);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                match GLOBAL_TENANT_EP_LIMITER
                    .acquire_or_limit(&tenant, max_ep, ep_queue_timeout)
                    .await
                {
                    Ok(guard) => {
                        let cur = active_ctr.fetch_add(1, Ordering::SeqCst) + 1;
                        max_ctr.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(140)).await;
                        active_ctr.fetch_sub(1, Ordering::SeqCst);
                        drop(guard);
                        200u16
                    }
                    Err(err) => {
                        assert_eq!(err.limit, max_ep);
                        assert_eq!(err.active, max_ep);
                        508u16
                    }
                }
            }));
        }

        // Birinci dalga doygunluk altındayken farklı bir vhost'un etkilenmediğini doğrula.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let b_guard = GLOBAL_TENANT_EP_LIMITER
            .acquire_or_limit(&tenant_b, max_ep, ep_queue_timeout)
            .await
            .expect("farkli vhost tenant_a doygunlugundan etkilenmemeli");
        drop(b_guard);

        let mut ok_200 = 0usize;
        let mut err_508 = 0usize;
        for h in handles {
            match h.await.expect("yuk testi gorevi paniklememeli") {
                200 => ok_200 += 1,
                508 => err_508 += 1,
                other => panic!("beklenmeyen HTTP durum kodu: {}", other),
            }
        }

        let peak = max_concurrent.load(Ordering::SeqCst);
        assert!(peak >= 1 && peak <= 5, "en fazla 5 eszamanli EP olmali, gozlenen={}", peak);
        assert_eq!(ok_200, 5);
        assert_eq!(err_508, 15);

        let snap_a = GLOBAL_TENANT_EP_LIMITER
            .tenant_snapshot(&tenant_a)
            .expect("tenant_a ozeti mevcut olmali");
        assert_eq!(snap_a.active_ep, 0);
        assert_eq!(snap_a.max_ep, 5);
        assert_eq!(snap_a.total_requests, 20);
        assert_eq!(snap_a.ep_508_faults, 15);

        let snap_b = GLOBAL_TENANT_EP_LIMITER
            .tenant_snapshot(&tenant_b)
            .expect("tenant_b ozeti mevcut olmali");
        assert_eq!(snap_b.active_ep, 0);
        assert_eq!(snap_b.ep_508_faults, 0);

        // Permit'ler bırakıldıktan sonra aynı kiracıya gelen yeni 5 paralel istek geçmelidir.
        let mut recovery_handles = Vec::with_capacity(5);
        for _ in 0..5 {
            let tenant = tenant_a.clone();
            recovery_handles.push(tokio::spawn(async move {
                match GLOBAL_TENANT_EP_LIMITER
                    .acquire_or_limit(&tenant, max_ep, ep_queue_timeout)
                    .await
                {
                    Ok(guard) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        drop(guard);
                        200u16
                    }
                    Err(_) => 508u16,
                }
            }));
        }

        for h in recovery_handles {
            assert_eq!(h.await.unwrap(), 200u16);
        }

        let snap_after = GLOBAL_TENANT_EP_LIMITER
            .tenant_snapshot(&tenant_a)
            .unwrap();
        assert_eq!(snap_after.active_ep, 0);
        assert_eq!(snap_after.total_requests, 25);
        assert_eq!(snap_after.ep_508_faults, 15);
    }
}
