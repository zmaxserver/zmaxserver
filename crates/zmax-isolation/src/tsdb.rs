//! # Tarihsel İzolasyon TSDB (Halka Tampon + JSONL Disk Kalıcılığı)
//!
//! Harici zaman serisi veritabanına bağımlı olmadan saf Rust halka tampon (`VecDeque`)
//! ve isteğe bağlı JSONL disk kalıcılığı ile kiracı bazlı CPU, RAM, Disk I/O, EP ve
//! HTTP `508` / OOM fault metriklerini `15dk / 1s / 24s / 7g / 30g` pencerelerinde sorgular.

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Varsayılan kiracı başına halka tampon kapasitesi (örnek sayısı).
pub const DEFAULT_RING_CAPACITY: usize = 10_080;

/// Desteklenen tarihsel sorgu zaman pencereleri (`15dk / 1s / 24s / 7g / 30g`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TsdbWindow {
    /// 15 dakika (`15dk` / `15m`).
    FifteenMin,
    /// 1 saat (`1s` / `1h`).
    OneHour,
    /// 24 saat (`24s` / `24h`).
    TwentyFourHours,
    /// 7 gün (`7g` / `7d`).
    SevenDays,
    /// 30 gün (`30g` / `30d`).
    ThirtyDays,
}

impl TsdbWindow {
    /// Pencere uzunluğunu saniye cinsinden döner.
    pub fn as_secs(&self) -> u64 {
        match self {
            TsdbWindow::FifteenMin => 15 * 60,
            TsdbWindow::OneHour => 60 * 60,
            TsdbWindow::TwentyFourHours => 24 * 60 * 60,
            TsdbWindow::SevenDays => 7 * 24 * 60 * 60,
            TsdbWindow::ThirtyDays => 30 * 24 * 60 * 60,
        }
    }

    /// Türkçe kısa pencere etiketi.
    pub fn label(&self) -> &'static str {
        match self {
            TsdbWindow::FifteenMin => "15dk",
            TsdbWindow::OneHour => "1s",
            TsdbWindow::TwentyFourHours => "24s",
            TsdbWindow::SevenDays => "7g",
            TsdbWindow::ThirtyDays => "30g",
        }
    }

    /// Metin biçiminden (`15dk`, `15m`, `1s`, `1h`, `24s`, `24h`, `7g`, `7d`, `30g`, `30d`) ayrıştırır.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "15dk" | "15m" | "fifteen_min" => Ok(TsdbWindow::FifteenMin),
            "1s" | "1h" | "1sa" | "one_hour" => Ok(TsdbWindow::OneHour),
            "24s" | "24h" | "24sa" | "twenty_four_hours" => Ok(TsdbWindow::TwentyFourHours),
            "7g" | "7d" | "seven_days" => Ok(TsdbWindow::SevenDays),
            "30g" | "30d" | "thirty_days" => Ok(TsdbWindow::ThirtyDays),
            other => Err(format!(
                "Geçersiz TSDB penceresi '{}'; beklenen: 15dk, 1s, 24s, 7g, 30g",
                other
            )),
        }
    }
}

/// Tek bir kiracı telemetri örneği.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantMetricPoint {
    pub tenant_id: String,
    pub tenant_user: String,
    /// Unix epoch saniyesi.
    pub timestamp_secs: u64,
    pub cpu_percent: f64,
    pub memory_mb: f64,
    pub io_read_bps: u64,
    pub io_write_bps: u64,
    #[serde(default)]
    pub iops: u32,
    pub entry_processes_active: u32,
    pub entry_processes_limit: u32,
    /// HTTP 508 Resource Limit Is Reached hata artışı (örnek aralığındaki veya toplam sayaç).
    #[serde(default)]
    pub ep_508_faults: u64,
    #[serde(default)]
    pub oom_faults: u64,
    #[serde(default)]
    pub cpu_throttle_faults: u64,
    #[serde(default)]
    pub io_throttle_faults: u64,
}

/// Pencere özeti istatistikleri.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TsdbSummary {
    pub avg_cpu_percent: f64,
    pub max_cpu_percent: f64,
    pub avg_memory_mb: f64,
    pub max_memory_mb: f64,
    pub avg_io_read_bps: u64,
    pub avg_io_write_bps: u64,
    pub max_ep_active: u32,
    pub total_ep_508_faults: u64,
    pub total_oom_faults: u64,
    pub total_cpu_throttle_faults: u64,
    pub total_io_throttle_faults: u64,
}

/// Tek kiracı pencere sorgu sonucu.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TsdbQueryResult {
    pub tenant_id: String,
    pub window: TsdbWindow,
    pub window_label: String,
    pub from_secs: u64,
    pub to_secs: u64,
    pub sample_count: usize,
    pub points: Vec<TenantMetricPoint>,
    pub summary: TsdbSummary,
}

/// Tüm kiracıların pencere bazlı özet satırı.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TsdbTenantOverview {
    pub tenant_id: String,
    pub tenant_user: String,
    pub sample_count: usize,
    pub summary: TsdbSummary,
}

/// Halka tamponlu ve JSONL disk kalıcılıklı TSDB deposu.
#[derive(Debug)]
pub struct IsolationTsdb {
    max_points_per_tenant: usize,
    buffers: DashMap<String, VecDeque<TenantMetricPoint>>,
    jsonl_path: Option<PathBuf>,
    write_lock: Mutex<()>,
}

impl Default for IsolationTsdb {
    fn default() -> Self {
        Self::in_memory(DEFAULT_RING_CAPACITY)
    }
}

impl IsolationTsdb {
    /// Yalnız bellek içi halka tamponlu TSDB oluşturur.
    pub fn in_memory(max_points_per_tenant: usize) -> Self {
        Self {
            max_points_per_tenant: max_points_per_tenant.max(1),
            buffers: DashMap::new(),
            jsonl_path: None,
            write_lock: Mutex::new(()),
        }
    }

    /// JSONL disk kalıcılığı ile TSDB açar; mevcut JSONL dosyası varsa satırları halka tampona yükler.
    pub fn open(jsonl_path: Option<PathBuf>, max_points_per_tenant: usize) -> Result<Self, String> {
        let cap = max_points_per_tenant.max(1);
        let db = Self {
            max_points_per_tenant: cap,
            buffers: DashMap::new(),
            jsonl_path: jsonl_path.clone(),
            write_lock: Mutex::new(()),
        };

        if let Some(ref path) = jsonl_path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("TSDB dizini oluşturulamadı ({}): {}", parent.display(), e)
                    })?;
                }
            }
            if path.exists() {
                db.load_from_jsonl(path)?;
            }
        }

        Ok(db)
    }

    fn load_from_jsonl(&self, path: &Path) -> Result<usize, String> {
        let file = File::open(path)
            .map_err(|e| format!("TSDB JSONL dosyası açılamadı ({}): {}", path.display(), e))?;
        let reader = BufReader::new(file);
        let mut loaded = 0usize;

        for line_res in reader.lines() {
            let line = line_res.map_err(|e| format!("TSDB JSONL okuma hatası: {}", e))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(point) = serde_json::from_str::<TenantMetricPoint>(trimmed) {
                self.push_in_memory(point);
                loaded += 1;
            }
        }
        Ok(loaded)
    }

    fn push_in_memory(&self, point: TenantMetricPoint) {
        let mut q = self
            .buffers
            .entry(point.tenant_id.clone())
            .or_insert_with(|| VecDeque::with_capacity(self.max_points_per_tenant));
        if q.len() >= self.max_points_per_tenant {
            q.pop_front();
        }
        q.push_back(point);
    }

    /// Yeni bir kiracı metrik noktası kaydeder; JSONL yolu tanımlıysa diske satır ekler.
    pub fn record(&self, point: TenantMetricPoint) -> Result<(), String> {
        if point.tenant_id.trim().is_empty() {
            return Err("tenant_id boş olamaz".to_string());
        }

        if let Some(ref path) = self.jsonl_path {
            let _guard = self
                .write_lock
                .lock()
                .map_err(|_| "TSDB yazma kilidi zehirlendi".to_string())?;
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| format!("TSDB JSONL yazma açılamadı ({}): {}", path.display(), e))?;
            let line = serde_json::to_string(&point)
                .map_err(|e| format!("TSDB noktası serileştirilemedi: {}", e))?;
            writeln!(file, "{}", line)
                .map_err(|e| format!("TSDB JSONL satır yazılamadı: {}", e))?;
            file.flush()
                .map_err(|e| format!("TSDB JSONL flush hatası: {}", e))?;
        }

        self.push_in_memory(point);
        Ok(())
    }

    /// Belirtilen kiracı ve pencere için metrik noktalarını ve özet istatistiği döner.
    pub fn query(&self, tenant_id: &str, window: TsdbWindow, now_secs: u64) -> TsdbQueryResult {
        let from_secs = now_secs.saturating_sub(window.as_secs());
        let points: Vec<TenantMetricPoint> = match self.buffers.get(tenant_id) {
            Some(buf) => buf
                .iter()
                .filter(|p| p.timestamp_secs >= from_secs && p.timestamp_secs <= now_secs)
                .cloned()
                .collect(),
            None => Vec::new(),
        };

        let summary = summarize_points(&points);
        TsdbQueryResult {
            tenant_id: tenant_id.to_string(),
            window,
            window_label: window.label().to_string(),
            from_secs,
            to_secs: now_secs,
            sample_count: points.len(),
            points,
            summary,
        }
    }

    /// Tüm kiracıların seçilen penceredeki özetlerini 508 fault ve CPU yüküne göre sıralı döner.
    pub fn query_all_tenants(
        &self,
        window: TsdbWindow,
        now_secs: u64,
    ) -> Vec<TsdbTenantOverview> {
        let from_secs = now_secs.saturating_sub(window.as_secs());
        let mut out = Vec::new();

        for entry in self.buffers.iter() {
            let tenant_id = entry.key().clone();
            let pts: Vec<TenantMetricPoint> = entry
                .value()
                .iter()
                .filter(|p| p.timestamp_secs >= from_secs && p.timestamp_secs <= now_secs)
                .cloned()
                .collect();
            let tenant_user = pts
                .last()
                .or_else(|| entry.value().back())
                .map(|p| p.tenant_user.clone())
                .unwrap_or_else(|| tenant_id.clone());
            let summary = summarize_points(&pts);
            out.push(TsdbTenantOverview {
                tenant_id,
                tenant_user,
                sample_count: pts.len(),
                summary,
            });
        }

        out.sort_by(|a, b| {
            b.summary
                .total_ep_508_faults
                .cmp(&a.summary.total_ep_508_faults)
                .then_with(|| {
                    b.summary
                        .max_cpu_percent
                        .partial_cmp(&a.summary.max_cpu_percent)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.tenant_id.cmp(&b.tenant_id))
        });

        out
    }

    /// Disk üzerindeki JSONL dosyasını yalnızca mevcut halka tampon içeriğiyle sıkıştırıp yeniden yazar.
    pub fn compact_jsonl(&self) -> Result<usize, String> {
        let Some(ref path) = self.jsonl_path else {
            return Ok(0);
        };
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| "TSDB yazma kilidi zehirlendi".to_string())?;

        let tmp_path = path.with_extension("jsonl.tmp");
        let mut file = File::create(&tmp_path)
            .map_err(|e| format!("TSDB geçici dosya oluşturulamadı: {}", e))?;

        let mut written = 0usize;
        for entry in self.buffers.iter() {
            for point in entry.value().iter() {
                let line = serde_json::to_string(point)
                    .map_err(|e| format!("TSDB sıkıştırma serileştirme hatası: {}", e))?;
                writeln!(file, "{}", line)
                    .map_err(|e| format!("TSDB sıkıştırma yazma hatası: {}", e))?;
                written += 1;
            }
        }
        file.flush()
            .map_err(|e| format!("TSDB sıkıştırma flush hatası: {}", e))?;
        drop(file);

        fs::rename(&tmp_path, path)
            .map_err(|e| format!("TSDB JSONL değiştirilemedi: {}", e))?;
        Ok(written)
    }

    /// Kayıtlı kiracı sayısını döner.
    pub fn tenant_count(&self) -> usize {
        self.buffers.len()
    }

    /// Disk JSONL yolunu döner.
    pub fn jsonl_path(&self) -> Option<&Path> {
        self.jsonl_path.as_deref()
    }
}

fn summarize_points(points: &[TenantMetricPoint]) -> TsdbSummary {
    if points.is_empty() {
        return TsdbSummary::default();
    }

    let n = points.len() as f64;
    let mut sum_cpu = 0.0f64;
    let mut max_cpu = 0.0f64;
    let mut sum_mem = 0.0f64;
    let mut max_mem = 0.0f64;
    let mut sum_read: u128 = 0;
    let mut sum_write: u128 = 0;
    let mut max_ep = 0u32;
    let mut total_508 = 0u64;
    let mut total_oom = 0u64;
    let mut total_cpu_th = 0u64;
    let mut total_io_th = 0u64;

    for p in points {
        sum_cpu += p.cpu_percent;
        if p.cpu_percent > max_cpu {
            max_cpu = p.cpu_percent;
        }
        sum_mem += p.memory_mb;
        if p.memory_mb > max_mem {
            max_mem = p.memory_mb;
        }
        sum_read += p.io_read_bps as u128;
        sum_write += p.io_write_bps as u128;
        max_ep = max_ep.max(p.entry_processes_active);
        total_508 = total_508.saturating_add(p.ep_508_faults);
        total_oom = total_oom.saturating_add(p.oom_faults);
        total_cpu_th = total_cpu_th.saturating_add(p.cpu_throttle_faults);
        total_io_th = total_io_th.saturating_add(p.io_throttle_faults);
    }

    TsdbSummary {
        avg_cpu_percent: sum_cpu / n,
        max_cpu_percent: max_cpu,
        avg_memory_mb: sum_mem / n,
        max_memory_mb: max_mem,
        avg_io_read_bps: (sum_read / points.len() as u128) as u64,
        avg_io_write_bps: (sum_write / points.len() as u128) as u64,
        max_ep_active: max_ep,
        total_ep_508_faults: total_508,
        total_oom_faults: total_oom,
        total_cpu_throttle_faults: total_cpu_th,
        total_io_throttle_faults: total_io_th,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TSDB_SEQ: AtomicU64 = AtomicU64::new(1);

    fn mk_point(tenant: &str, ts: u64, cpu: f64, mem: f64, ep: u32, faults_508: u64) -> TenantMetricPoint {
        TenantMetricPoint {
            tenant_id: tenant.to_string(),
            tenant_user: format!("u_{}", tenant),
            timestamp_secs: ts,
            cpu_percent: cpu,
            memory_mb: mem,
            io_read_bps: 1024 * 1024,
            io_write_bps: 512 * 1024,
            iops: 120,
            entry_processes_active: ep,
            entry_processes_limit: 20,
            ep_508_faults: faults_508,
            oom_faults: 0,
            cpu_throttle_faults: 1,
            io_throttle_faults: 0,
        }
    }

    #[test]
    fn test_window_parsing_and_ring_buffer_eviction() {
        assert_eq!(TsdbWindow::parse("15dk").unwrap(), TsdbWindow::FifteenMin);
        assert_eq!(TsdbWindow::parse("1s").unwrap(), TsdbWindow::OneHour);
        assert_eq!(TsdbWindow::parse("24s").unwrap(), TsdbWindow::TwentyFourHours);
        assert_eq!(TsdbWindow::parse("7g").unwrap(), TsdbWindow::SevenDays);
        assert_eq!(TsdbWindow::parse("30g").unwrap(), TsdbWindow::ThirtyDays);
        assert!(TsdbWindow::parse("99x").is_err());

        let tsdb = IsolationTsdb::in_memory(3);
        tsdb.record(mk_point("sub_1", 100, 10.0, 100.0, 2, 0)).unwrap();
        tsdb.record(mk_point("sub_1", 200, 20.0, 200.0, 5, 1)).unwrap();
        tsdb.record(mk_point("sub_1", 300, 30.0, 300.0, 8, 2)).unwrap();
        tsdb.record(mk_point("sub_1", 400, 40.0, 400.0, 12, 3)).unwrap();

        let res = tsdb.query("sub_1", TsdbWindow::FifteenMin, 400);
        // Kapasite 3 olduğu için ts=100 atılmış olmalı
        assert_eq!(res.sample_count, 3);
        assert_eq!(res.points[0].timestamp_secs, 200);
        assert_eq!(res.summary.total_ep_508_faults, 6);
        assert_eq!(res.summary.max_ep_active, 12);
        assert!((res.summary.avg_cpu_percent - 30.0).abs() < 0.001);
    }

    #[test]
    fn test_multi_window_filtering_and_jsonl_persistence_compaction() {
        let seq = TSDB_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("zmax_tsdb_test_{}_{}", std::process::id(), seq));
        let _ = fs::remove_dir_all(&dir);
        let jsonl = dir.join("metrics.jsonl");

        let now = 3_000_000u64;
        {
            let tsdb = IsolationTsdb::open(Some(jsonl.clone()), 5).unwrap();
            // 20 gün önce (30g içinde, 7g dışında)
            tsdb.record(mk_point("sub_42", now - 20 * 86_400, 15.0, 128.0, 3, 1)).unwrap();
            // 3 gün önce (7g içinde, 24s dışında)
            tsdb.record(mk_point("sub_42", now - 3 * 86_400, 25.0, 256.0, 6, 2)).unwrap();
            // 2 saat önce (24s içinde, 1s dışında)
            tsdb.record(mk_point("sub_42", now - 7_200, 45.0, 384.0, 10, 4)).unwrap();
            // 10 dakika önce (15dk ve 1s içinde)
            tsdb.record(mk_point("sub_42", now - 600, 80.0, 512.0, 20, 8)).unwrap();
        }

        // Diskten yeniden yükleme doğrulaması
        let reloaded = IsolationTsdb::open(Some(jsonl.clone()), 5).unwrap();
        assert_eq!(reloaded.query("sub_42", TsdbWindow::FifteenMin, now).sample_count, 1);
        assert_eq!(reloaded.query("sub_42", TsdbWindow::OneHour, now).sample_count, 1);
        assert_eq!(reloaded.query("sub_42", TsdbWindow::TwentyFourHours, now).sample_count, 2);
        assert_eq!(reloaded.query("sub_42", TsdbWindow::SevenDays, now).sample_count, 3);
        let r30 = reloaded.query("sub_42", TsdbWindow::ThirtyDays, now);
        assert_eq!(r30.sample_count, 4);
        assert_eq!(r30.summary.total_ep_508_faults, 15);

        // Sıkıştırma (compaction)
        let compacted_count = reloaded.compact_jsonl().unwrap();
        assert_eq!(compacted_count, 4);
        assert!(jsonl.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
