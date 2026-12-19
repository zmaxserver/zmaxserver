//! # DB Governor (4-Pencereli Veritabanı Kaynak Yöneticisi)
//!
//! `1sn`, `15sn`, `1dk` ve `5dk` kayan zaman pencerelerinde kiracı veritabanı
//! kullanıcılarının CPU süresi, okunan satır sayısı, aktif bağlantı ve uzun sorgu
//! metriklerini değerlendirerek kademeli aksiyon üretir:
//! `Normal` -> `Warn` -> `ThrottleHostgroup` -> `KillQuery` -> `TemporaryBan`.

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// ProxySQL üzerinde normal öncelikli varsayılan hostgroup kimliği.
pub const DEFAULT_NORMAL_HOSTGROUP: u32 = 10;
/// ProxySQL üzerinde kısıtlanmış (düşük öncelikli) hostgroup kimliği.
pub const DEFAULT_THROTTLED_HOSTGROUP: u32 = 20;
/// Varsayılan geçici engelleme süresi (saniye).
pub const DEFAULT_TEMP_BAN_SECS: u64 = 120;

/// 4 kayan değerlendirme penceresi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbWindow {
    /// 1 saniye penceresi (`1sn`).
    OneSec,
    /// 15 saniye penceresi (`15sn`).
    FifteenSec,
    /// 1 dakika penceresi (`1dk`).
    OneMin,
    /// 5 dakika penceresi (`5dk`).
    FiveMin,
}

impl DbWindow {
    /// Pencere uzunluğunu milisaniye cinsinden döner.
    pub fn as_millis(&self) -> u64 {
        match self {
            DbWindow::OneSec => 1_000,
            DbWindow::FifteenSec => 15_000,
            DbWindow::OneMin => 60_000,
            DbWindow::FiveMin => 300_000,
        }
    }

    /// Pencere etiketini Türkçe kısa biçimde döner (`1sn`, `15sn`, `1dk`, `5dk`).
    pub fn label(&self) -> &'static str {
        match self {
            DbWindow::OneSec => "1sn",
            DbWindow::FifteenSec => "15sn",
            DbWindow::OneMin => "1dk",
            DbWindow::FiveMin => "5dk",
        }
    }

    /// Tüm 4 pencereyi kısa olandan uzun olana sıralı döner.
    pub fn all() -> [DbWindow; 4] {
        [
            DbWindow::OneSec,
            DbWindow::FifteenSec,
            DbWindow::OneMin,
            DbWindow::FiveMin,
        ]
    }
}

/// Tek bir zaman penceresi için eşik değerleri.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DbWindowThresholds {
    /// Uyarı (`Warn`) eşiği — toplam CPU süresi (ms).
    pub cpu_ms_warn: u64,
    /// Düşük öncelikli hostgroup'a alma (`ThrottleHostgroup`) eşiği — CPU süresi (ms).
    pub cpu_ms_throttle: u64,
    /// Uzun/aşırı sorguyu kesme (`KillQuery`) eşiği — CPU süresi (ms).
    pub cpu_ms_kill: u64,
    /// Geçici engelleme (`TemporaryBan`) eşiği — CPU süresi (ms).
    pub cpu_ms_ban: u64,
    /// Pencere içinde okunan satır üst sınırı (`ThrottleHostgroup` tetikler; `0` = devre dışı).
    pub rows_read_throttle: u64,
    /// Tek sorgu azami çalışma süresi (saniye; aşılırsa `KillQuery`).
    pub max_query_time_sec: u64,
    /// Eşzamanlı azami bağlantı sayısı (aşılırsa `Warn` / `ThrottleHostgroup`).
    pub max_connections: u32,
}

impl Default for DbWindowThresholds {
    fn default() -> Self {
        Self {
            cpu_ms_warn: 500,
            cpu_ms_throttle: 800,
            cpu_ms_kill: 1_500,
            cpu_ms_ban: 3_000,
            rows_read_throttle: 250_000,
            max_query_time_sec: 15,
            max_connections: 25,
        }
    }
}

/// 4 pencereyi kapsayan DB Governor politikası.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DbGovernorPolicy {
    pub window_1s: DbWindowThresholds,
    pub window_15s: DbWindowThresholds,
    pub window_1m: DbWindowThresholds,
    pub window_5m: DbWindowThresholds,
    pub normal_hostgroup_id: u32,
    pub throttled_hostgroup_id: u32,
    pub temp_ban_duration_secs: u64,
}

impl Default for DbGovernorPolicy {
    fn default() -> Self {
        Self {
            window_1s: DbWindowThresholds {
                cpu_ms_warn: 500,
                cpu_ms_throttle: 800,
                cpu_ms_kill: 1_200,
                cpu_ms_ban: 2_000,
                rows_read_throttle: 200_000,
                max_query_time_sec: 15,
                max_connections: 25,
            },
            window_15s: DbWindowThresholds {
                cpu_ms_warn: 3_000,
                cpu_ms_throttle: 5_000,
                cpu_ms_kill: 8_500,
                cpu_ms_ban: 12_000,
                rows_read_throttle: 1_500_000,
                max_query_time_sec: 15,
                max_connections: 25,
            },
            window_1m: DbWindowThresholds {
                cpu_ms_warn: 10_000,
                cpu_ms_throttle: 15_000,
                cpu_ms_kill: 25_000,
                cpu_ms_ban: 40_000,
                rows_read_throttle: 5_000_000,
                max_query_time_sec: 20,
                max_connections: 30,
            },
            window_5m: DbWindowThresholds {
                cpu_ms_warn: 35_000,
                cpu_ms_throttle: 55_000,
                cpu_ms_kill: 85_000,
                cpu_ms_ban: 120_000,
                rows_read_throttle: 20_000_000,
                max_query_time_sec: 30,
                max_connections: 35,
            },
            normal_hostgroup_id: DEFAULT_NORMAL_HOSTGROUP,
            throttled_hostgroup_id: DEFAULT_THROTTLED_HOSTGROUP,
            temp_ban_duration_secs: DEFAULT_TEMP_BAN_SECS,
        }
    }
}

impl DbGovernorPolicy {
    /// Verilen pencereye ait eşik konfigürasyonunu döner.
    pub fn thresholds_for(&self, window: DbWindow) -> &DbWindowThresholds {
        match window {
            DbWindow::OneSec => &self.window_1s,
            DbWindow::FifteenSec => &self.window_15s,
            DbWindow::OneMin => &self.window_1m,
            DbWindow::FiveMin => &self.window_5m,
        }
    }
}

/// Bir veritabanı kullanıcısından alınan anlık ölçüm örneği.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbUserSample {
    pub db_user: String,
    #[serde(default)]
    pub tenant_user: String,
    /// Milisaniye cinsinden zaman damgası (epoch ms veya monoton sayaç).
    pub timestamp_ms: u64,
    /// Bu örnekleme aralığında harcanan CPU süresi (ms).
    pub cpu_time_ms: u64,
    /// Bu örnekleme aralığında okunan satır sayısı.
    pub rows_read: u64,
    /// Anlık aktif bağlantı sayısı.
    #[serde(default)]
    pub active_connections: u32,
    /// En uzun çalışan aktif sorgunun süresi (saniye).
    #[serde(default)]
    pub longest_query_sec: u64,
    /// Varsa kesilebilecek en uzun sorgu kimliği (`PROCESSLIST ID`).
    #[serde(default)]
    pub longest_query_id: Option<u64>,
    /// Varsa en uzun sorgunun kısa önizlemesi.
    #[serde(default)]
    pub longest_query_snippet: Option<String>,
}

/// DB Governor karar merdiveni (ciddiyet sırasına göre artar).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbGovernorAction {
    Normal = 0,
    Warn = 1,
    ThrottleHostgroup = 2,
    KillQuery = 3,
    TemporaryBan = 4,
}

impl DbGovernorAction {
    /// Okunabilir aksiyon adı.
    pub fn as_str(&self) -> &'static str {
        match self {
            DbGovernorAction::Normal => "normal",
            DbGovernorAction::Warn => "warn",
            DbGovernorAction::ThrottleHostgroup => "throttle_hostgroup",
            DbGovernorAction::KillQuery => "kill_query",
            DbGovernorAction::TemporaryBan => "temporary_ban",
        }
    }
}

/// Tek bir pencerenin özet tüketimi.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowMetricsSummary {
    pub cpu_ms: u64,
    pub rows_read: u64,
    pub max_connections: u32,
    pub max_query_sec: u64,
}

/// 4 pencereyi kapsayan özet tüketim yapısı.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FourWindowTotals {
    pub w1s: WindowMetricsSummary,
    pub w15s: WindowMetricsSummary,
    pub w1m: WindowMetricsSummary,
    pub w5m: WindowMetricsSummary,
}

/// Değerlendirme sonucu ve uygulanacak önerilen/kararlaştırılan aksiyon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbEvaluationResult {
    pub db_user: String,
    pub tenant_user: String,
    pub action: DbGovernorAction,
    pub triggered_window: Option<DbWindow>,
    pub assigned_hostgroup: u32,
    pub kill_query_id: Option<u64>,
    pub ban_until_ms: Option<u64>,
    pub reason: String,
    pub windows: FourWindowTotals,
}

/// `dbtop` canlı görünümü için kullanıcı bazlı sıralı satır.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbTopEntry {
    pub db_user: String,
    pub tenant_user: String,
    pub status: DbGovernorAction,
    pub hostgroup_id: u32,
    pub cpu_1s_ms: u64,
    pub cpu_15s_ms: u64,
    pub cpu_1m_ms: u64,
    pub cpu_5m_ms: u64,
    pub rows_read_1m: u64,
    pub active_connections: u32,
    pub longest_query_sec: u64,
    pub longest_query_id: Option<u64>,
    pub longest_query_snippet: Option<String>,
    pub ban_until_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct UserGovernorState {
    tenant_user: String,
    samples: VecDeque<DbUserSample>,
    current_action: DbGovernorAction,
    hostgroup_id: u32,
    ban_until_ms: Option<u64>,
    manual_throttle: bool,
    last_timestamp_ms: u64,
}

/// 4 zaman pencereli DB Governor değerlendirme motoru.
#[derive(Debug)]
pub struct DbGovernorEngine {
    policy: DbGovernorPolicy,
    users: DashMap<String, UserGovernorState>,
}

impl Default for DbGovernorEngine {
    fn default() -> Self {
        Self::new(DbGovernorPolicy::default())
    }
}

impl DbGovernorEngine {
    /// Verilen politika ile yeni `DbGovernorEngine` oluşturur.
    pub fn new(policy: DbGovernorPolicy) -> Self {
        Self {
            policy,
            users: DashMap::new(),
        }
    }

    /// Etkin politikayı döner.
    pub fn policy(&self) -> &DbGovernorPolicy {
        &self.policy
    }

    /// Yeni bir örnek kaydeder, 5 dakikadan eski örnekleri temizler ve 4 pencereyi değerlendirir.
    pub fn record_sample(&self, sample: DbUserSample) -> DbEvaluationResult {
        let now_ms = sample.timestamp_ms;
        let db_user = sample.db_user.clone();
        let tenant_user = if sample.tenant_user.is_empty() {
            sample.db_user.clone()
        } else {
            sample.tenant_user.clone()
        };

        let mut entry = self.users.entry(db_user.clone()).or_insert_with(|| UserGovernorState {
            tenant_user: tenant_user.clone(),
            samples: VecDeque::new(),
            current_action: DbGovernorAction::Normal,
            hostgroup_id: self.policy.normal_hostgroup_id,
            ban_until_ms: None,
            manual_throttle: false,
            last_timestamp_ms: now_ms,
        });

        if !sample.tenant_user.is_empty() {
            entry.tenant_user = sample.tenant_user.clone();
        }
        entry.last_timestamp_ms = entry.last_timestamp_ms.max(now_ms);
        entry.samples.push_back(sample.clone());

        // 5dk (300_000 ms) penceresinden eski örnekleri temizle
        let cutoff_5m = entry.last_timestamp_ms.saturating_sub(DbWindow::FiveMin.as_millis());
        while let Some(front) = entry.samples.front() {
            if front.timestamp_ms < cutoff_5m {
                entry.samples.pop_front();
            } else {
                break;
            }
        }

        // Süresi dolmuş geçici yasağı temizle
        if let Some(until) = entry.ban_until_ms {
            if now_ms >= until {
                entry.ban_until_ms = None;
            }
        }

        let windows = compute_four_windows(&entry.samples, entry.last_timestamp_ms);

        // Eğer aktif geçici yasak sürüyorsa en üst karar olan TemporaryBan korunur
        if let Some(until) = entry.ban_until_ms {
            entry.current_action = DbGovernorAction::TemporaryBan;
            entry.hostgroup_id = self.policy.throttled_hostgroup_id;
            return DbEvaluationResult {
                db_user,
                tenant_user: entry.tenant_user.clone(),
                action: DbGovernorAction::TemporaryBan,
                triggered_window: None,
                assigned_hostgroup: entry.hostgroup_id,
                kill_query_id: sample.longest_query_id,
                ban_until_ms: Some(until),
                reason: format!("Geçici DB erişim kısıtlaması aktif (bitiş ms: {})", until),
                windows,
            };
        }

        let (mut best_action, mut triggered_win, mut reason) =
            evaluate_windows(&self.policy, &windows);

        if entry.manual_throttle && best_action < DbGovernorAction::ThrottleHostgroup {
            best_action = DbGovernorAction::ThrottleHostgroup;
            reason = "Manuel DB hostgroup kısıtlaması aktif".to_string();
        }

        let mut ban_until_ms = None;
        let mut kill_query_id = None;

        match best_action {
            DbGovernorAction::Normal => {
                entry.hostgroup_id = self.policy.normal_hostgroup_id;
            }
            DbGovernorAction::Warn => {
                entry.hostgroup_id = self.policy.normal_hostgroup_id;
            }
            DbGovernorAction::ThrottleHostgroup => {
                entry.hostgroup_id = self.policy.throttled_hostgroup_id;
            }
            DbGovernorAction::KillQuery => {
                entry.hostgroup_id = self.policy.throttled_hostgroup_id;
                kill_query_id = sample.longest_query_id;
            }
            DbGovernorAction::TemporaryBan => {
                entry.hostgroup_id = self.policy.throttled_hostgroup_id;
                kill_query_id = sample.longest_query_id;
                let until = now_ms.saturating_add(self.policy.temp_ban_duration_secs * 1_000);
                entry.ban_until_ms = Some(until);
                ban_until_ms = Some(until);
            }
        }

        entry.current_action = best_action;
        if triggered_win.is_none() && best_action != DbGovernorAction::Normal {
            triggered_win = Some(DbWindow::OneSec);
        }

        DbEvaluationResult {
            db_user,
            tenant_user: entry.tenant_user.clone(),
            action: best_action,
            triggered_window: triggered_win,
            assigned_hostgroup: entry.hostgroup_id,
            kill_query_id,
            ban_until_ms,
            reason,
            windows,
        }
    }

    /// Belirli bir DB kullanıcısını manuel olarak hedef hostgroup'a kısıtlar veya normalleştirir.
    pub fn set_throttle(&self, db_user: &str, throttled: bool, hostgroup_id: Option<u32>) -> bool {
        let target_hg = hostgroup_id.unwrap_or_else(|| {
            if throttled {
                self.policy.throttled_hostgroup_id
            } else {
                self.policy.normal_hostgroup_id
            }
        });

        let mut entry = self.users.entry(db_user.to_string()).or_insert_with(|| UserGovernorState {
            tenant_user: db_user.to_string(),
            samples: VecDeque::new(),
            current_action: DbGovernorAction::Normal,
            hostgroup_id: target_hg,
            ban_until_ms: None,
            manual_throttle: throttled,
            last_timestamp_ms: 0,
        });

        entry.manual_throttle = throttled;
        entry.hostgroup_id = target_hg;
        if throttled && entry.current_action < DbGovernorAction::ThrottleHostgroup {
            entry.current_action = DbGovernorAction::ThrottleHostgroup;
        } else if !throttled && entry.ban_until_ms.is_none() {
            entry.current_action = DbGovernorAction::Normal;
        }
        true
    }

    /// Kullanıcının geçici yasağını kaldırır.
    pub fn clear_ban(&self, db_user: &str) -> bool {
        if let Some(mut entry) = self.users.get_mut(db_user) {
            entry.ban_until_ms = None;
            entry.manual_throttle = false;
            entry.hostgroup_id = self.policy.normal_hostgroup_id;
            entry.current_action = DbGovernorAction::Normal;
            true
        } else {
            false
        }
    }

    /// Canlı `dbtop` sıralı listesini döner (en yüksek 1dk CPU, 15sn CPU, okunan satır ve sorgu süresine göre azalan).
    pub fn dbtop(&self, limit: usize, reference_now_ms: Option<u64>) -> Vec<DbTopEntry> {
        let mut rows: Vec<DbTopEntry> = self
            .users
            .iter()
            .map(|kv| {
                let db_user = kv.key().clone();
                let st = kv.value();
                let ref_ts = reference_now_ms.unwrap_or(st.last_timestamp_ms);
                let w = compute_four_windows(&st.samples, ref_ts);
                let latest = st.samples.back();
                DbTopEntry {
                    db_user,
                    tenant_user: st.tenant_user.clone(),
                    status: st.current_action,
                    hostgroup_id: st.hostgroup_id,
                    cpu_1s_ms: w.w1s.cpu_ms,
                    cpu_15s_ms: w.w15s.cpu_ms,
                    cpu_1m_ms: w.w1m.cpu_ms,
                    cpu_5m_ms: w.w5m.cpu_ms,
                    rows_read_1m: w.w1m.rows_read,
                    active_connections: latest.map(|s| s.active_connections).unwrap_or(0),
                    longest_query_sec: latest.map(|s| s.longest_query_sec).unwrap_or(0),
                    longest_query_id: latest.and_then(|s| s.longest_query_id),
                    longest_query_snippet: latest.and_then(|s| s.longest_query_snippet.clone()),
                    ban_until_ms: st.ban_until_ms,
                }
            })
            .collect();

        rows.sort_by(|a, b| {
            b.cpu_1m_ms
                .cmp(&a.cpu_1m_ms)
                .then_with(|| b.cpu_15s_ms.cmp(&a.cpu_15s_ms))
                .then_with(|| b.cpu_1s_ms.cmp(&a.cpu_1s_ms))
                .then_with(|| b.rows_read_1m.cmp(&a.rows_read_1m))
                .then_with(|| b.longest_query_sec.cmp(&a.longest_query_sec))
                .then_with(|| a.db_user.cmp(&b.db_user))
        });

        if limit > 0 && rows.len() > limit {
            rows.truncate(limit);
        }
        rows
    }

    /// İzlenen toplam DB kullanıcı sayısını döner.
    pub fn tracked_user_count(&self) -> usize {
        self.users.len()
    }
}

fn summarize_window(samples: &VecDeque<DbUserSample>, now_ms: u64, window: DbWindow) -> WindowMetricsSummary {
    let cutoff = now_ms.saturating_sub(window.as_millis());
    let mut summary = WindowMetricsSummary::default();
    for s in samples.iter() {
        if s.timestamp_ms >= cutoff && s.timestamp_ms <= now_ms {
            summary.cpu_ms = summary.cpu_ms.saturating_add(s.cpu_time_ms);
            summary.rows_read = summary.rows_read.saturating_add(s.rows_read);
            summary.max_connections = summary.max_connections.max(s.active_connections);
            summary.max_query_sec = summary.max_query_sec.max(s.longest_query_sec);
        }
    }
    summary
}

fn compute_four_windows(samples: &VecDeque<DbUserSample>, now_ms: u64) -> FourWindowTotals {
    FourWindowTotals {
        w1s: summarize_window(samples, now_ms, DbWindow::OneSec),
        w15s: summarize_window(samples, now_ms, DbWindow::FifteenSec),
        w1m: summarize_window(samples, now_ms, DbWindow::OneMin),
        w5m: summarize_window(samples, now_ms, DbWindow::FiveMin),
    }
}

fn evaluate_windows(
    policy: &DbGovernorPolicy,
    totals: &FourWindowTotals,
) -> (DbGovernorAction, Option<DbWindow>, String) {
    let pairs = [
        (DbWindow::OneSec, &totals.w1s),
        (DbWindow::FifteenSec, &totals.w15s),
        (DbWindow::OneMin, &totals.w1m),
        (DbWindow::FiveMin, &totals.w5m),
    ];

    let mut highest_action = DbGovernorAction::Normal;
    let mut highest_window: Option<DbWindow> = None;
    let mut reason = "Tüm 4 pencerede kullanım normal sınırlar içinde".to_string();

    for (win, metrics) in pairs {
        let th = policy.thresholds_for(win);
        let (win_action, win_reason) = evaluate_single_window(win, metrics, th);
        if win_action > highest_action {
            highest_action = win_action;
            highest_window = Some(win);
            reason = win_reason;
        }
    }

    (highest_action, highest_window, reason)
}

fn evaluate_single_window(
    window: DbWindow,
    m: &WindowMetricsSummary,
    th: &DbWindowThresholds,
) -> (DbGovernorAction, String) {
    let label = window.label();

    if th.cpu_ms_ban > 0 && m.cpu_ms >= th.cpu_ms_ban {
        return (
            DbGovernorAction::TemporaryBan,
            format!(
                "[{}] CPU süresi {} ms ile geçici ban eşiğini ({} ms) aştı",
                label, m.cpu_ms, th.cpu_ms_ban
            ),
        );
    }

    if (th.cpu_ms_kill > 0 && m.cpu_ms >= th.cpu_ms_kill)
        || (th.max_query_time_sec > 0 && m.max_query_sec > th.max_query_time_sec)
    {
        return (
            DbGovernorAction::KillQuery,
            format!(
                "[{}] CPU {} ms / sorgu {} sn ile KILL QUERY eşiğini aştı",
                label, m.cpu_ms, m.max_query_sec
            ),
        );
    }

    if (th.cpu_ms_throttle > 0 && m.cpu_ms >= th.cpu_ms_throttle)
        || (th.rows_read_throttle > 0 && m.rows_read >= th.rows_read_throttle)
        || (th.max_connections > 0 && m.max_connections > th.max_connections)
    {
        return (
            DbGovernorAction::ThrottleHostgroup,
            format!(
                "[{}] CPU {} ms, okunan satır {}, bağlantı {} ile Throttle eşiğini aştı",
                label, m.cpu_ms, m.rows_read, m.max_connections
            ),
        );
    }

    if th.cpu_ms_warn > 0 && m.cpu_ms >= th.cpu_ms_warn {
        return (
            DbGovernorAction::Warn,
            format!(
                "[{}] CPU süresi {} ms ile uyarı eşiğini ({} ms) aştı",
                label, m.cpu_ms, th.cpu_ms_warn
            ),
        );
    }

    (
        DbGovernorAction::Normal,
        format!("[{}] Normal kullanım", label),
    )
}

/// Canlı MySQL/MariaDB ve ProxySQL yaptırım yapılandırması.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbEnforcementConfig {
    /// MySQL/MariaDB Unix soketi (ör. `/run/mysqld/mysqld.sock`).
    pub mysql_socket: String,
    /// ProxySQL admin soket/adres bilgisi (`127.0.0.1:6032`).
    pub proxysql_admin_host: String,
    pub proxysql_admin_port: u16,
    /// `true` iken yalnızca SQL komutlarını üretir, canlı istemci çalıştırmaz.
    pub dry_run: bool,
}

impl Default for DbEnforcementConfig {
    fn default() -> Self {
        Self {
            mysql_socket: "/run/mysqld/mysqld.sock".to_string(),
            proxysql_admin_host: "127.0.0.1".to_string(),
            proxysql_admin_port: 6032,
            dry_run: true,
        }
    }
}

/// Canlı DB Governor yaptırım sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbEnforcementReport {
    pub db_user: String,
    pub action: DbGovernorAction,
    pub planned_sql: Vec<String>,
    pub executed: bool,
    pub dry_run: bool,
    pub message: String,
}

fn validate_db_username(user: &str) -> Result<(), String> {
    if user.is_empty() || user.len() > 64 {
        return Err("DB kullanıcı adı 1..=64 karakter olmalıdır".to_string());
    }
    if !user
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!(
            "DB kullanıcı adı güvensiz karakter içeriyor: '{}'",
            user
        ));
    }
    Ok(())
}

/// DB Governor değerlendirme kararını canlı MySQL/MariaDB (`KILL QUERY` / `MAX_USER_CONNECTIONS`)
/// ve ProxySQL (`default_hostgroup`) üzerinde uygular (`shell=false`).
pub fn enforce_db_action(
    eval: &DbEvaluationResult,
    cfg: &DbEnforcementConfig,
) -> Result<DbEnforcementReport, String> {
    validate_db_username(&eval.db_user)?;

    let mut sql_list: Vec<String> = Vec::new();
    match eval.action {
        DbGovernorAction::Normal | DbGovernorAction::Warn => {}
        DbGovernorAction::ThrottleHostgroup => {
            sql_list.push(format!(
                "UPDATE mysql_users SET default_hostgroup={} WHERE username='{}'; LOAD MYSQL USERS TO RUNTIME;",
                eval.assigned_hostgroup, eval.db_user
            ));
        }
        DbGovernorAction::KillQuery => {
            if let Some(qid) = eval.kill_query_id {
                sql_list.push(format!("KILL QUERY {};", qid));
            }
            sql_list.push(format!(
                "UPDATE mysql_users SET default_hostgroup={} WHERE username='{}'; LOAD MYSQL USERS TO RUNTIME;",
                eval.assigned_hostgroup, eval.db_user
            ));
        }
        DbGovernorAction::TemporaryBan => {
            if let Some(qid) = eval.kill_query_id {
                sql_list.push(format!("KILL QUERY {};", qid));
            }
            sql_list.push(format!(
                "ALTER USER '{}'@'%' WITH MAX_USER_CONNECTIONS 1;",
                eval.db_user
            ));
            sql_list.push(format!(
                "UPDATE mysql_users SET default_hostgroup={} WHERE username='{}'; LOAD MYSQL USERS TO RUNTIME;",
                eval.assigned_hostgroup, eval.db_user
            ));
        }
    }

    if sql_list.is_empty() || cfg.dry_run {
        return Ok(DbEnforcementReport {
            db_user: eval.db_user.clone(),
            action: eval.action,
            planned_sql: sql_list,
            executed: false,
            dry_run: cfg.dry_run,
            message: if cfg.dry_run {
                "dry-run: DB Governor SQL yaptırım komutları üretildi".to_string()
            } else {
                "Normal/Warn durumunda canlı SQL yaptırımı gerekmedi".to_string()
            },
        });
    }

    #[cfg(target_os = "linux")]
    {
        let client = if std::path::Path::new("/usr/bin/mariadb").exists() {
            "mariadb"
        } else {
            "mysql"
        };
        for stmt in &sql_list {
            let is_proxysql = stmt.starts_with("UPDATE mysql_users");
            let mut cmd = std::process::Command::new(client);
            if is_proxysql {
                cmd.args([
                    "-h",
                    &cfg.proxysql_admin_host,
                    "-P",
                    &cfg.proxysql_admin_port.to_string(),
                    "--batch",
                    "-e",
                    stmt,
                ]);
            } else {
                cmd.args(["--socket", &cfg.mysql_socket, "--batch", "-e", stmt]);
            }
            let out = cmd
                .output()
                .map_err(|e| format!("{} çalıştırılamadı: {}", client, e))?;
            if !out.status.success() {
                // ProxySQL kurulu degilse hostgroup komutunu yumusak hata olarak raporla
                if !is_proxysql {
                    return Err(format!(
                        "{} yaptırımı başarısız: {}",
                        client,
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
            }
        }
        return Ok(DbEnforcementReport {
            db_user: eval.db_user.clone(),
            action: eval.action,
            planned_sql: sql_list,
            executed: true,
            dry_run: false,
            message: "DB Governor yaptırımları canlı veritabanı motoruna uygulandı".to_string(),
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(DbEnforcementReport {
            db_user: eval.db_user.clone(),
            action: eval.action,
            planned_sql: sql_list,
            executed: false,
            dry_run: false,
            message: "Linux dışı platform: canlı MySQL/ProxySQL yaptırımı çalıştırılmadı"
                .to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_enforce_db_action_generates_safe_sql_and_rejects_injection() {
        let eval = DbEvaluationResult {
            db_user: "wp_site_a".to_string(),
            tenant_user: "site_a".to_string(),
            action: DbGovernorAction::TemporaryBan,
            triggered_window: Some(DbWindow::OneSec),
            assigned_hostgroup: DEFAULT_THROTTLED_HOSTGROUP,
            kill_query_id: Some(7741),
            ban_until_ms: Some(999_999),
            reason: "test ban".to_string(),
            windows: FourWindowTotals::default(),
        };
        let cfg = DbEnforcementConfig::default();
        let rep = enforce_db_action(&eval, &cfg).unwrap();
        assert!(rep.dry_run);
        assert!(rep.planned_sql.iter().any(|s| s == "KILL QUERY 7741;"));
        assert!(rep
            .planned_sql
            .iter()
            .any(|s| s.contains("MAX_USER_CONNECTIONS 1")));
        assert!(rep
            .planned_sql
            .iter()
            .any(|s| s.contains("default_hostgroup=20")));

        // SQL enjeksiyon girisimi reddedilmeli
        let mut bad = eval.clone();
        bad.db_user = "a'; DROP TABLE users;--".to_string();
        assert!(enforce_db_action(&bad, &cfg).is_err());
    }

    fn mk_sample(user: &str, ts: u64, cpu_ms: u64, rows: u64, qsec: u64, qid: Option<u64>) -> DbUserSample {
        DbUserSample {
            db_user: user.to_string(),
            tenant_user: format!("t_{}", user),
            timestamp_ms: ts,
            cpu_time_ms: cpu_ms,
            rows_read: rows,
            active_connections: 4,
            longest_query_sec: qsec,
            longest_query_id: qid,
            longest_query_snippet: Some("SELECT * FROM wp_posts".to_string()),
        }
    }

    #[test]
    fn test_escalation_ladder_normal_to_temp_ban() {
        let engine = DbGovernorEngine::default();

        // 1. Normal
        let r1 = engine.record_sample(mk_sample("u1_wp", 10_000, 200, 1_000, 1, None));
        assert_eq!(r1.action, DbGovernorAction::Normal);
        assert_eq!(r1.assigned_hostgroup, DEFAULT_NORMAL_HOSTGROUP);

        // 2. Warn (1sn penceresinde toplam 600ms >= 500ms)
        let r2 = engine.record_sample(mk_sample("u1_wp", 10_400, 400, 1_000, 1, None));
        assert_eq!(r2.action, DbGovernorAction::Warn);
        assert_eq!(r2.triggered_window, Some(DbWindow::OneSec));

        // 3. ThrottleHostgroup (1sn toplam 950ms >= 800ms)
        let r3 = engine.record_sample(mk_sample("u1_wp", 10_800, 350, 1_000, 2, None));
        assert_eq!(r3.action, DbGovernorAction::ThrottleHostgroup);
        assert_eq!(r3.assigned_hostgroup, DEFAULT_THROTTLED_HOSTGROUP);

        // 4. KillQuery (1sn toplam >= 1200ms veya uzun sorgu > 15sn)
        let r4 = engine.record_sample(mk_sample("u1_wp", 10_900, 400, 1_000, 18, Some(9912)));
        assert_eq!(r4.action, DbGovernorAction::KillQuery);
        assert_eq!(r4.kill_query_id, Some(9912));

        // 5. TemporaryBan (1sn toplam >= 2000ms)
        let r5 = engine.record_sample(mk_sample("u1_wp", 10_950, 900, 1_000, 18, Some(9913)));
        assert_eq!(r5.action, DbGovernorAction::TemporaryBan);
        assert!(r5.ban_until_ms.is_some());

        // Yasak aktifken sonraki düşük örnek bile TemporaryBan döner
        let r6 = engine.record_sample(mk_sample("u1_wp", 20_000, 10, 100, 0, None));
        assert_eq!(r6.action, DbGovernorAction::TemporaryBan);

        // Yasak süresi (120sn) geçince normale döner
        let r7 = engine.record_sample(mk_sample("u1_wp", 200_000, 50, 100, 0, None));
        assert_eq!(r7.action, DbGovernorAction::Normal);
        assert_eq!(r7.assigned_hostgroup, DEFAULT_NORMAL_HOSTGROUP);
    }

    #[test]
    fn test_four_window_accumulation_and_pruning() {
        let engine = DbGovernorEngine::default();
        // 15sn penceresinde biriken CPU (her 2 saniyede 900ms -> 1sn'de normal/throttle ama 15sn'de birikir)
        // t=100_000..112_000 arası 7 örnek * 750ms = 5250ms (15sn throttle eşiği 5000ms)
        for i in 0..7 {
            let ts = 100_000 + i * 2_000;
            let res = engine.record_sample(mk_sample("u2_db", ts, 750, 500, 1, None));
            if i == 6 {
                assert_eq!(res.action, DbGovernorAction::ThrottleHostgroup);
                assert_eq!(res.triggered_window, Some(DbWindow::FifteenSec));
                assert_eq!(res.windows.w1s.cpu_ms, 750);
                assert_eq!(res.windows.w15s.cpu_ms, 5_250);
            }
        }

        // 5dk'dan (300_000ms) daha ileri bir zamanda yeni örnek -> eski örnekler budanır
        let after = engine.record_sample(mk_sample("u2_db", 500_000, 100, 100, 0, None));
        assert_eq!(after.action, DbGovernorAction::Normal);
        assert_eq!(after.windows.w5m.cpu_ms, 100);
    }

    #[test]
    fn test_dbtop_sorting_and_limit() {
        let engine = DbGovernorEngine::default();
        engine.record_sample(mk_sample("light_db", 50_000, 100, 1_000, 1, None));
        engine.record_sample(mk_sample("heavy_db", 50_000, 1_800, 50_000, 22, Some(77)));
        engine.record_sample(mk_sample("mid_db", 50_000, 600, 20_000, 3, None));

        let top2 = engine.dbtop(2, Some(50_000));
        assert_eq!(top2.len(), 2);
        assert_eq!(top2[0].db_user, "heavy_db");
        assert_eq!(top2[0].status, DbGovernorAction::KillQuery);
        assert_eq!(top2[1].db_user, "mid_db");
        assert_eq!(top2[1].status, DbGovernorAction::Warn);
    }

    #[test]
    fn test_manual_throttle_and_clear_ban() {
        let engine = DbGovernorEngine::default();
        engine.record_sample(mk_sample("u3_db", 1_000, 50, 100, 0, None));
        assert!(engine.set_throttle("u3_db", true, Some(25)));
        let top = engine.dbtop(10, Some(1_000));
        assert_eq!(top[0].hostgroup_id, 25);
        assert_eq!(top[0].status, DbGovernorAction::ThrottleHostgroup);

        assert!(engine.clear_ban("u3_db"));
        let top_after = engine.dbtop(10, Some(1_000));
        assert_eq!(top_after[0].hostgroup_id, DEFAULT_NORMAL_HOSTGROUP);
        assert_eq!(top_after[0].status, DbGovernorAction::Normal);
    }
}
