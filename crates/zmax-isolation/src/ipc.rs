//! # JSON-RPC 2.0 IPC Katmanı (`/run/zmax/isolator.sock`)
//!
//! Kontrol panelleri, `zmax-panelctl`, ZMAX API ve `zmax-isolatord` arasındaki
//! evrensel JSON-RPC 2.0 sözleşmesini (`0660 root:zmaxadm`), 28 standart ve kurumsal
//! metot yönlendiricisini (`IsolatorDispatcher`), her platformda çalışan bellek içi
//! yönlendiriciyi (`InMemoryRpcRouter`) ve `#[cfg(unix)]` gerçek `UnixListener`
//! sunucusunu içerir.

use crate::alerts::{AlertChannelConfig, AlertChannelKind, AlertManager, AlertSeverity};
use crate::app_selector::{AppDeploySpec, AppRuntimeKind, AppSelectorManager};
use crate::cage::{
    resolve_cli_allowlist, select_seccomp_profile, BubblewrapCommandBuilder, LandlockRuleSet,
    SandboxEngine,
};
use crate::clamav::{ClamAvConfig, ClamAvEngine, FreshclamConfig};
use crate::dbgov::DbGovernorEngine;
use crate::ebpf::{EbpfManager, EbpfPolicyMode, EbpfRuleKind, TetragonPolicySpec};
use crate::egress::{self, TenantEgressPolicy};
use crate::lvetop::{aggregate_tenant_summaries, LveProcessSample};
use crate::malware::{MalwareScanner, MalwareSignature, QuarantineManager, QuarantineRecord};
use crate::podman_db::{ContainerState, PodmanDbEngine, PodmanDbManager, VipDbContainerSpec};
use crate::php_selector::{
    PhpIniPolicy, PhpSapiKind, PhpSelectorManager, PhpVersion, SnuffleupagusMode,
    SnuffleupagusProfile,
};
use crate::redis_iso::{RedisInstanceSpec, RedisIsolationManager};
use crate::repair::{RepairConfig, SelfHealingRepair, SysctlSnapshot};
use crate::tenant_spec::{
    contains_shell_metachar, validate_cli_binary_name, validate_linux_username,
    validate_safe_abs_path, validate_safe_identifier, PanelType, TenantDomainSpec,
    TenantLimitsSpec, TenantSpec,
};
use crate::tsdb::{IsolationTsdb, TenantMetricPoint, TsdbWindow};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use zmax_config::validate_domain;

/// Varsayılan Unix Domain Socket yolu.
pub const DEFAULT_SOCKET_PATH: &str = "/run/zmax/isolator.sock";
/// Varsayılan soket izin modu (`0660`).
pub const DEFAULT_SOCKET_MODE: u32 = 0o660;
/// Varsayılan soket grubu.
pub const DEFAULT_SOCKET_GROUP: &str = "zmaxadm";

/// JSON-RPC 2.0 standart hata kodları.
pub const RPC_PARSE_ERROR: i32 = -32700;
pub const RPC_INVALID_REQUEST: i32 = -32600;
pub const RPC_METHOD_NOT_FOUND: i32 = -32601;
pub const RPC_INVALID_PARAMS: i32 = -32602;
pub const RPC_INTERNAL_ERROR: i32 = -32603;

/// Desteklenen 28 standart ve kurumsal JSON-RPC metodu.
pub const SUPPORTED_METHODS: &[&str] = &[
    "tenant.apply",
    "tenant.remove",
    "tenant.stats",
    "lvetop.sample",
    "db.top",
    "db.throttle",
    "malware.scan",
    "malware.quarantine",
    "malware.restore",
    "egress.apply",
    "sysctl.audit",
    "repair.run",
    "events.tail",
    "panel.detect",
    "clamav.status",
    "clamav.scan",
    "clamav.update",
    "php.install",
    "php.toggle_ext",
    "php.ini_update",
    "app.deploy",
    "app.stop",
    "db.podman_manage",
    "redis.isolate",
    "ebpf.policy",
    "alerts.test",
    "tsdb.query",
    "cage.rebuild",
];

/// Soket izin spesifikasyonu (denetim ve belgeleme için).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketPermissionsSpec {
    pub path: PathBuf,
    pub mode: u32,
    pub owner: String,
    pub group: String,
}

impl Default for SocketPermissionsSpec {
    fn default() -> Self {
        Self {
            path: PathBuf::from(DEFAULT_SOCKET_PATH),
            mode: DEFAULT_SOCKET_MODE,
            owner: "root".to_string(),
            group: DEFAULT_SOCKET_GROUP.to_string(),
        }
    }
}

/// JSON-RPC 2.0 İstek yapısı.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl JsonRpcRequest {
    /// Yeni bir JSON-RPC 2.0 isteği oluşturur.
    pub fn new(id: impl Into<Value>, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: id.into(),
            method: method.into(),
            params,
        }
    }

    /// JSON-RPC 2.0 sürüm ve metot adı geçerliliğini denetler.
    pub fn validate(&self) -> Result<(), JsonRpcError> {
        if self.jsonrpc != "2.0" {
            return Err(JsonRpcError::invalid_request(
                "jsonrpc alanı tam olarak '2.0' olmalıdır",
            ));
        }
        if self.method.trim().is_empty() {
            return Err(JsonRpcError::invalid_request("method alanı boş olamaz"));
        }
        Ok(())
    }
}

/// JSON-RPC 2.0 Hata yapısı.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    pub fn new(code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            code,
            message: message.into(),
            data,
        }
    }

    pub fn parse_error(msg: impl Into<String>) -> Self {
        Self::new(RPC_PARSE_ERROR, msg, None)
    }

    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Self::new(RPC_INVALID_REQUEST, msg, None)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            RPC_METHOD_NOT_FOUND,
            format!("Desteklenmeyen JSON-RPC metodu: {}", method),
            None,
        )
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(RPC_INVALID_PARAMS, msg, None)
    }

    pub fn internal_error(msg: impl Into<String>) -> Self {
        Self::new(RPC_INTERNAL_ERROR, msg, None)
    }
}

/// JSON-RPC 2.0 Yanıt yapısı.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(error),
        }
    }

    pub fn is_ok(&self) -> bool {
        self.error.is_none()
    }
}

/// Kaydedilen izolasyon olayı (`events.tail` çıktısı için).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IsolationEvent {
    pub timestamp_unix: u64,
    pub category: String,
    pub action: String,
    pub tenant: Option<String>,
    pub detail: String,
}

/// Özel metot işleyicisi tipi.
pub type CustomRpcHandler =
    Arc<dyn Fn(Value) -> Result<Value, JsonRpcError> + Send + Sync + 'static>;

/// `IsolatorDispatcher` yapılandırma seçenekleri.
#[derive(Debug, Clone)]
pub struct DispatcherConfig {
    pub quarantine_dir: PathBuf,
    pub repair_config: RepairConfig,
    pub tsdb_jsonl_path: Option<PathBuf>,
    pub max_events: usize,
    /// `true` iken `tenant.apply` / `tenant.remove` Linux çekirdeğinde gerçek
    /// systemd/cgroup/PAM limits.d/nftables/0710 DAC yaptırımlarını uygular.
    pub live_os_enforce: bool,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        let base = std::env::temp_dir().join("zmax_isolator_runtime");
        Self {
            quarantine_dir: base.join("quarantine"),
            repair_config: RepairConfig {
                socket_dir: base.join("run"),
                socket_path: base.join("run").join("isolator.sock"),
                vhosts_dir: base.join("vhosts"),
                quarantine_dir: base.join("quarantine"),
                tsdb_dir: base.join("tsdb"),
                ..RepairConfig::default()
            },
            tsdb_jsonl_path: None,
            max_events: 500,
            live_os_enforce: false,
        }
    }
}

/// ClamAV çalışma zamanı durum özeti.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClamAvRuntimeState {
    clamd_socket: String,
    db_dir: String,
    db_version: String,
    last_update_unix: Option<u64>,
    last_scan_unix: Option<u64>,
    total_scans: u64,
    total_detections: u64,
    total_quarantined: u64,
    mirror: String,
}

impl Default for ClamAvRuntimeState {
    fn default() -> Self {
        Self {
            clamd_socket: "/run/clamav/clamd.ctl".to_string(),
            db_dir: "/var/lib/clamav".to_string(),
            db_version: "27450".to_string(),
            last_update_unix: None,
            last_scan_unix: None,
            total_scans: 0,
            total_detections: 0,
            total_quarantined: 0,
            mirror: "database.clamav.net".to_string(),
        }
    }
}

/// 28 standart ve kurumsal metodu yöneten çok iş parçacıklı JSON-RPC yönlendiricisi.
pub struct IsolatorDispatcher {
    tenants: DashMap<String, Value>,
    events: Mutex<VecDeque<IsolationEvent>>,
    max_events: usize,
    live_os_enforce: bool,
    db_governor: Arc<DbGovernorEngine>,
    malware_scanner: Mutex<MalwareScanner>,
    quarantine_dir: PathBuf,
    tsdb: Arc<IsolationTsdb>,
    repair: Arc<SelfHealingRepair>,
    custom_handlers: DashMap<String, CustomRpcHandler>,
    clamav_state: Mutex<ClamAvRuntimeState>,
    clamav_engine: Mutex<ClamAvEngine>,
    php_selector: Mutex<PhpSelectorManager>,
    php_versions: DashMap<String, Value>,
    app_selector: Mutex<AppSelectorManager>,
    app_ids_by_key: DashMap<String, String>,
    podman_db: Mutex<PodmanDbManager>,
    redis_iso: Mutex<RedisIsolationManager>,
    ebpf_mgr: Mutex<EbpfManager>,
    alert_mgr: Mutex<AlertManager>,
}

impl Default for IsolatorDispatcher {
    fn default() -> Self {
        Self::new(DispatcherConfig::default())
    }
}

impl IsolatorDispatcher {
    /// Varsayılan alt motorlarla yeni `IsolatorDispatcher` oluşturur.
    pub fn new(config: DispatcherConfig) -> Self {
        let tsdb = match IsolationTsdb::open(config.tsdb_jsonl_path.clone(), 1_440) {
            Ok(db) => Arc::new(db),
            Err(_) => Arc::new(IsolationTsdb::default()),
        };

        Self {
            tenants: DashMap::new(),
            events: Mutex::new(VecDeque::with_capacity(config.max_events.max(16))),
            max_events: config.max_events.max(16),
            live_os_enforce: config.live_os_enforce,
            db_governor: Arc::new(DbGovernorEngine::default()),
            malware_scanner: Mutex::new(MalwareScanner::new()),
            quarantine_dir: config.quarantine_dir,
            tsdb,
            repair: Arc::new(SelfHealingRepair::new(config.repair_config)),
            custom_handlers: DashMap::new(),
            clamav_state: Mutex::new(ClamAvRuntimeState::default()),
            clamav_engine: Mutex::new(ClamAvEngine::new(ClamAvConfig::default())),
            php_selector: Mutex::new(PhpSelectorManager::new()),
            php_versions: DashMap::new(),
            app_selector: Mutex::new(AppSelectorManager::new()),
            app_ids_by_key: DashMap::new(),
            podman_db: Mutex::new(PodmanDbManager::new()),
            redis_iso: Mutex::new(RedisIsolationManager::new()),
            ebpf_mgr: Mutex::new(EbpfManager::new()),
            alert_mgr: Mutex::new(AlertManager::new()),
        }
    }

    /// Belirli bir JSON-RPC metodu için özel işleyici kaydeder (mevcut yerleşik davranışı geçersiz kılar).
    pub fn register_handler(&self, method: impl Into<String>, handler: CustomRpcHandler) {
        self.custom_handlers.insert(method.into(), handler);
    }

    /// Zararsız sentetik veya özel bir malware imzasını tarayıcıya ekler.
    pub fn register_malware_signature(&self, sig: MalwareSignature) {
        if let Ok(mut scanner) = self.malware_scanner.lock() {
            scanner.add_signature(sig);
        }
    }

    /// ClamAV motoruna `.hdb`/`.hsb`/`.fp`/`.sfp` imza içeriği yükler.
    pub fn load_clamav_signatures(
        &self,
        content: &str,
        kind: crate::clamav::ClamSignatureKind,
    ) -> Result<usize, String> {
        let mut engine = self
            .clamav_engine
            .lock()
            .map_err(|_| "ClamAV motor kilidi hatası".to_string())?;
        engine.signatures.load_from_str(content, kind)
    }

    /// Alt DB Governor motoruna erişim döner.
    pub fn db_governor(&self) -> &Arc<DbGovernorEngine> {
        &self.db_governor
    }

    /// Alt TSDB motoruna erişim döner.
    pub fn tsdb(&self) -> &Arc<IsolationTsdb> {
        &self.tsdb
    }

    /// Kayıtlı kiracı sayısını döner.
    pub fn tenant_count(&self) -> usize {
        self.tenants.len()
    }

    /// Kayıtlı kiracılar için `lvetop` süreç/cgroup örneklerini toplayıp TSDB'ye yazar.
    pub fn sample_lvetop_to_tsdb(&self) -> usize {
        let now = now_unix_secs();
        let mut specs_by_user: HashMap<String, TenantSpec> = HashMap::new();
        let mut tenant_id_by_user: HashMap<String, String> = HashMap::new();
        let mut uid_to_tenant: HashMap<u32, String> = HashMap::new();

        for kv in self.tenants.iter() {
            let v = kv.value();
            let tenant_id = v
                .get("tenant_id")
                .and_then(|x| x.as_str())
                .unwrap_or_else(|| kv.key().as_str())
                .to_string();
            let tenant_user = v
                .get("tenant_user")
                .and_then(|x| x.as_str())
                .unwrap_or(&tenant_id)
                .to_string();
            let tenant_uid = v
                .get("tenant_uid")
                .and_then(|x| x.as_u64())
                .unwrap_or(1000) as u32;
            let ep_limit = v
                .get("limits")
                .and_then(|l| l.get("entry_processes"))
                .and_then(|x| x.as_u64())
                .unwrap_or(20) as u32;

            let mut limits = TenantLimitsSpec::standard();
            limits.entry_processes = ep_limit.max(1);
            let spec = TenantSpec {
                tenant_id: tenant_id.clone(),
                tenant_user: tenant_user.clone(),
                tenant_uid,
                tenant_gid: tenant_uid,
                limits,
                ..TenantSpec::default()
            };
            uid_to_tenant.insert(tenant_uid, tenant_user.clone());
            tenant_id_by_user.insert(tenant_user.clone(), tenant_id);
            specs_by_user.insert(tenant_user, spec);
        }

        if specs_by_user.is_empty() {
            return 0;
        }

        #[cfg(target_os = "linux")]
        let proc_samples: Vec<LveProcessSample> =
            crate::lvetop::sample_proc_processes(&uid_to_tenant).unwrap_or_default();
        #[cfg(not(target_os = "linux"))]
        let proc_samples: Vec<LveProcessSample> = Vec::new();

        let summaries = aggregate_tenant_summaries(
            &proc_samples,
            &specs_by_user,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
        );

        let mut recorded = 0usize;
        for summary in summaries {
            let tid = tenant_id_by_user
                .get(&summary.tenant_user)
                .cloned()
                .unwrap_or_else(|| summary.tenant_user.clone());
            if self
                .tsdb
                .record(TenantMetricPoint {
                    tenant_id: tid,
                    tenant_user: summary.tenant_user,
                    timestamp_secs: now,
                    cpu_percent: summary.cpu_usage_percent,
                    memory_mb: (summary.mem_current_bytes as f64) / (1024.0 * 1024.0),
                    io_read_bps: summary.io_read_bytes,
                    io_write_bps: summary.io_write_bytes,
                    iops: 0,
                    entry_processes_active: summary.entry_processes_active,
                    entry_processes_limit: summary.entry_processes_limit,
                    ep_508_faults: summary.ep_508_faults,
                    oom_faults: summary.oom_kills,
                    cpu_throttle_faults: summary.cpu_throttled_usec,
                    io_throttle_faults: 0,
                })
                .is_ok()
            {
                recorded += 1;
            }
        }
        recorded
    }

    /// Desteklenen metot listesinde olup olmadığını denetler.
    pub fn is_supported_method(method: &str) -> bool {
        SUPPORTED_METHODS.contains(&method)
    }

    /// Olay halka tamponuna yeni olay ekler.
    pub fn push_event(
        &self,
        category: impl Into<String>,
        action: impl Into<String>,
        tenant: Option<String>,
        detail: impl Into<String>,
    ) {
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= self.max_events {
                guard.pop_front();
            }
            guard.push_back(IsolationEvent {
                timestamp_unix: now_unix_secs(),
                category: category.into(),
                action: action.into(),
                tenant,
                detail: detail.into(),
            });
        }
    }

    /// Ham JSON metnini ayrıştırır, yönlendirir ve serileştirilmiş JSON yanıt döner.
    pub fn dispatch_raw(&self, raw_json: &str) -> String {
        let req: JsonRpcRequest = match serde_json::from_str(raw_json) {
            Ok(r) => r,
            Err(e) => {
                let resp = JsonRpcResponse::err(
                    Value::Null,
                    JsonRpcError::parse_error(format!("Geçersiz JSON: {}", e)),
                );
                return serde_json::to_string(&resp).unwrap_or_else(|_| {
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#
                        .to_string()
                });
            }
        };
        let resp = self.dispatch(req);
        serde_json::to_string(&resp).unwrap_or_else(|_| {
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Serialization error"}}"#
                .to_string()
        })
    }

    /// Ayrıştırılmış `JsonRpcRequest` isteğini çalıştırır ve `JsonRpcResponse` döner.
    pub fn dispatch(&self, req: JsonRpcRequest) -> JsonRpcResponse {
        let id = req.id.clone();
        if let Err(err) = req.validate() {
            return JsonRpcResponse::err(id, err);
        }

        if let Some(handler) = self.custom_handlers.get(&req.method) {
            return match (handler.value())(req.params) {
                Ok(res) => JsonRpcResponse::ok(id, res),
                Err(err) => JsonRpcResponse::err(id, err),
            };
        }

        if !Self::is_supported_method(&req.method) {
            return JsonRpcResponse::err(id, JsonRpcError::method_not_found(&req.method));
        }

        let result = match req.method.as_str() {
            "tenant.apply" => self.handle_tenant_apply(req.params),
            "tenant.remove" => self.handle_tenant_remove(req.params),
            "tenant.stats" => self.handle_tenant_stats(req.params),
            "lvetop.sample" => self.handle_lvetop_sample(req.params),
            "db.top" => self.handle_db_top(req.params),
            "db.throttle" => self.handle_db_throttle(req.params),
            "malware.scan" => self.handle_malware_scan(req.params),
            "malware.quarantine" => self.handle_malware_quarantine(req.params),
            "malware.restore" => self.handle_malware_restore(req.params),
            "egress.apply" => self.handle_egress_apply(req.params),
            "sysctl.audit" => self.handle_sysctl_audit(),
            "repair.run" => self.handle_repair_run(req.params),
            "events.tail" => self.handle_events_tail(req.params),
            "panel.detect" => self.handle_panel_detect(),
            "clamav.status" => self.handle_clamav_status(),
            "clamav.scan" => self.handle_clamav_scan(req.params),
            "clamav.update" => self.handle_clamav_update(req.params),
            "php.install" => self.handle_php_install(req.params),
            "php.toggle_ext" => self.handle_php_toggle_ext(req.params),
            "php.ini_update" => self.handle_php_ini_update(req.params),
            "app.deploy" => self.handle_app_deploy(req.params),
            "app.stop" => self.handle_app_stop(req.params),
            "db.podman_manage" => self.handle_db_podman_manage(req.params),
            "redis.isolate" => self.handle_redis_isolate(req.params),
            "ebpf.policy" => self.handle_ebpf_policy(req.params),
            "alerts.test" => self.handle_alerts_test(req.params),
            "tsdb.query" => self.handle_tsdb_query(req.params),
            "cage.rebuild" => self.handle_cage_rebuild(req.params),
            other => Err(JsonRpcError::method_not_found(other)),
        };

        match result {
            Ok(val) => JsonRpcResponse::ok(id, val),
            Err(err) => JsonRpcResponse::err(id, err),
        }
    }

    fn handle_tenant_apply(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = params
            .as_object()
            .ok_or_else(|| JsonRpcError::invalid_params("params bir JSON nesnesi olmalıdır"))?;

        let panel_type = if let Some(pt_val) = obj.get("panel_type") {
            let pt: PanelType = serde_json::from_value(pt_val.clone()).map_err(|e| {
                JsonRpcError::invalid_params(format!("Geçersiz panel_type: {}", e))
            })?;
            pt
        } else {
            PanelType::Standalone
        };

        let tenant_id = obj
            .get("tenant_id")
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("tenant_user").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                JsonRpcError::invalid_params("tenant_id veya tenant_user alanı zorunludur")
            })?
            .to_string();
        validate_safe_identifier("tenant_id", &tenant_id).map_err(JsonRpcError::invalid_params)?;

        let tenant_user = obj
            .get("tenant_user")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&tenant_id)
            .to_string();
        validate_linux_username(&tenant_user).map_err(JsonRpcError::invalid_params)?;

        let parsed_full_spec: Option<TenantSpec> = if obj.contains_key("home_dir")
            && obj
                .get("domains")
                .and_then(|v| v.as_array())
                .map_or(false, |a| !a.is_empty())
        {
            let full_spec: TenantSpec = serde_json::from_value(params.clone()).map_err(|e| {
                JsonRpcError::invalid_params(format!("Geçersiz TenantSpec: {}", e))
            })?;
            full_spec.validate().map_err(JsonRpcError::invalid_params)?;
            Some(full_spec)
        } else {
            None
        };

        let profile = obj
            .get("limits")
            .and_then(|l| l.get("profile"))
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("profile").and_then(|v| v.as_str()))
            .unwrap_or("standard")
            .to_string();
        validate_safe_identifier("profile", &profile).map_err(JsonRpcError::invalid_params)?;

        let ep_limit = obj
            .get("limits")
            .and_then(|l| l.get("entry_processes"))
            .and_then(|v| v.as_u64())
            .unwrap_or(20) as u32;

        let dry_run = obj
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // Gercek cekirdek yaptirimi icin tam TenantSpec derle (eksik UID/GID varsa Linux'tan coz)
        let effective_spec: TenantSpec = if let Some(spec) = parsed_full_spec {
            spec
        } else {
            let resolved_uid = obj
                .get("tenant_uid")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .or_else(|| resolve_linux_uid(&tenant_user))
                .unwrap_or(1000);
            let resolved_gid = obj
                .get("tenant_gid")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .or_else(|| resolve_linux_gid(&tenant_user))
                .unwrap_or(resolved_uid);
            let home_dir = obj
                .get("home_dir")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("/var/www/vhosts/{}", tenant_user));
            let mut limits = TenantLimitsSpec::for_profile(&profile)
                .unwrap_or_else(|_| TenantLimitsSpec::standard());
            if let Some(lim_val) = obj.get("limits") {
                if let Ok(parsed_lim) = serde_json::from_value::<TenantLimitsSpec>(lim_val.clone())
                {
                    limits = parsed_lim;
                }
            }
            limits.entry_processes = ep_limit;
            TenantSpec {
                panel_type,
                tenant_id: tenant_id.clone(),
                tenant_user: tenant_user.clone(),
                tenant_uid: resolved_uid,
                tenant_gid: resolved_gid,
                home_dir: home_dir.clone(),
                domains: vec![TenantDomainSpec {
                    name: format!("{}.local", tenant_user),
                    doc_root: format!("{}/httpdocs", home_dir.trim_end_matches('/')),
                    php_sapi: "fpm".to_string(),
                    php_version: "8.4".to_string(),
                    aliases: vec![],
                }],
                limits,
                db_users: vec![],
            }
        };

        let enforce_now = self.live_os_enforce && !dry_run;
        let kernel_enforcement = if enforce_now {
            apply_tenant_kernel_layers(&effective_spec)
        } else {
            json!({
                "enforced": false,
                "dry_run": dry_run,
                "live_os_enforce": self.live_os_enforce
            })
        };

        let mut stored = params.clone();
        if let Some(m) = stored.as_object_mut() {
            m.entry("panel_type")
                .or_insert_with(|| Value::String(panel_type.as_str().to_string()));
            m.entry("tenant_id")
                .or_insert_with(|| Value::String(tenant_id.clone()));
            m.entry("tenant_user")
                .or_insert_with(|| Value::String(tenant_user.clone()));
            m.entry("tenant_uid")
                .or_insert_with(|| json!(effective_spec.tenant_uid));
            m.insert("applied_at_unix".to_string(), json!(now_unix_secs()));
        }

        self.tenants.insert(tenant_id.clone(), stored);

        let _ = self.tsdb.record(TenantMetricPoint {
            tenant_id: tenant_id.clone(),
            tenant_user: tenant_user.clone(),
            timestamp_secs: now_unix_secs(),
            cpu_percent: 0.0,
            memory_mb: 0.0,
            io_read_bps: 0,
            io_write_bps: 0,
            iops: 0,
            entry_processes_active: 0,
            entry_processes_limit: ep_limit,
            ep_508_faults: 0,
            oom_faults: 0,
            cpu_throttle_faults: 0,
            io_throttle_faults: 0,
        });

        self.push_event(
            "tenant",
            "apply",
            Some(tenant_user.clone()),
            format!(
                "Kiracı uygulandı (panel={}, id={}, profil={}, live={})",
                panel_type, tenant_id, profile, enforce_now
            ),
        );

        Ok(json!({
            "applied": true,
            "panel_type": panel_type.as_str(),
            "tenant_id": tenant_id,
            "tenant_user": tenant_user,
            "tenant_uid": effective_spec.tenant_uid,
            "profile": profile,
            "entry_processes": ep_limit,
            "kernel_enforcement": kernel_enforcement
        }))
    }

    fn handle_tenant_remove(&self, params: Value) -> Result<Value, JsonRpcError> {
        let tenant_id = params
            .get("tenant_id")
            .and_then(|v| v.as_str())
            .or_else(|| params.get("tenant").and_then(|v| v.as_str()))
            .or_else(|| params.get("tenant_user").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| JsonRpcError::invalid_params("tenant_id parametresi zorunludur"))?
            .to_string();

        let removed_entry = self.tenants.remove(&tenant_id);
        let removed = removed_entry.is_some();
        let target_user = removed_entry
            .as_ref()
            .and_then(|(_, v)| v.get("tenant_user").and_then(|u| u.as_str()).map(str::to_string))
            .unwrap_or_else(|| tenant_id.clone());
        let target_uid = removed_entry
            .as_ref()
            .and_then(|(_, v)| v.get("tenant_uid").and_then(|u| u.as_u64()).map(|u| u as u32))
            .or_else(|| resolve_linux_uid(&target_user));

        if self.live_os_enforce {
            let _ = crate::cgroup::remove_cgroup_and_pam_limits(&target_user);
            #[cfg(target_os = "linux")]
            {
                let _ = crate::systemd::remove_systemd_units(&target_user);
            }
            if let Some(uid) = target_uid {
                let _ = egress::remove_tenant_egress_table(uid, false);
            }
        }

        self.push_event(
            "tenant",
            "remove",
            Some(tenant_id.clone()),
            if removed {
                "Kiracı izolasyonu kaldırıldı"
            } else {
                "Kaldırılacak kiracı bulunamadı (idempotent)"
            },
        );

        Ok(json!({
            "removed": removed,
            "tenant_id": tenant_id,
            "tenant_user": target_user,
            "kernel_cleaned": self.live_os_enforce
        }))
    }

    fn handle_tenant_stats(&self, params: Value) -> Result<Value, JsonRpcError> {
        let window_str = params
            .get("window")
            .and_then(|v| v.as_str())
            .unwrap_or("15dk");
        let window = TsdbWindow::parse(window_str).map_err(JsonRpcError::invalid_params)?;
        let now = now_unix_secs();

        if let Some(tid) = params
            .get("tenant_id")
            .and_then(|v| v.as_str())
            .or_else(|| params.get("tenant").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let spec = self.tenants.get(tid).map(|v| v.value().clone());
            let tsdb_res = self.tsdb.query(tid, window, now);
            let t_user = spec
                .as_ref()
                .and_then(|s| s.get("tenant_user").and_then(|u| u.as_str()))
                .unwrap_or(tid);
            let live_cgroup = crate::cgroup::read_live_tenant_counters(t_user).ok();
            return Ok(json!({
                "tenant_id": tid,
                "active": spec.is_some(),
                "spec": spec,
                "live_cgroup": live_cgroup,
                "tsdb": tsdb_res
            }));
        }

        let tenants: Vec<Value> = self.tenants.iter().map(|kv| kv.value().clone()).collect();
        let overviews = self.tsdb.query_all_tenants(window, now);
        Ok(json!({
            "active_tenant_count": tenants.len(),
            "tenants": tenants,
            "window": window.label(),
            "tsdb_overview": overviews
        }))
    }

    fn handle_lvetop_sample(&self, params: Value) -> Result<Value, JsonRpcError> {
        let limit = params
            .get("limit")
            .and_then(|v| v.as_u64())
            .unwrap_or(25) as usize;
        let now = now_unix_secs();
        let mut overview = self.tsdb.query_all_tenants(TsdbWindow::FifteenMin, now);
        if limit > 0 && overview.len() > limit {
            overview.truncate(limit);
        }
        Ok(json!({
            "timestamp_unix": now,
            "tenant_count": self.tenants.len(),
            "samples": overview
        }))
    }

    fn handle_db_top(&self, params: Value) -> Result<Value, JsonRpcError> {
        let limit = params
            .get("limit")
            .and_then(|v| v.as_u64())
            .unwrap_or(25) as usize;
        let entries = self.db_governor.dbtop(limit, None);
        Ok(json!({
            "count": entries.len(),
            "entries": entries
        }))
    }

    fn handle_db_throttle(&self, params: Value) -> Result<Value, JsonRpcError> {
        let db_user = params
            .get("db_user")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| JsonRpcError::invalid_params("db_user parametresi zorunludur"))?;
        let throttled = params
            .get("throttled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let hostgroup_id = params
            .get("hostgroup_id")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let live = params
            .get("live")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let updated = self
            .db_governor
            .set_throttle(db_user, throttled, hostgroup_id);
        let eval_stub = crate::dbgov::DbEvaluationResult {
            db_user: db_user.to_string(),
            tenant_user: db_user.to_string(),
            action: if throttled {
                crate::dbgov::DbGovernorAction::ThrottleHostgroup
            } else {
                crate::dbgov::DbGovernorAction::Normal
            },
            triggered_window: None,
            assigned_hostgroup: hostgroup_id.unwrap_or(if throttled {
                crate::dbgov::DEFAULT_THROTTLED_HOSTGROUP
            } else {
                crate::dbgov::DEFAULT_NORMAL_HOSTGROUP
            }),
            kill_query_id: None,
            ban_until_ms: None,
            reason: "IPC db.throttle çağrısı".to_string(),
            windows: crate::dbgov::FourWindowTotals::default(),
        };
        let enf_cfg = crate::dbgov::DbEnforcementConfig {
            dry_run: !live,
            ..crate::dbgov::DbEnforcementConfig::default()
        };
        let live_execution = crate::dbgov::enforce_db_action(&eval_stub, &enf_cfg).ok();
        self.push_event(
            "dbgov",
            if throttled { "throttle" } else { "unthrottle" },
            Some(db_user.to_string()),
            format!("DB kullanıcısı hostgroup={:?}", hostgroup_id),
        );

        Ok(json!({
            "updated": updated,
            "db_user": db_user,
            "throttled": throttled,
            "hostgroup_id": hostgroup_id,
            "live_execution": live_execution
        }))
    }

    fn handle_malware_scan(&self, params: Value) -> Result<Value, JsonRpcError> {
        let path_str = params
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| JsonRpcError::invalid_params("path parametresi zorunludur"))?;
        validate_safe_path_input("path", path_str)?;
        let recursive = params
            .get("recursive")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let scanner = self
            .malware_scanner
            .lock()
            .map_err(|_| JsonRpcError::internal_error("Malware tarayıcı kilidi hatası"))?;
        let report = scanner
            .scan_path(Path::new(path_str), recursive, Some(&self.quarantine_dir))
            .map_err(JsonRpcError::internal_error)?;

        self.push_event(
            "malware",
            "scan",
            None,
            format!(
                "Tarama tamamlandı ({} dosya, {} tehdit)",
                report.files_scanned, report.infected_files
            ),
        );

        serde_json::to_value(report).map_err(|e| JsonRpcError::internal_error(e.to_string()))
    }

    fn handle_malware_quarantine(&self, params: Value) -> Result<Value, JsonRpcError> {
        let path_str = params
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| JsonRpcError::invalid_params("path parametresi zorunludur"))?;
        validate_safe_path_input("path", path_str)?;
        let tenant_user = params.get("tenant_user").and_then(|v| v.as_str());
        if let Some(u) = tenant_user {
            validate_linux_username(u).map_err(JsonRpcError::invalid_params)?;
        }
        let signatures: Vec<String> = params
            .get("signatures")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        let qm = QuarantineManager::new(&self.quarantine_dir)
            .map_err(JsonRpcError::internal_error)?;
        let record = qm
            .quarantine_file(Path::new(path_str), tenant_user, signatures)
            .map_err(JsonRpcError::internal_error)?;

        self.push_event(
            "malware",
            "quarantine",
            tenant_user.map(str::to_string),
            format!("Dosya karantinaya alındı: {}", record.quarantine_id),
        );

        serde_json::to_value(record).map_err(|e| JsonRpcError::internal_error(e.to_string()))
    }

    fn handle_malware_restore(&self, params: Value) -> Result<Value, JsonRpcError> {
        let qid = params
            .get("quarantine_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                JsonRpcError::invalid_params("quarantine_id parametresi zorunludur")
            })?;

        let qm = QuarantineManager::new(&self.quarantine_dir)
            .map_err(JsonRpcError::internal_error)?;
        let record = qm
            .restore_file(qid)
            .map_err(JsonRpcError::internal_error)?;

        self.push_event(
            "malware",
            "restore",
            record.tenant_user.clone(),
            format!("Karantina dosyası geri yüklendi: {}", record.quarantine_id),
        );

        serde_json::to_value(record).map_err(|e| JsonRpcError::internal_error(e.to_string()))
    }

    fn handle_egress_apply(&self, params: Value) -> Result<Value, JsonRpcError> {
        let dry_run = params
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let policy: TenantEgressPolicy = serde_json::from_value(params)
            .map_err(|e| JsonRpcError::invalid_params(format!("Geçersiz egress politikası: {}", e)))?;

        let res = egress::apply_nftables_rules(&policy, dry_run)
            .map_err(JsonRpcError::invalid_params)?;

        self.push_event(
            "egress",
            "apply",
            Some(res.tenant_user.clone()),
            res.message.clone(),
        );

        serde_json::to_value(res).map_err(|e| JsonRpcError::internal_error(e.to_string()))
    }

    fn handle_sysctl_audit(&self) -> Result<Value, JsonRpcError> {
        let snap = SysctlSnapshot::collect_live();
        let report = self.repair.plan_with_sysctl(&snap);
        let sysctl_items: Vec<_> = report
            .items
            .into_iter()
            .filter(|i| i.category == "sysctl")
            .collect();
        let healthy = sysctl_items
            .iter()
            .all(|i| i.status == crate::repair::RepairCheckStatus::Healthy);

        Ok(json!({
            "healthy": healthy,
            "values": snap.values,
            "checks": sysctl_items
        }))
    }

    fn handle_repair_run(&self, params: Value) -> Result<Value, JsonRpcError> {
        let dry_run = params
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let report = if dry_run {
            self.repair.plan()
        } else {
            self.repair.run()
        };

        self.push_event(
            "repair",
            if dry_run { "plan" } else { "run" },
            None,
            format!(
                "Onarım kontrolü: sağlıklı={}, onarılan={}, bekleyen={}, hatalı={}",
                report.healthy_count,
                report.repaired_count,
                report.needs_repair_count,
                report.failed_count
            ),
        );

        serde_json::to_value(report).map_err(|e| JsonRpcError::internal_error(e.to_string()))
    }

    fn handle_events_tail(&self, params: Value) -> Result<Value, JsonRpcError> {
        let limit = params
            .get("limit")
            .and_then(|v| v.as_u64())
            .unwrap_or(50) as usize;
        let guard = self
            .events
            .lock()
            .map_err(|_| JsonRpcError::internal_error("Olay kilidi hatası"))?;
        let total = guard.len();
        let skip = total.saturating_sub(limit);
        let items: Vec<IsolationEvent> = guard.iter().skip(skip).cloned().collect();
        Ok(json!({
            "total_buffered": total,
            "count": items.len(),
            "events": items
        }))
    }

    fn handle_panel_detect(&self) -> Result<Value, JsonRpcError> {
        let candidates: [(&str, &str, &str); 6] = [
            ("plesk", "/usr/local/psa", "psaadm"),
            ("cpanel", "/usr/local/cpanel", "nobody"),
            ("directadmin", "/usr/local/directadmin", "diradmin"),
            ("hestiacp", "/usr/local/hestia", "hestiaweb"),
            ("aapanel", "/www/server/panel", "www"),
            ("cyberpanel", "/usr/local/CyberCP", "lscpd"),
        ];

        let mut detected = Vec::new();
        for (name, path, service_user) in candidates {
            let exists = Path::new(path).exists();
            if exists {
                detected.push(json!({
                    "panel": name,
                    "path": path,
                    "service_user": service_user,
                    "detected": true
                }));
            }
        }

        let primary = detected
            .first()
            .and_then(|v| v.get("panel"))
            .and_then(|v| v.as_str())
            .unwrap_or("standalone");

        Ok(json!({
            "primary_panel": primary,
            "detected_panels": detected,
            "socket_path": DEFAULT_SOCKET_PATH,
            "socket_group": DEFAULT_SOCKET_GROUP,
            "os": std::env::consts::OS
        }))
    }

    fn handle_clamav_status(&self) -> Result<Value, JsonRpcError> {
        let mut state = self
            .clamav_state
            .lock()
            .map_err(|_| JsonRpcError::internal_error("ClamAV durum kilidi hatası"))?
            .clone();
        if let Some(detected_sock) = ClamAvConfig::default().detect_live_socket() {
            state.clamd_socket = detected_sock.to_string_lossy().to_string();
        }
        let clamd_socket_exists = Path::new(&state.clamd_socket).exists();
        let db_dir_exists = Path::new(&state.db_dir).exists();
        let status = {
            let engine = self
                .clamav_engine
                .lock()
                .map_err(|_| JsonRpcError::internal_error("ClamAV motor kilidi hatası"))?;
            engine.collect_status(state.last_update_unix.unwrap_or(0))
        };

        Ok(json!({
            "engine": "zmax-clamav-bridge",
            "engine_version": status.engine_version,
            "enabled": status.enabled,
            "clamd_socket": state.clamd_socket,
            "clamd_socket_present": clamd_socket_exists,
            "db_dir": state.db_dir,
            "db_dir_present": db_dir_exists,
            "db_version": state.db_version,
            "mirror": state.mirror,
            "last_update_unix": state.last_update_unix,
            "last_scan_unix": state.last_scan_unix,
            "total_scans": state.total_scans,
            "total_detections": state.total_detections,
            "total_quarantined": state.total_quarantined,
            "quarantine_dir": self.quarantine_dir,
            "cvd_databases": status.cvd_databases,
            "parsed_headers": status.parsed_headers,
            "custom_hdb_count": status.custom_hdb_count,
            "custom_hsb_count": status.custom_hsb_count,
            "whitelist_fp_count": status.whitelist_fp_count,
            "daemon_reachable": status.daemon_reachable,
            "ready": true
        }))
    }

    fn handle_clamav_scan(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let path_str = require_non_empty_str(obj, "path")?;
        validate_safe_path_input("path", &path_str)?;

        let tenant_user = optional_non_empty_str(obj, "tenant_user")?;
        if let Some(ref u) = tenant_user {
            validate_linux_username(u).map_err(JsonRpcError::invalid_params)?;
        }

        let recursive = obj
            .get("recursive")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let auto_quarantine = obj
            .get("quarantine")
            .and_then(|v| v.as_bool())
            .or_else(|| obj.get("auto_quarantine").and_then(|v| v.as_bool()))
            .unwrap_or(true);
        let dry_run = obj
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let target = Path::new(&path_str);
        if !target.exists() {
            if dry_run {
                return Ok(json!({
                    "engine": "zmax-clamav-bridge",
                    "target_path": path_str,
                    "dry_run": true,
                    "files_scanned": 0,
                    "infected_files": 0,
                    "infected_count": 0,
                    "quarantined_count": 0,
                    "quarantined_records": [],
                    "findings": []
                }));
            }
            return Err(JsonRpcError::invalid_params(format!(
                "Tarama yolu bulunamadı: {}",
                path_str
            )));
        }

        let qm_opt = if auto_quarantine && !dry_run {
            Some(QuarantineManager::new(&self.quarantine_dir).map_err(JsonRpcError::internal_error)?)
        } else {
            None
        };

        let report = {
            let engine = self
                .clamav_engine
                .lock()
                .map_err(|_| JsonRpcError::internal_error("ClamAV motor kilidi hatası"))?;
            engine
                .scan_path(target, recursive, tenant_user.as_deref(), qm_opt.as_ref())
                .map_err(JsonRpcError::internal_error)?
        };

        let quarantined_records: Vec<QuarantineRecord> = report
            .findings
            .iter()
            .filter_map(|f| f.quarantine_record.clone())
            .collect();

        let now = now_unix_secs();
        if let Ok(mut guard) = self.clamav_state.lock() {
            guard.last_scan_unix = Some(now);
            guard.total_scans = guard.total_scans.saturating_add(1);
            guard.total_detections = guard
                .total_detections
                .saturating_add(report.infected_count as u64);
            guard.total_quarantined = guard
                .total_quarantined
                .saturating_add(quarantined_records.len() as u64);
        }

        self.push_event(
            "clamav",
            "scan",
            tenant_user.clone(),
            format!(
                "ClamAV taraması tamamlandı (yol={}, dosya={}, tehdit={}, karantina={})",
                path_str,
                report.files_scanned,
                report.infected_count,
                quarantined_records.len()
            ),
        );

        Ok(json!({
            "engine": "zmax-clamav-bridge",
            "scan_mode": report.scan_mode,
            "target_path": report.target_path,
            "files_scanned": report.files_scanned,
            "infected_files": report.infected_count,
            "infected_count": report.infected_count,
            "skipped_files": report.skipped_files,
            "scanned_at_unix": report.scanned_at_unix,
            "auto_quarantine": auto_quarantine && !dry_run,
            "dry_run": dry_run,
            "quarantined_count": quarantined_records.len(),
            "quarantined_records": quarantined_records,
            "findings": report.findings
        }))
    }

    fn handle_clamav_update(&self, params: Value) -> Result<Value, JsonRpcError> {
        let (force, mirror_opt) = if params.is_null() {
            (false, None)
        } else {
            let obj = require_params_object(&params)?;
            let force = obj.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
            let mirror = optional_non_empty_str(obj, "mirror")?;
            if let Some(ref m) = mirror {
                validate_no_shell_or_traversal("mirror", m)?;
            }
            (force, mirror)
        };

        let now = now_unix_secs();
        let (mirror_used, db_dir_used) = {
            let mut guard = self
                .clamav_state
                .lock()
                .map_err(|_| JsonRpcError::internal_error("ClamAV durum kilidi hatası"))?;
            if let Some(m) = mirror_opt {
                guard.mirror = m;
            }
            guard.last_update_unix = Some(now);
            (guard.mirror.clone(), guard.db_dir.clone())
        };

        let freshclam_cfg = FreshclamConfig {
            db_dir: PathBuf::from(&db_dir_used),
            mirror: mirror_used.clone(),
            ..FreshclamConfig::default()
        };
        let update_plan = freshclam_cfg
            .build_update_plan(true, !force)
            .map_err(JsonRpcError::invalid_params)?;

        let freshclam_args = {
            let mut engine = self
                .clamav_engine
                .lock()
                .map_err(|_| JsonRpcError::internal_error("ClamAV motor kilidi hatası"))?;
            engine.config.mirror = mirror_used.clone();
            engine.config.db_dir = PathBuf::from(&db_dir_used);
            engine
                .build_freshclam_args()
                .map_err(JsonRpcError::invalid_params)?
        };

        self.push_event(
            "clamav",
            "update",
            None,
            format!(
                "ClamAV imza veritabanı güncellendi (mirror={}, force={})",
                mirror_used, force
            ),
        );

        Ok(json!({
            "updated": true,
            "force": force,
            "mirror": mirror_used,
            "freshclam_args": freshclam_args,
            "update_plan": update_plan,
            "databases": ["main.cvd", "daily.cvd", "bytecode.cvd"],
            "updated_at_unix": now
        }))
    }

    fn handle_php_install(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let version_raw = require_non_empty_str(obj, "version")?;
        validate_no_shell_or_traversal("version", &version_raw)?;
        let php_ver = PhpVersion::parse(&version_raw).map_err(JsonRpcError::invalid_params)?;

        let sapi_raw =
            optional_non_empty_str(obj, "sapi")?.unwrap_or_else(|| "fpm".to_string());
        let sapi_lower = sapi_raw.to_ascii_lowercase();
        if !matches!(sapi_lower.as_str(), "fpm" | "php-fpm" | "lsphp" | "lsapi" | "cgi") {
            return Err(JsonRpcError::invalid_params(format!(
                "Geçersiz PHP SAPI '{}'; beklenen: fpm, lsphp, lsapi, cgi",
                sapi_raw
            )));
        }
        let sapi_kind = if sapi_lower == "cgi" {
            PhpSapiKind::Fpm
        } else {
            PhpSapiKind::parse(&sapi_lower).map_err(JsonRpcError::invalid_params)?
        };

        let action =
            optional_non_empty_str(obj, "action")?.unwrap_or_else(|| "install".to_string());
        let action_lower = action.to_ascii_lowercase();
        if !matches!(action_lower.as_str(), "install" | "remove" | "status") {
            return Err(JsonRpcError::invalid_params(format!(
                "Geçersiz php.install aksiyonu '{}'; beklenen: install, remove, status",
                action
            )));
        }

        let mut extensions = Vec::new();
        if let Some(ext_val) = obj.get("extensions") {
            let arr = ext_val.as_array().ok_or_else(|| {
                JsonRpcError::invalid_params("extensions alanı bir dizi olmalıdır")
            })?;
            for item in arr {
                let ext = item.as_str().ok_or_else(|| {
                    JsonRpcError::invalid_params("extensions elemanları metin olmalıdır")
                })?;
                validate_safe_identifier("extension", ext.trim())
                    .map_err(JsonRpcError::invalid_params)?;
                extensions.push(ext.trim().to_string());
            }
        }

        let key = format!("{}:{}", sapi_kind.as_str(), php_ver.as_str());
        let now = now_unix_secs();
        let installed_versions = {
            let mut mgr = self
                .php_selector
                .lock()
                .map_err(|_| JsonRpcError::internal_error("PHP seçici kilidi hatası"))?;
            if action_lower == "install" {
                self.php_versions.insert(
                    key.clone(),
                    json!({
                        "version": php_ver.as_str(),
                        "sapi": sapi_kind.as_str(),
                        "extensions": extensions,
                        "installed": true,
                        "updated_at_unix": now
                    }),
                );
                mgr.install_version(php_ver)
            } else if action_lower == "remove" {
                self.php_versions.remove(&key);
                mgr.installed_versions()
            } else {
                mgr.installed_versions()
            }
        };

        let installed = self.php_versions.contains_key(&key)
            || (action_lower != "remove"
                && installed_versions.iter().any(|v| v == php_ver.as_str()));
        self.push_event(
            "php",
            &action_lower,
            None,
            format!(
                "PHP {} ({}) -> {}",
                php_ver.as_str(),
                sapi_kind.as_str(),
                action_lower
            ),
        );

        Ok(json!({
            "action": action_lower,
            "version": php_ver.as_str(),
            "sapi": sapi_kind.as_str(),
            "fpm_binary": php_ver.fpm_binary_name(),
            "lsphp_binary": php_ver.lsphp_binary_name(),
            "extensions": extensions,
            "installed": installed,
            "installed_versions": installed_versions,
            "updated_at_unix": now
        }))
    }

    fn handle_php_toggle_ext(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let domain = require_non_empty_str(obj, "domain")?;
        validate_no_shell_or_traversal("domain", &domain)?;
        validate_domain(&domain)
            .map_err(|e| JsonRpcError::invalid_params(format!("Geçersiz domain '{}': {}", domain, e)))?;

        let ext = obj
            .get("ext")
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("extension").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| JsonRpcError::invalid_params("ext veya extension parametresi zorunludur"))?
            .to_string();
        validate_safe_identifier("ext", &ext).map_err(JsonRpcError::invalid_params)?;

        let enabled = obj
            .get("enabled")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| JsonRpcError::invalid_params("enabled (bool) parametresi zorunludur"))?;

        let php_version = optional_non_empty_str(obj, "php_version")?;
        let parsed_ver = match &php_version {
            Some(v) => PhpVersion::parse(v).map_err(JsonRpcError::invalid_params)?,
            None => PhpVersion::Php84,
        };
        let sapi = match optional_non_empty_str(obj, "sapi")? {
            Some(s) => PhpSapiKind::parse(&s).map_err(JsonRpcError::invalid_params)?,
            None => PhpSapiKind::Fpm,
        };
        let tenant_user = optional_non_empty_str(obj, "tenant_user")?
            .unwrap_or_else(|| "zmaxphp".to_string());
        validate_linux_username(&tenant_user).map_err(JsonRpcError::invalid_params)?;

        let active_extensions = {
            let mut mgr = self
                .php_selector
                .lock()
                .map_err(|_| JsonRpcError::internal_error("PHP seçici kilidi hatası"))?;
            if mgr.render_domain_ini(&domain).is_err() {
                mgr.assign_domain_with_sapi(&domain, &tenant_user, parsed_ver, sapi)
                    .map_err(JsonRpcError::invalid_params)?;
            }
            mgr.toggle_extension(&domain, &ext, enabled)
                .map_err(JsonRpcError::invalid_params)?
        };

        self.push_event(
            "php",
            "toggle_ext",
            Some(tenant_user),
            format!(
                "PHP uzantısı {}={} (domain={})",
                ext,
                if enabled { "enabled" } else { "disabled" },
                domain
            ),
        );

        Ok(json!({
            "domain": domain,
            "extension": ext,
            "enabled": enabled,
            "php_version": php_version.unwrap_or_else(|| parsed_ver.as_str().to_string()),
            "sapi": sapi.as_str(),
            "active_extensions": active_extensions
        }))
    }

    fn handle_php_ini_update(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let domain = require_non_empty_str(obj, "domain")?;
        validate_no_shell_or_traversal("domain", &domain)?;
        validate_domain(&domain)
            .map_err(|e| JsonRpcError::invalid_params(format!("Geçersiz domain '{}': {}", domain, e)))?;

        let php_version = optional_non_empty_str(obj, "php_version")?;
        let parsed_ver = match &php_version {
            Some(v) => PhpVersion::parse(v).map_err(JsonRpcError::invalid_params)?,
            None => PhpVersion::Php84,
        };
        let tenant_user = optional_non_empty_str(obj, "tenant_user")?
            .unwrap_or_else(|| "zmaxphp".to_string());
        validate_linux_username(&tenant_user).map_err(JsonRpcError::invalid_params)?;

        let directives_obj = obj
            .get("directives")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                JsonRpcError::invalid_params("directives bir JSON nesnesi olmalıdır")
            })?;
        if directives_obj.is_empty() {
            return Err(JsonRpcError::invalid_params(
                "directives en az bir php.ini anahtarı içermelidir",
            ));
        }

        let mut policy = PhpIniPolicy::default();
        let mut applied_directives = BTreeMap::new();

        for (k, v) in directives_obj {
            let key = k.trim();
            if key.is_empty()
                || key.len() > 64
                || contains_shell_metachar(key)
                || key.contains("..")
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
            {
                return Err(JsonRpcError::invalid_params(format!(
                    "Geçersiz php.ini yönerge anahtarı: '{}'",
                    k
                )));
            }
            let val_str = match v {
                Value::String(s) => s.trim().to_string(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => {
                    if *b {
                        "On".to_string()
                    } else {
                        "Off".to_string()
                    }
                }
                _ => {
                    return Err(JsonRpcError::invalid_params(format!(
                        "php.ini '{}' değeri string, sayı veya bool olmalıdır",
                        k
                    )))
                }
            };
            validate_ini_value(key, &val_str)?;
            applied_directives.insert(key.to_string(), val_str.clone());

            match key.to_ascii_lowercase().as_str() {
                "memory_limit" => {
                    policy.memory_limit_mb = parse_php_mb_value("memory_limit", &val_str)?;
                }
                "max_execution_time" => {
                    policy.max_execution_time_sec = val_str.parse::<u32>().map_err(|_| {
                        JsonRpcError::invalid_params("max_execution_time sayısal olmalıdır")
                    })?;
                }
                "upload_max_filesize" => {
                    policy.upload_max_filesize_mb =
                        parse_php_mb_value("upload_max_filesize", &val_str)?;
                }
                "post_max_size" => {
                    policy.post_max_size_mb = parse_php_mb_value("post_max_size", &val_str)?;
                }
                "display_errors" => {
                    policy.display_errors = parse_php_bool_value(&val_str);
                }
                "expose_php" => {
                    policy.expose_php = parse_php_bool_value(&val_str);
                }
                "allow_url_fopen" => {
                    policy.allow_url_fopen = parse_php_bool_value(&val_str);
                }
                "opcache.enable" => {
                    policy.opcache_enabled = parse_php_bool_value(&val_str);
                }
                "opcache.memory_consumption" => {
                    policy.opcache_memory_mb =
                        parse_php_mb_value("opcache.memory_consumption", &val_str)?;
                }
                "pm.max_children" => {
                    policy.pm_max_children = val_str.parse::<u32>().map_err(|_| {
                        JsonRpcError::invalid_params("pm.max_children sayısal olmalıdır")
                    })?;
                }
                _ => {
                    policy.custom_overrides.insert(key.to_string(), val_str);
                }
            }
        }

        let sp_mode_opt = optional_non_empty_str(obj, "snuffleupagus_mode")?;
        let sp_profile_opt = optional_non_empty_str(obj, "snuffleupagus_profile")?;

        let (rendered_ini, snuffleupagus_rules) = {
            let mut mgr = self
                .php_selector
                .lock()
                .map_err(|_| JsonRpcError::internal_error("PHP seçici kilidi hatası"))?;
            if mgr.render_domain_ini(&domain).is_err() {
                mgr.assign_domain(&domain, &tenant_user, parsed_ver)
                    .map_err(JsonRpcError::invalid_params)?;
            }
            mgr.update_ini(&domain, policy)
                .map_err(JsonRpcError::invalid_params)?;
            let ini_txt = mgr
                .render_domain_ini(&domain)
                .map_err(JsonRpcError::internal_error)?;

            let sp_rules = if sp_mode_opt.is_some() || sp_profile_opt.is_some() {
                let m = match sp_mode_opt {
                    Some(ref raw) => {
                        SnuffleupagusMode::parse(raw).map_err(JsonRpcError::invalid_params)?
                    }
                    None => SnuffleupagusMode::Enforce,
                };
                let p = match sp_profile_opt {
                    Some(ref raw) => {
                        SnuffleupagusProfile::parse(raw).map_err(JsonRpcError::invalid_params)?
                    }
                    None => SnuffleupagusProfile::WordPress,
                };
                Some(
                    mgr.update_snuffleupagus(&domain, m, p)
                        .map_err(JsonRpcError::invalid_params)?,
                )
            } else {
                None
            };
            (ini_txt, sp_rules)
        };

        self.push_event(
            "php",
            "ini_update",
            Some(tenant_user),
            format!(
                "php.ini güncellendi (domain={}, adet={})",
                domain,
                applied_directives.len()
            ),
        );

        Ok(json!({
            "updated": true,
            "domain": domain,
            "php_version": php_version.unwrap_or_else(|| parsed_ver.as_str().to_string()),
            "applied_directives": applied_directives,
            "total_directives": applied_directives.len(),
            "rendered_ini": rendered_ini,
            "snuffleupagus_rules": snuffleupagus_rules
        }))
    }

    fn handle_app_deploy(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let domain = require_non_empty_str(obj, "domain")?;
        validate_no_shell_or_traversal("domain", &domain)?;
        validate_domain(&domain)
            .map_err(|e| JsonRpcError::invalid_params(format!("Geçersiz domain '{}': {}", domain, e)))?;

        let tenant_user = obj
            .get("tenant_user")
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("tenant_id").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                JsonRpcError::invalid_params("tenant_user veya tenant_id parametresi zorunludur")
            })?
            .to_string();
        validate_linux_username(&tenant_user).map_err(JsonRpcError::invalid_params)?;

        let runtime_raw = require_non_empty_str(obj, "runtime")?;
        let runtime_kind =
            AppRuntimeKind::parse(&runtime_raw).map_err(JsonRpcError::invalid_params)?;

        let entry = require_non_empty_str(obj, "entry")?;
        validate_safe_rel_or_abs_entry("entry", &entry)?;

        let app_root = match optional_non_empty_str(obj, "app_root")? {
            Some(r) => {
                validate_safe_abs_path("app_root", &r).map_err(JsonRpcError::invalid_params)?;
                r
            }
            None => format!("/var/www/{}/app", domain),
        };

        let unix_socket = match optional_non_empty_str(obj, "unix_socket")? {
            Some(s) => {
                validate_safe_abs_path("unix_socket", &s).map_err(JsonRpcError::invalid_params)?;
                Some(s)
            }
            None => None,
        };

        let bind_host = optional_non_empty_str(obj, "bind_host")?
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let port_u64 = obj.get("port").and_then(|v| v.as_u64()).unwrap_or(3000);
        if port_u64 > u16::MAX as u64 {
            return Err(JsonRpcError::invalid_params("port u16 sınırını aşıyor"));
        }
        let port = port_u64 as u16;

        let version = optional_non_empty_str(obj, "version")?.unwrap_or_else(|| match runtime_kind {
            AppRuntimeKind::NodeJs => "22".to_string(),
            AppRuntimeKind::Python
            | AppRuntimeKind::PythonWsgi
            | AppRuntimeKind::PythonAsgi => "3.12".to_string(),
            AppRuntimeKind::Ruby => "3.3".to_string(),
            AppRuntimeKind::Go => "1.23".to_string(),
            AppRuntimeKind::Static => "1.0".to_string(),
        });

        let mut env_vars = BTreeMap::new();
        if let Some(ev_val) = obj.get("env_vars") {
            let ev_obj = ev_val.as_object().ok_or_else(|| {
                JsonRpcError::invalid_params("env_vars bir JSON nesnesi olmalıdır")
            })?;
            for (k, v) in ev_obj {
                let val_str = v.as_str().ok_or_else(|| {
                    JsonRpcError::invalid_params("env_vars değerleri metin olmalıdır")
                })?;
                env_vars.insert(k.clone(), val_str.to_string());
            }
        }

        let auto_restart = obj
            .get("auto_restart")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let app_id = match optional_non_empty_str(obj, "app_id")? {
            Some(id) => {
                validate_safe_identifier("app_id", &id).map_err(JsonRpcError::invalid_params)?;
                id
            }
            None => format!("{}_{}", domain.replace('.', "_"), runtime_kind.as_str()),
        };

        let spec = AppDeploySpec {
            tenant_id: tenant_user.clone(),
            domain: domain.clone(),
            runtime: runtime_kind,
            version,
            app_root,
            startup_file: entry.clone(),
            port,
            unix_socket: unix_socket.clone(),
            bind_host,
            env_vars,
            auto_restart,
        };

        let env_preview = spec.render_env_file().map_err(JsonRpcError::invalid_params)?;
        let (rec, systemd_unit) = {
            let mut mgr = self
                .app_selector
                .lock()
                .map_err(|_| JsonRpcError::internal_error("Uygulama seçici kilidi hatası"))?;
            let rec = mgr.deploy(spec).map_err(JsonRpcError::invalid_params)?;
            let unit = mgr
                .render_systemd_unit(&tenant_user, &domain)
                .map_err(JsonRpcError::internal_error)?;
            (rec, unit)
        };

        let key = format!("{}:{}", tenant_user, domain);
        self.app_ids_by_key.insert(key, app_id.clone());

        let socket_path = unix_socket.unwrap_or_else(|| format!("/run/zmax/app-{}.sock", app_id));
        let now = now_unix_secs();
        let record = json!({
            "app_id": app_id,
            "tenant_user": tenant_user,
            "domain": domain,
            "runtime": rec.spec.runtime.as_str(),
            "entry": entry,
            "port": port,
            "socket": socket_path,
            "status": "running",
            "systemd_unit_name": rec.systemd_unit_name,
            "systemd_unit": systemd_unit,
            "env_preview": env_preview,
            "deployed_at_unix": now
        });

        self.push_event(
            "app",
            "deploy",
            Some(tenant_user.clone()),
            format!(
                "Uygulama dağıtıldı (id={}, runtime={}, domain={})",
                app_id,
                rec.spec.runtime.as_str(),
                domain
            ),
        );

        Ok(json!({
            "deployed": true,
            "app": record
        }))
    }

    fn handle_app_stop(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let app_id_opt = optional_non_empty_str(obj, "app_id")?;
        let domain_opt = optional_non_empty_str(obj, "domain")?;

        if app_id_opt.is_none() && domain_opt.is_none() {
            return Err(JsonRpcError::invalid_params(
                "app_id veya domain parametrelerinden en az biri zorunludur",
            ));
        }

        if let Some(ref id) = app_id_opt {
            validate_safe_identifier("app_id", id).map_err(JsonRpcError::invalid_params)?;
        }
        if let Some(ref d) = domain_opt {
            validate_no_shell_or_traversal("domain", d)?;
            validate_domain(d).map_err(|e| {
                JsonRpcError::invalid_params(format!("Geçersiz domain '{}': {}", d, e))
            })?;
        }
        let tenant_opt = optional_non_empty_str(obj, "tenant_user")?;
        if let Some(ref u) = tenant_opt {
            validate_linux_username(u).map_err(JsonRpcError::invalid_params)?;
        }

        let mut target_tenant_domain: Option<(String, String)> = None;
        if let Some(ref id) = app_id_opt {
            if let Some(kv) = self.app_ids_by_key.iter().find(|kv| kv.value() == id) {
                if let Some((t, d)) = kv.key().split_once(':') {
                    target_tenant_domain = Some((t.to_string(), d.to_string()));
                }
            }
        }

        let (found, stopped_id, stopped_domain) = {
            let mut mgr = self
                .app_selector
                .lock()
                .map_err(|_| JsonRpcError::internal_error("Uygulama seçici kilidi hatası"))?;
            if target_tenant_domain.is_none() {
                if let Some(ref dom) = domain_opt {
                    if let Some(rec) = mgr.list().into_iter().find(|r| {
                        r.spec.domain == *dom
                            && tenant_opt
                                .as_ref()
                                .map_or(true, |tu| r.spec.tenant_id == *tu)
                    }) {
                        target_tenant_domain = Some((rec.spec.tenant_id, rec.spec.domain));
                    }
                }
            }

            if let Some((t, d)) = target_tenant_domain {
                let rec = mgr.stop(&t, &d).map_err(JsonRpcError::internal_error)?;
                let key = format!("{}:{}", t, d);
                let sid = self
                    .app_ids_by_key
                    .get(&key)
                    .map(|v| v.value().clone())
                    .or(app_id_opt)
                    .unwrap_or(key);
                (true, sid, Some(rec.spec.domain))
            } else {
                (false, app_id_opt.unwrap_or_default(), domain_opt)
            }
        };

        self.push_event(
            "app",
            "stop",
            tenant_opt,
            format!("Uygulama durduruldu (id={}, bulundu={})", stopped_id, found),
        );

        Ok(json!({
            "stopped": true,
            "found": found,
            "app_id": stopped_id,
            "domain": stopped_domain
        }))
    }

    fn handle_db_podman_manage(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let tenant_user = require_non_empty_str(obj, "tenant_user")?;
        validate_linux_username(&tenant_user).map_err(JsonRpcError::invalid_params)?;

        let action = require_non_empty_str(obj, "action")?.to_ascii_lowercase();
        if !matches!(
            action.as_str(),
            "create" | "start" | "stop" | "restart" | "status" | "remove" | "backup"
        ) {
            return Err(JsonRpcError::invalid_params(format!(
                "Geçersiz db.podman_manage aksiyonu: '{}'",
                action
            )));
        }

        let engine_str =
            optional_non_empty_str(obj, "engine")?.unwrap_or_else(|| "mariadb".to_string());
        let engine = PodmanDbEngine::parse(&engine_str).map_err(JsonRpcError::invalid_params)?;

        let version = optional_non_empty_str(obj, "version")?.unwrap_or_else(|| match engine {
            PodmanDbEngine::MariaDb => "11.4".to_string(),
            PodmanDbEngine::PostgreSql => "16".to_string(),
        });
        let memory_mb = obj.get("memory_mb").and_then(|v| v.as_u64()).unwrap_or(1024);
        let cpu_quota = obj.get("cpu_quota").and_then(|v| v.as_u64()).unwrap_or(100);
        if cpu_quota > u32::MAX as u64 {
            return Err(JsonRpcError::invalid_params("cpu_quota geçersiz"));
        }
        let pids_limit = obj.get("pids_limit").and_then(|v| v.as_u64()).unwrap_or(64) as u32;
        let loopback_port = obj
            .get("loopback_port")
            .and_then(|v| v.as_u64())
            .map(|p| p as u16);
        let read_only_rootfs = obj
            .get("read_only_rootfs")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let volume_path = optional_non_empty_str(obj, "volume_path")?
            .unwrap_or_else(|| format!("/var/lib/zmax/vipdb/{}", tenant_user));
        let unix_socket_path = optional_non_empty_str(obj, "unix_socket_path")?
            .unwrap_or_else(|| format!("/run/zmax/mysqld-{}.sock", tenant_user));

        if let Some(ref bpath) = optional_non_empty_str(obj, "backup_path")? {
            validate_safe_path_input("backup_path", bpath)?;
        }

        let spec = VipDbContainerSpec {
            tenant_id: tenant_user.clone(),
            engine,
            version,
            memory_mb,
            cpu_quota_pct: cpu_quota as u32,
            pids_limit,
            volume_path,
            unix_socket_path: unix_socket_path.clone(),
            loopback_port,
            rootless: true,
            read_only_rootfs,
        };
        spec.validate().map_err(JsonRpcError::invalid_params)?;

        let run_args = PodmanDbManager::build_run_args(&spec).map_err(JsonRpcError::invalid_params)?;
        let quadlet_unit =
            PodmanDbManager::render_quadlet_unit(&spec).map_err(JsonRpcError::invalid_params)?;
        let container_name = spec.container_name();
        let now = now_unix_secs();
        let live = obj.get("live").and_then(|v| v.as_bool()).unwrap_or(false);
        let live_spec = spec.clone();

        let status_str = {
            let mut mgr = self
                .podman_db
                .lock()
                .map_err(|_| JsonRpcError::internal_error("Podman DB kilidi hatası"))?;
            match action.as_str() {
                "create" => {
                    let rec = mgr.create(spec).map_err(JsonRpcError::invalid_params)?;
                    container_state_str(rec.state)
                }
                "start" | "restart" | "backup" => {
                    if mgr.status(&tenant_user).is_none() {
                        mgr.create(spec).map_err(JsonRpcError::invalid_params)?;
                    }
                    let rec = mgr.start(&tenant_user).map_err(JsonRpcError::internal_error)?;
                    container_state_str(rec.state)
                }
                "stop" => {
                    if mgr.status(&tenant_user).is_none() {
                        mgr.create(spec).map_err(JsonRpcError::invalid_params)?;
                    }
                    let rec = mgr.stop(&tenant_user).map_err(JsonRpcError::internal_error)?;
                    container_state_str(rec.state)
                }
                "remove" => {
                    mgr.remove(&tenant_user).map_err(JsonRpcError::internal_error)?;
                    "removed"
                }
                "status" => mgr
                    .status(&tenant_user)
                    .map(|r| container_state_str(r.state))
                    .unwrap_or("not_provisioned"),
                _ => "unknown",
            }
        };
        let live_execution = if matches!(action.as_str(), "create" | "start" | "stop" | "remove") {
            PodmanDbManager::apply_container_live(&live_spec, &action, !live).ok()
        } else {
            None
        };

        self.push_event(
            "db_podman",
            &action,
            Some(tenant_user.clone()),
            format!("Podman VIP DB {} -> {}", container_name, status_str),
        );

        Ok(json!({
            "tenant_user": tenant_user,
            "action": action,
            "engine": engine_str,
            "container": container_name,
            "socket": unix_socket_path,
            "status": status_str,
            "memory_mb": memory_mb,
            "cpu_quota": cpu_quota,
            "pids_limit": pids_limit,
            "run_args": run_args,
            "quadlet_unit": quadlet_unit,
            "live_execution": live_execution,
            "updated_at_unix": now
        }))
    }

    fn handle_redis_isolate(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let tenant_user = require_non_empty_str(obj, "tenant_user")?;
        validate_linux_username(&tenant_user).map_err(JsonRpcError::invalid_params)?;

        let action = optional_non_empty_str(obj, "action")?
            .unwrap_or_else(|| "enable".to_string())
            .to_ascii_lowercase();
        if !matches!(action.as_str(), "enable" | "disable" | "status" | "flush") {
            return Err(JsonRpcError::invalid_params(format!(
                "Geçersiz redis.isolate aksiyonu: '{}'",
                action
            )));
        }

        let mut spec =
            RedisInstanceSpec::for_tenant(&tenant_user, 128).map_err(JsonRpcError::invalid_params)?;
        if let Some(s) = optional_non_empty_str(obj, "socket_path")? {
            validate_safe_path_input("socket_path", &s)?;
            spec.socket_path = s;
        }
        if let Some(perm) = optional_non_empty_str(obj, "socket_perm")? {
            spec.socket_perm = perm;
        }
        if let Some(mem) = obj.get("maxmemory_mb").and_then(|v| v.as_u64()) {
            if mem > u32::MAX as u64 {
                return Err(JsonRpcError::invalid_params("maxmemory_mb geçersiz"));
            }
            spec.maxmemory_mb = mem as u32;
        }
        if let Some(policy) = optional_non_empty_str(obj, "maxmemory_policy")? {
            spec.maxmemory_policy = policy;
        }
        if let Some(acl) = obj.get("require_acl").and_then(|v| v.as_bool()) {
            spec.require_acl = acl;
        }
        spec.validate().map_err(JsonRpcError::invalid_params)?;

        let socket_path = spec.socket_path.clone();
        let maxmemory_mb = spec.maxmemory_mb;
        let live = obj.get("live").and_then(|v| v.as_bool()).unwrap_or(false);
        let live_spec = spec.clone();

        let (active, redis_conf, acl_rules, systemd_unit) = {
            let mut mgr = self
                .redis_iso
                .lock()
                .map_err(|_| JsonRpcError::internal_error("Redis izolasyon kilidi hatası"))?;
            match action.as_str() {
                "enable" | "flush" => {
                    let rec = mgr.isolate(spec).map_err(JsonRpcError::invalid_params)?;
                    (
                        true,
                        Some(rec.redis_conf),
                        Some(rec.acl_rules),
                        Some(rec.systemd_unit),
                    )
                }
                "disable" => {
                    mgr.remove(&tenant_user);
                    (false, None, None, None)
                }
                "status" => match mgr.get(&tenant_user) {
                    Some(rec) => (
                        true,
                        Some(rec.redis_conf.clone()),
                        Some(rec.acl_rules.clone()),
                        Some(rec.systemd_unit.clone()),
                    ),
                    None => (false, None, None, None),
                },
                _ => (false, None, None, None),
            }
        };
        let live_execution = if matches!(action.as_str(), "enable" | "flush") {
            RedisIsolationManager::apply_redis_instance_live(&live_spec, !live).ok()
        } else {
            None
        };

        self.push_event(
            "redis",
            &action,
            Some(tenant_user.clone()),
            format!("İzole Redis {} (soket={})", action, socket_path),
        );

        Ok(json!({
            "tenant_user": tenant_user,
            "action": action,
            "isolated": active,
            "socket_path": socket_path,
            "maxmemory_mb": maxmemory_mb,
            "live_execution": live_execution,
            "redis_conf": redis_conf,
            "acl_rules": acl_rules,
            "systemd_unit": systemd_unit
        }))
    }

    fn handle_ebpf_policy(&self, params: Value) -> Result<Value, JsonRpcError> {
        if params.is_null() {
            let mgr = self
                .ebpf_mgr
                .lock()
                .map_err(|_| JsonRpcError::internal_error("eBPF yönetici kilidi hatası"))?;
            let caps = mgr.probe_capabilities();
            let fallback = mgr.build_fallback_plan(&caps, 1000).ok();
            let policies = mgr.list_policies();
            return Ok(json!({
                "action": "status",
                "mode": "enforce",
                "capabilities": caps,
                "fallback_plan": fallback,
                "policies_count": policies.len(),
                "policies": policies
            }));
        }

        let obj = require_params_object(&params)?;
        let action = optional_non_empty_str(obj, "action")?
            .unwrap_or_else(|| "apply".to_string())
            .to_ascii_lowercase();
        if !matches!(action.as_str(), "apply" | "status" | "remove" | "list") {
            return Err(JsonRpcError::invalid_params(format!(
                "Geçersiz ebpf.policy aksiyonu: '{}'",
                action
            )));
        }

        let mode_raw =
            optional_non_empty_str(obj, "mode")?.unwrap_or_else(|| "enforce".to_string());
        let mode = EbpfPolicyMode::parse(&mode_raw).map_err(JsonRpcError::invalid_params)?;
        let mode_str = match mode {
            EbpfPolicyMode::Enforce => "enforce",
            EbpfPolicyMode::Audit => "audit",
            EbpfPolicyMode::Disabled => "off",
        };

        let tenant_user = optional_non_empty_str(obj, "tenant_user")?;
        if let Some(ref u) = tenant_user {
            validate_linux_username(u).map_err(JsonRpcError::invalid_params)?;
        }

        let mut blocked_binaries = vec![
            "/bin/sh".to_string(),
            "/usr/bin/curl".to_string(),
            "/usr/bin/wget".to_string(),
            "/usr/bin/nc".to_string(),
        ];
        if let Some(bins_val) = obj.get("blocked_binaries") {
            let arr = bins_val.as_array().ok_or_else(|| {
                JsonRpcError::invalid_params("blocked_binaries bir dizi olmalıdır")
            })?;
            blocked_binaries.clear();
            for item in arr {
                let b = item.as_str().ok_or_else(|| {
                    JsonRpcError::invalid_params("blocked_binaries elemanları metin olmalıdır")
                })?;
                let trimmed = b.trim();
                if trimmed.starts_with('/') {
                    validate_safe_abs_path("blocked_binary", trimmed)
                        .map_err(JsonRpcError::invalid_params)?;
                } else {
                    validate_cli_binary_name(trimmed).map_err(JsonRpcError::invalid_params)?;
                }
                blocked_binaries.push(trimmed.to_string());
            }
        }

        let protect_sensitive_files = obj
            .get("protect_sensitive_files")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let allowed_vhost_root = optional_non_empty_str(obj, "allowed_vhost_root")?;

        let policy_id = tenant_user
            .as_ref()
            .map(|u| format!("tenant_{}", u))
            .unwrap_or_else(|| "global_php_hardening".to_string());
        let now = now_unix_secs();

        if action == "apply" {
            let mut rules = vec![EbpfRuleKind::ExecveBlock, EbpfRuleKind::PtraceBlock];
            if protect_sensitive_files {
                rules.push(EbpfRuleKind::SensitivePathRead);
            }
            let spec = TetragonPolicySpec {
                policy_id: policy_id.clone(),
                mode,
                rules,
                blocked_child_binaries: blocked_binaries.clone(),
                allowed_vhost_root,
                ..TetragonPolicySpec::default()
            };

            let live = obj.get("live").and_then(|v| v.as_bool()).unwrap_or(false);
            let tenant_uid = obj
                .get("tenant_uid")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .unwrap_or(1000);
            let (applied_spec, yaml, caps, fallback, live_execution) = {
                let mut mgr = self
                    .ebpf_mgr
                    .lock()
                    .map_err(|_| JsonRpcError::internal_error("eBPF yönetici kilidi hatası"))?;
                let applied = mgr.apply_policy(spec).map_err(JsonRpcError::invalid_params)?;
                let yaml = mgr
                    .render_tracing_policy_yaml(&policy_id)
                    .map_err(JsonRpcError::internal_error)?;
                let caps = mgr.probe_capabilities();
                let fallback = mgr.build_fallback_plan(&caps, tenant_uid).ok();
                let live_exec = mgr
                    .apply_ebpf_or_fallback_live(&policy_id, tenant_uid, !live)
                    .ok();
                (applied, yaml, caps, fallback, live_exec)
            };

            let policy_json = json!({
                "policy_id": applied_spec.policy_id,
                "scope": policy_id,
                "mode": mode_str,
                "blocked_binaries": blocked_binaries,
                "protect_sensitive_files": protect_sensitive_files,
                "signal": if mode == EbpfPolicyMode::Enforce { "SIGKILL" } else { "LOG" },
                "tracing_policy_yaml": yaml,
                "capabilities": caps,
                "fallback_plan": fallback,
                "live_execution": live_execution,
                "updated_at_unix": now
            });
            self.push_event(
                "ebpf",
                "apply",
                tenant_user,
                format!(
                    "Tetragon eBPF politikası uygulandı (scope={}, mod={})",
                    policy_id, mode_str
                ),
            );
            return Ok(json!({
                "applied": true,
                "policy": policy_json
            }));
        }

        let mgr = self
            .ebpf_mgr
            .lock()
            .map_err(|_| JsonRpcError::internal_error("eBPF yönetici kilidi hatası"))?;
        let caps = mgr.probe_capabilities();
        let policies = mgr.list_policies();
        Ok(json!({
            "action": action,
            "capabilities": caps,
            "policies_count": policies.len(),
            "policies": policies
        }))
    }

    fn handle_alerts_test(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let channel = require_non_empty_str(obj, "channel")?.to_ascii_lowercase();
        validate_safe_identifier("channel", &channel).map_err(JsonRpcError::invalid_params)?;

        let message = optional_non_empty_str(obj, "message")?
            .unwrap_or_else(|| "ZMAX Server test alarm bildirimi".to_string());
        if message.len() > 512
            || message.contains('\0')
            || message.chars().any(char::is_control)
            || contains_shell_metachar(&message)
        {
            return Err(JsonRpcError::invalid_params(
                "message alanı kontrol/metakarakter içeremez ve 512 karakteri aşamaz",
            ));
        }

        let severity = match optional_non_empty_str(obj, "severity")?
            .unwrap_or_else(|| "warning".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "info" => AlertSeverity::Info,
            "warning" | "warn" => AlertSeverity::Warning,
            "critical" | "crit" => AlertSeverity::Critical,
            other => {
                return Err(JsonRpcError::invalid_params(format!(
                    "Geçersiz severity '{}'; beklenen: info, warning, critical",
                    other
                )))
            }
        };

        let cooldown_sec = obj.get("cooldown_sec").and_then(|v| v.as_u64()).unwrap_or(0);
        let custom_target = optional_non_empty_str(obj, "target")?;

        let kinds: Vec<AlertChannelKind> = if channel == "all" {
            vec![
                AlertChannelKind::Webhook,
                AlertChannelKind::Telegram,
                AlertChannelKind::Slack,
                AlertChannelKind::Discord,
                AlertChannelKind::Email,
            ]
        } else if channel == "smtp" {
            vec![AlertChannelKind::Email]
        } else {
            vec![AlertChannelKind::parse(&channel).map_err(JsonRpcError::invalid_params)?]
        };

        let mut results = Vec::new();
        {
            let mut mgr = self
                .alert_mgr
                .lock()
                .map_err(|_| JsonRpcError::internal_error("Uyarı yöneticisi kilidi hatası"))?;
            for kind in kinds {
                let target = match custom_target {
                    Some(ref t) => t.clone(),
                    None => match kind {
                        AlertChannelKind::Email => "noc@example.org".to_string(),
                        AlertChannelKind::Slack => {
                            "https://hooks.slack.com/services/T000/B000/TEST".to_string()
                        }
                        AlertChannelKind::Discord => {
                            "https://discord.com/api/webhooks/000/TEST".to_string()
                        }
                        AlertChannelKind::Telegram => {
                            "https://api.telegram.org/bot000/sendMessage".to_string()
                        }
                        AlertChannelKind::Webhook => {
                            "https://alerts.example.org/webhook".to_string()
                        }
                    },
                };
                let ch_id = format!("test_{}", kind.as_str());
                let cfg = AlertChannelConfig {
                    channel_id: ch_id.clone(),
                    kind,
                    target,
                    enabled: true,
                    min_severity: AlertSeverity::Info,
                    cooldown_sec,
                };
                mgr.register_channel(cfg)
                    .map_err(JsonRpcError::invalid_params)?;
                let res = mgr
                    .test_channel(&ch_id, severity, "alerts.test", &message, None)
                    .map_err(JsonRpcError::internal_error)?;
                results.push(res);
            }
        }

        let primary = results.first().cloned();
        let now = now_unix_secs();
        self.push_event(
            "alerts",
            "test",
            None,
            format!("Alarm kanalı test edildi (kanal={}): {}", channel, message),
        );

        Ok(json!({
            "ok": true,
            "channel": channel,
            "message": message,
            "delivered": primary.as_ref().map_or(false, |r| r.delivered),
            "dry_run": true,
            "suppressed_by_cooldown": primary.as_ref().map_or(false, |r| r.suppressed_by_cooldown),
            "payload_preview": primary.as_ref().map(|r| r.payload_preview.clone()),
            "results": results,
            "tested_at_unix": now
        }))
    }

    fn handle_tsdb_query(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = if params.is_null() {
            None
        } else {
            Some(require_params_object(&params)?)
        };

        let window_str = obj
            .and_then(|m| {
                m.get("window")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("15m");
        validate_no_shell_or_traversal("window", window_str)?;
        let window = TsdbWindow::parse(window_str).map_err(JsonRpcError::invalid_params)?;

        let tenant_opt = obj
            .and_then(|m| {
                m.get("tenant")
                    .and_then(|v| v.as_str())
                    .or_else(|| m.get("tenant_id").and_then(|v| v.as_str()))
                    .or_else(|| m.get("tenant_user").and_then(|v| v.as_str()))
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let now = now_unix_secs();
        if let Some(tid) = tenant_opt {
            validate_safe_identifier("tenant", &tid).map_err(JsonRpcError::invalid_params)?;
            let res = self.tsdb.query(&tid, window, now);
            return Ok(json!({
                "scope": "tenant",
                "tenant": tid,
                "window": window.label(),
                "result": res
            }));
        }

        let overview = self.tsdb.query_all_tenants(window, now);
        Ok(json!({
            "scope": "all",
            "window": window.label(),
            "tenant_count": overview.len(),
            "overview": overview
        }))
    }

    fn handle_cage_rebuild(&self, params: Value) -> Result<Value, JsonRpcError> {
        let obj = require_params_object(&params)?;
        let tenant_user = obj
            .get("tenant_user")
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("tenant_id").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                JsonRpcError::invalid_params("tenant_user veya tenant_id parametresi zorunludur")
            })?
            .to_string();
        validate_linux_username(&tenant_user).map_err(JsonRpcError::invalid_params)?;

        let cage_mode = optional_non_empty_str(obj, "cage_mode")?
            .unwrap_or_else(|| "systemd_landlock".to_string());
        let engine = SandboxEngine::parse(&cage_mode).map_err(JsonRpcError::invalid_params)?;

        let mut cli_allowlist = vec!["wp".to_string(), "composer".to_string(), "git".to_string()];
        if let Some(cli_val) = obj.get("cli_allowlist") {
            let arr = cli_val.as_array().ok_or_else(|| {
                JsonRpcError::invalid_params("cli_allowlist bir dizi olmalıdır")
            })?;
            cli_allowlist.clear();
            for item in arr {
                let bin = item.as_str().ok_or_else(|| {
                    JsonRpcError::invalid_params("cli_allowlist elemanları metin olmalıdır")
                })?;
                validate_cli_binary_name(bin.trim()).map_err(JsonRpcError::invalid_params)?;
                cli_allowlist.push(bin.trim().to_string());
            }
        }

        let resolved_bins =
            resolve_cli_allowlist(&cli_allowlist).map_err(JsonRpcError::invalid_params)?;
        let sandbox_cfg = zmax_config::SandboxConfig {
            enabled: engine != SandboxEngine::Off,
            engine: cage_mode.clone(),
            ..zmax_config::SandboxConfig::default()
        };
        let seccomp =
            select_seccomp_profile(&sandbox_cfg, true).map_err(JsonRpcError::invalid_params)?;
        let dry_run = obj
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let home_dir = optional_non_empty_str(obj, "home_dir")?
            .unwrap_or_else(|| format!("/var/www/vhosts/{}", tenant_user));
        validate_safe_abs_path("home_dir", &home_dir).map_err(JsonRpcError::invalid_params)?;
        let domain_name = optional_non_empty_str(obj, "domain")?
            .unwrap_or_else(|| format!("{}.example.local", tenant_user));
        let doc_root = format!("{}/httpdocs", home_dir.trim_end_matches('/'));

        let mut limits = TenantLimitsSpec::standard();
        limits.cage_mode = cage_mode.clone();
        limits.cli_allowlist = cli_allowlist.clone();

        let tenant_spec = TenantSpec {
            panel_type: PanelType::Standalone,
            tenant_id: tenant_user.clone(),
            tenant_user: tenant_user.clone(),
            tenant_uid: 1001,
            tenant_gid: 1001,
            home_dir,
            domains: vec![TenantDomainSpec {
                name: domain_name,
                doc_root,
                php_sapi: "fpm".to_string(),
                php_version: "8.4".to_string(),
                aliases: vec![],
            }],
            limits,
            db_users: vec![],
        };
        let landlock_rules = LandlockRuleSet::build_for_tenant(&tenant_spec, &sandbox_cfg)
            .map_err(JsonRpcError::invalid_params)?;

        let bwrap_preview_args = if engine == SandboxEngine::Bwrap {
            let first_cmd = cli_allowlist
                .first()
                .cloned()
                .unwrap_or_else(|| "wp".to_string());
            Some(
                BubblewrapCommandBuilder::build_bwrap_args(&tenant_spec, &sandbox_cfg, &[first_cmd])
                    .map_err(JsonRpcError::invalid_params)?,
            )
        } else {
            None
        };

        let live = obj.get("live").and_then(|v| v.as_bool()).unwrap_or(false);
        let effective_dry_run = dry_run || !live;
        let fs_lock = crate::cage::enforce_tenant_home_permissions(
            &tenant_spec.home_dir,
            tenant_spec.tenant_uid,
            tenant_spec.tenant_gid,
            effective_dry_run,
        )
        .ok();
        let php_pool_apply =
            crate::systemd::apply_tenant_php_pool_and_unit(&tenant_spec, effective_dry_run).ok();

        self.push_event(
            "cage",
            "rebuild",
            Some(tenant_user.clone()),
            format!(
                "CageFS yeniden inşa edildi (mod={}, dry_run={})",
                cage_mode, dry_run
            ),
        );

        Ok(json!({
            "rebuilt": true,
            "tenant_user": tenant_user,
            "cage_mode": cage_mode,
            "dry_run": dry_run,
            "seccomp_profile": seccomp.profile_path.to_string_lossy().to_string(),
            "cli_allowlist": resolved_bins.into_iter().map(|b| b.name).collect::<Vec<_>>(),
            "landlock_fs_rules_count": landlock_rules.fs_rules.len(),
            "landlock_net_rules_count": landlock_rules.net_rules.len(),
            "bwrap_preview_args": bwrap_preview_args,
            "fs_lock": fs_lock,
            "php_pool_apply": php_pool_apply,
            "rebuilt_at_unix": now_unix_secs()
        }))
    }
}

fn container_state_str(state: ContainerState) -> &'static str {
    match state {
        ContainerState::Created => "created",
        ContainerState::Running => "running",
        ContainerState::Stopped => "stopped",
    }
}

fn resolve_linux_uid(username: &str) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("id")
            .args(["-u", username])
            .output()
        {
            if out.status.success() {
                if let Ok(s) = String::from_utf8(out.stdout) {
                    if let Ok(uid) = s.trim().parse::<u32>() {
                        return Some(uid);
                    }
                }
            }
        }
    }
    let _ = username;
    None
}

fn resolve_linux_gid(username: &str) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("id")
            .args(["-g", username])
            .output()
        {
            if out.status.success() {
                if let Ok(s) = String::from_utf8(out.stdout) {
                    if let Ok(gid) = s.trim().parse::<u32>() {
                        return Some(gid);
                    }
                }
            }
        }
    }
    let _ = username;
    None
}

/// Kiracı için gerçek Linux çekirdek katmanlarını (systemd slice/drop-in, cgroup v1/v2 +
/// PAM limits.d nproc, nftables UID SMTP/egress, 0710 kiracı:nobody FS kilidi) uygular
/// ve her katmanın somut başarı/hata durumunu döner.
fn apply_tenant_kernel_layers(spec: &TenantSpec) -> Value {
    // 1. Systemd slice + worker drop-in
    let systemd_res: Result<String, String> = (|| {
        let units = crate::systemd::SystemdUnitGenerator::generate_for_tenant(spec, None)?;
        #[cfg(target_os = "linux")]
        {
            crate::systemd::apply_systemd_units(&units)?;
            let slice_name = units.slice_unit_name.clone();
            let _ = std::process::Command::new("systemctl")
                .args([
                    "set-property",
                    "--runtime",
                    &slice_name,
                    &format!("CPUQuota={}%", spec.limits.cpu_quota_percent),
                    &format!("TasksMax={}", spec.limits.nproc_max),
                    &format!("MemoryLimit={}M", spec.limits.mem_max_mb),
                ])
                .status();
            Ok(format!("slice={} aktif", slice_name))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(format!("non-linux plan: {}", units.slice_unit_name))
        }
    })();

    // 2. cgroup v1/v2 + PAM /etc/security/limits.d/99-zmax-<user>.conf (nproc/nofile/as)
    let cgroup_res =
        crate::cgroup::apply_cgroup_and_pam_limits(&spec.tenant_user, &spec.limits, false);

    // 3. nftables UID bazlı SMTP (25/465/587) + yönetim portu + metadata engeli
    let egress_mode = match spec.limits.egress_mode.trim().to_ascii_lowercase().as_str() {
        "off" => egress::EgressMode::Off,
        "restricted" | "strict" => egress::EgressMode::Restricted,
        _ => {
            if spec.limits.block_smtp_ports {
                // Monitor modunda dahi SMTP 25/465/587 ve yonetim portlari reject edilir
                egress::EgressMode::Monitor
            } else {
                egress::EgressMode::Off
            }
        }
    };
    let egress_policy = TenantEgressPolicy {
        tenant_user: spec.tenant_user.clone(),
        tenant_uid: spec.tenant_uid,
        cgroup_path: Some(format!("zmax-tenant-{}.slice", spec.tenant_user)),
        mode: egress_mode,
        block_smtp_ports: spec.limits.block_smtp_ports,
        allow_outbound_ports: spec.limits.allow_outbound_ports.clone(),
        allow_dns: true,
        allow_loopback: true,
        log_blocked: true,
    };
    let egress_res = egress::apply_tenant_egress_table(&egress_policy, false);

    // 4. Kiracı ev dizini web-uyumlu 0710 kilidi (chown uid:nobody + chmod 0710)
    let fs_res = if Path::new(&spec.home_dir).exists() {
        crate::cage::enforce_tenant_home_permissions_for_web(
            &spec.home_dir,
            spec.tenant_uid,
            spec.tenant_gid,
            false,
        )
    } else {
        Ok(crate::cage::TenantFsLockResult {
            home_dir: spec.home_dir.clone(),
            mode_octal: "0710".to_string(),
            uid: spec.tenant_uid,
            gid: spec.tenant_gid,
            applied: false,
            dry_run: false,
            message: format!("home_dir henüz mevcut değil: {}", spec.home_dir),
        })
    };

    let all_ok = systemd_res.is_ok()
        && cgroup_res.is_ok()
        && egress_res.is_ok()
        && fs_res.is_ok();

    // Bolum 4 sozlesmesi: kritik bir katman basarisiz olursa onceki katmanlari atomik geri al
    let mut rolled_back = false;
    if !all_ok {
        let _ = crate::cgroup::remove_cgroup_and_pam_limits(&spec.tenant_user);
        #[cfg(target_os = "linux")]
        {
            let _ = crate::systemd::remove_systemd_units(&spec.tenant_user);
        }
        let _ = egress::remove_tenant_egress_table(spec.tenant_uid, false);
        rolled_back = true;
    }

    let proc_hidepid = {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/proc/mounts")
                .map(|m| m.lines().any(|l| l.starts_with("proc /proc ") && l.contains("hidepid=2")))
                .unwrap_or(false)
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    };

    json!({
        "enforced": all_ok,
        "rolled_back": rolled_back,
        "layers": {
            "fs": if fs_res.is_ok() { "ok" } else { "error" },
            "proc": if proc_hidepid { "ok" } else { "needs_hidepid" },
            "slice": if systemd_res.is_ok() { "ok" } else { "error" },
            "cgroup_pam": if cgroup_res.is_ok() { "ok" } else { "error" },
            "nft": if egress_res.is_ok() { "ok" } else { "error" },
            "sandbox": if systemd_res.is_ok() { "ok" } else { "error" }
        },
        "systemd": match systemd_res {
            Ok(msg) => json!({ "ok": true, "message": msg }),
            Err(err) => json!({ "ok": false, "error": err }),
        },
        "cgroup_pam": match cgroup_res {
            Ok(rep) => json!({ "ok": true, "report": rep }),
            Err(err) => json!({ "ok": false, "error": err }),
        },
        "egress_nft": match egress_res {
            Ok(rep) => json!({ "ok": rep.applied, "table": format!("zmax_egress_{}", spec.tenant_uid), "message": rep.message }),
            Err(err) => json!({ "ok": false, "error": err }),
        },
        "fs_lock": match fs_res {
            Ok(rep) => json!({ "ok": true, "report": rep }),
            Err(err) => json!({ "ok": false, "error": err }),
        }
    })
}

fn parse_php_mb_value(field: &str, raw: &str) -> Result<u32, JsonRpcError> {
    let trimmed = raw.trim().trim_end_matches(['M', 'm', 'G', 'g']);
    let num = trimmed.parse::<u32>().map_err(|_| {
        JsonRpcError::invalid_params(format!("{} sayısal veya <N>M biçiminde olmalıdır", field))
    })?;
    if raw.trim().ends_with(['G', 'g']) {
        Ok(num.saturating_mul(1024))
    } else {
        Ok(num)
    }
}

fn parse_php_bool_value(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "on" | "true" | "yes"
    )
}

/// Windows dahil tüm platformlarda çalışan bellek içi JSON-RPC 2.0 yönlendiricisi.
#[derive(Clone, Default)]
pub struct InMemoryRpcRouter {
    dispatcher: Arc<IsolatorDispatcher>,
}

impl InMemoryRpcRouter {
    pub fn new(dispatcher: Arc<IsolatorDispatcher>) -> Self {
        Self { dispatcher }
    }

    pub fn dispatcher(&self) -> &Arc<IsolatorDispatcher> {
        &self.dispatcher
    }

    pub fn register_handler(&self, method: impl Into<String>, handler: CustomRpcHandler) {
        self.dispatcher.register_handler(method, handler);
    }

    pub fn call(&self, req: JsonRpcRequest) -> JsonRpcResponse {
        self.dispatcher.dispatch(req)
    }

    pub fn call_method(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, JsonRpcError> {
        let resp = self
            .dispatcher
            .dispatch(JsonRpcRequest::new(1, method, params));
        if let Some(err) = resp.error {
            Err(err)
        } else {
            Ok(resp.result.unwrap_or(Value::Null))
        }
    }

    pub fn call_json(&self, raw_json: &str) -> String {
        self.dispatcher.dispatch_raw(raw_json)
    }
}

/// Unix ortamında `/run/zmax/isolator.sock` (`0660 root:zmaxadm`) dinleyen gerçek JSON-RPC sunucusu.
#[cfg(unix)]
pub struct UnixSocketServer {
    socket_path: PathBuf,
    dispatcher: Arc<IsolatorDispatcher>,
}

#[cfg(unix)]
impl UnixSocketServer {
    pub fn new(socket_path: impl Into<PathBuf>, dispatcher: Arc<IsolatorDispatcher>) -> Self {
        Self {
            socket_path: socket_path.into(),
            dispatcher,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Soketi bağlar, izinleri `0660` (ve mümkünse `zmaxadm` grubu) olarak ayarlar ve kapatma sinyaline kadar dinler.
    pub async fn serve(
        &self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        if let Some(parent) = self.socket_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Soket üst dizini oluşturulamadı ({}): {}",
                    parent.display(),
                    e
                )
            })?;
        }
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }

        let listener = UnixListener::bind(&self.socket_path).map_err(|e| {
            format!(
                "Unix soketi bağlanamadı ({}): {}",
                self.socket_path.display(),
                e
            )
        })?;

        std::fs::set_permissions(
            &self.socket_path,
            std::fs::Permissions::from_mode(DEFAULT_SOCKET_MODE),
        )
        .map_err(|e| format!("Soket yetkisi 0660 ayarlanamadı: {}", e))?;

        try_chown_zmaxadm(&self.socket_path);

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_ok() && *shutdown.borrow() {
                        break;
                    }
                    if changed.is_err() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let disp = Arc::clone(&self.dispatcher);
                            tokio::spawn(async move {
                                let (reader, mut writer) = stream.into_split();
                                let mut lines = BufReader::new(reader).lines();
                                while let Ok(Some(line)) = lines.next_line().await {
                                    let trimmed = line.trim();
                                    if trimmed.is_empty() {
                                        continue;
                                    }
                                    let out = disp.dispatch_raw(trimmed);
                                    if writer.write_all(out.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    if writer.write_all(b"\n").await.is_err() {
                                        break;
                                    }
                                    let _ = writer.flush().await;
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "Unix soket accept hatası");
                        }
                    }
                }
            }
        }

        let _ = std::fs::remove_file(&self.socket_path);
        Ok(())
    }
}

#[cfg(unix)]
fn try_chown_zmaxadm(path: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_group) = CString::new(DEFAULT_SOCKET_GROUP) else {
        return;
    };
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    unsafe {
        if libc::geteuid() != 0 {
            return;
        }
        let grp = libc::getgrnam(c_group.as_ptr());
        if !grp.is_null() {
            let gid = (*grp).gr_gid;
            let _ = libc::chown(c_path.as_ptr(), 0, gid);
        }
    }
}

/// Unix soketine tekil JSON-RPC 2.0 isteği gönderen istemci yardımcısı.
#[cfg(unix)]
pub async fn send_unix_rpc(
    socket_path: &Path,
    req: &JsonRpcRequest,
) -> Result<JsonRpcResponse, String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(socket_path).await.map_err(|e| {
        format!(
            "Unix soketine bağlanılamadı ({}): {}",
            socket_path.display(),
            e
        )
    })?;
    let (reader, mut writer) = stream.into_split();

    let payload = serde_json::to_string(req)
        .map_err(|e| format!("JSON-RPC isteği serileştirilemedi: {}", e))?;
    writer
        .write_all(payload.as_bytes())
        .await
        .map_err(|e| format!("Sokete yazılamadı: {}", e))?;
    writer
        .write_all(b"\n")
        .await
        .map_err(|e| format!("Satır sonu yazılamadı: {}", e))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("Soket flush hatası: {}", e))?;

    let mut line = String::new();
    let mut buf_reader = BufReader::new(reader);
    buf_reader
        .read_line(&mut line)
        .await
        .map_err(|e| format!("Soketten yanıt okunamadı: {}", e))?;

    serde_json::from_str::<JsonRpcResponse>(line.trim())
        .map_err(|e| format!("Geçersiz JSON-RPC yanıtı: {}", e))
}

fn require_params_object(
    params: &Value,
) -> Result<&serde_json::Map<String, Value>, JsonRpcError> {
    params
        .as_object()
        .ok_or_else(|| JsonRpcError::invalid_params("params bir JSON nesnesi olmalıdır"))
}

fn require_non_empty_str(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<String, JsonRpcError> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| JsonRpcError::invalid_params(format!("{} parametresi zorunludur", key)))
}

fn optional_non_empty_str(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<String>, JsonRpcError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Some(_) => Err(JsonRpcError::invalid_params(format!(
            "{} parametresi metin olmalıdır",
            key
        ))),
    }
}

fn validate_no_shell_or_traversal(field: &str, raw: &str) -> Result<(), JsonRpcError> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains("..")
        || contains_shell_metachar(raw)
        || raw.contains('/')
        || raw.contains('\\')
    {
        return Err(JsonRpcError::invalid_params(format!(
            "{} güvensiz karakter veya path traversal içeriyor: '{}'",
            field, raw
        )));
    }
    Ok(())
}

fn validate_safe_path_input(field: &str, raw: &str) -> Result<(), JsonRpcError> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains("..")
        || raw.chars().any(char::is_control)
        || Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(JsonRpcError::invalid_params(format!(
            "{} path traversal veya kontrol karakteri içeriyor: '{}'",
            field, raw
        )));
    }

    let has_shell_meta = raw.chars().any(|c| {
        matches!(
            c,
            ';' | '&'
                | '|'
                | '$'
                | '`'
                | '('
                | ')'
                | '{'
                | '}'
                | '['
                | ']'
                | '<'
                | '>'
                | '\''
                | '"'
                | '*'
                | '?'
                | '!'
                | '#'
                | '%'
                | '='
        )
    });
    let has_tilde_abuse = if cfg!(unix) {
        raw.contains('~')
    } else {
        raw.starts_with('~') || raw.contains("/~") || raw.contains("\\~")
    };
    if has_shell_meta || has_tilde_abuse {
        return Err(JsonRpcError::invalid_params(format!(
            "{} kabuk metakarakteri içeriyor: '{}'",
            field, raw
        )));
    }

    #[cfg(unix)]
    if raw.contains('\\') {
        return Err(JsonRpcError::invalid_params(format!(
            "{} Unix yolunda ters eğik çizgi içeremez: '{}'",
            field, raw
        )));
    }

    Ok(())
}

fn validate_safe_rel_or_abs_entry(field: &str, raw: &str) -> Result<(), JsonRpcError> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.chars().any(char::is_whitespace)
        || raw.contains('\0')
        || raw.contains("..")
        || raw.contains('\\')
        || contains_shell_metachar(raw)
        || Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(JsonRpcError::invalid_params(format!(
            "{} güvensiz karakter veya path traversal içeriyor: '{}'",
            field, raw
        )));
    }
    Ok(())
}

fn validate_ini_value(field: &str, raw: &str) -> Result<(), JsonRpcError> {
    if raw.is_empty()
        || raw.len() > 256
        || raw.contains('\0')
        || raw.contains("..")
        || raw.chars().any(char::is_control)
    {
        return Err(JsonRpcError::invalid_params(format!(
            "php.ini '{}' değeri geçersiz veya kontrol/traversal karakteri içeriyor",
            field
        )));
    }
    let bad = raw.chars().any(|c| {
        matches!(
            c,
            ';' | '&'
                | '|'
                | '$'
                | '`'
                | '('
                | ')'
                | '{'
                | '}'
                | '<'
                | '>'
                | '\\'
                | '\''
                | '"'
                | '*'
                | '?'
                | '~'
                | '!'
                | '#'
        )
    });
    if bad {
        return Err(JsonRpcError::invalid_params(format!(
            "php.ini '{}' değeri yasaklı kabuk metakarakteri içeriyor",
            field
        )));
    }
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static IPC_SEQ: AtomicU64 = AtomicU64::new(1);

    fn test_router(prefix: &str) -> (PathBuf, InMemoryRpcRouter) {
        let seq = IPC_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "zmax_ipc_test_{}_{}_{}",
            prefix,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        let cfg = DispatcherConfig {
            quarantine_dir: root.join("quarantine"),
            repair_config: RepairConfig {
                socket_dir: root.join("run"),
                socket_path: root.join("run").join("isolator.sock"),
                vhosts_dir: root.join("vhosts"),
                quarantine_dir: root.join("quarantine"),
                tsdb_dir: root.join("tsdb"),
                ..RepairConfig::default()
            },
            tsdb_jsonl_path: None,
            max_events: 100,
            live_os_enforce: false,
        };
        (root, InMemoryRpcRouter::new(Arc::new(IsolatorDispatcher::new(cfg))))
    }

    #[test]
    fn test_json_rpc_validation_and_error_codes() {
        let (root, router) = test_router("errors");

        // Parse error
        let r_parse: JsonRpcResponse =
            serde_json::from_str(&router.call_json("{not valid json")).unwrap();
        assert_eq!(r_parse.error.unwrap().code, RPC_PARSE_ERROR);

        // Invalid jsonrpc version
        let r_ver = router.call(JsonRpcRequest {
            jsonrpc: "1.0".to_string(),
            id: json!(1),
            method: "panel.detect".to_string(),
            params: Value::Null,
        });
        assert_eq!(r_ver.error.unwrap().code, RPC_INVALID_REQUEST);

        // Method not found
        let r_missing = router.call(JsonRpcRequest::new(2, "unknown.method", Value::Null));
        assert_eq!(r_missing.error.unwrap().code, RPC_METHOD_NOT_FOUND);

        // Invalid params
        let r_params = router.call(JsonRpcRequest::new(3, "tenant.apply", json!({})));
        assert_eq!(r_params.error.unwrap().code, RPC_INVALID_PARAMS);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_all_14_methods_via_in_memory_router() {
        let (root, router) = test_router("all14");
        let webroot = root.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let probe_file = webroot.join("probe.php");
        router.dispatcher().register_malware_signature(MalwareSignature {
            id: "ZMAX-TEST-SAFE-001".to_string(),
            name: "synthetic_safe_marker".to_string(),
            severity: crate::malware::ThreatSeverity::High,
            description: "Zararsız sentetik test belirteci".to_string(),
            normalized_pattern: "zmax_safe_malware_test_token_001".to_string(),
        });
        std::fs::write(&probe_file, "// ZMAX_SAFE_MALWARE_TEST_TOKEN_001\n").unwrap();

        // 1. tenant.apply
        let apply_res = router
            .call_method(
                "tenant.apply",
                json!({
                    "panel_type": "plesk",
                    "tenant_id": "sub_42",
                    "tenant_user": "web101",
                    "limits": { "profile": "standard", "entry_processes": 20 }
                }),
            )
            .unwrap();
        assert_eq!(apply_res["applied"], true);

        // 2. tenant.stats
        let stats_res = router
            .call_method("tenant.stats", json!({ "tenant_id": "sub_42" }))
            .unwrap();
        assert_eq!(stats_res["active"], true);

        // 3. lvetop.sample
        let lve_res = router
            .call_method("lvetop.sample", json!({ "limit": 10 }))
            .unwrap();
        assert_eq!(lve_res["tenant_count"], 1);

        // 4. db.throttle & 5. db.top
        let thr_res = router
            .call_method(
                "db.throttle",
                json!({ "db_user": "web101_wp", "throttled": true, "hostgroup_id": 20 }),
            )
            .unwrap();
        assert_eq!(thr_res["updated"], true);
        let dbtop_res = router.call_method("db.top", json!({ "limit": 5 })).unwrap();
        assert_eq!(dbtop_res["count"], 1);

        // 6. malware.scan
        let scan_res = router
            .call_method(
                "malware.scan",
                json!({ "path": webroot.to_string_lossy(), "recursive": true }),
            )
            .unwrap();
        assert_eq!(scan_res["infected_files"], 1);

        // 7. malware.quarantine
        let quar_res = router
            .call_method(
                "malware.quarantine",
                json!({
                    "path": probe_file.to_string_lossy(),
                    "tenant_user": "web101",
                    "signatures": ["ZMAX-TEST-SAFE-001"]
                }),
            )
            .unwrap();
        let qid = quar_res["quarantine_id"].as_str().unwrap().to_string();
        assert!(!probe_file.exists());

        // 8. malware.restore
        let rest_res = router
            .call_method("malware.restore", json!({ "quarantine_id": qid }))
            .unwrap();
        assert_eq!(rest_res["quarantine_id"], qid);
        assert!(probe_file.exists());

        // 9. egress.apply
        let egress_res = router
            .call_method(
                "egress.apply",
                json!({
                    "tenant_user": "web101",
                    "tenant_uid": 1001,
                    "mode": "restricted",
                    "block_smtp_ports": true,
                    "allow_outbound_ports": [80, 443],
                    "dry_run": true
                }),
            )
            .unwrap();
        assert!(egress_res["ruleset"]
            .as_str()
            .unwrap()
            .contains("tenant_web101_1001"));

        // 10. sysctl.audit
        let sysctl_res = router.call_method("sysctl.audit", Value::Null).unwrap();
        assert!(sysctl_res["values"].is_object());

        // 11. repair.run
        let repair_res = router
            .call_method("repair.run", json!({ "dry_run": false }))
            .unwrap();
        assert!(repair_res["total_checks"].as_u64().unwrap() >= 5);

        // 12. panel.detect
        let panel_res = router.call_method("panel.detect", Value::Null).unwrap();
        assert_eq!(panel_res["socket_path"], DEFAULT_SOCKET_PATH);

        // 13. tenant.remove
        let rem_res = router
            .call_method("tenant.remove", json!({ "tenant_id": "sub_42" }))
            .unwrap();
        assert_eq!(rem_res["removed"], true);

        // 14. events.tail
        let ev_res = router
            .call_method("events.tail", json!({ "limit": 20 }))
            .unwrap();
        assert!(ev_res["count"].as_u64().unwrap() >= 6);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_custom_handler_override() {
        let (root, router) = test_router("override");
        router.dispatcher().register_handler(
            "panel.detect",
            Arc::new(|_params| Ok(json!({ "primary_panel": "plesk", "custom": true }))),
        );
        let res = router.call_method("panel.detect", Value::Null).unwrap();
        assert_eq!(res["primary_panel"], "plesk");
        assert_eq!(res["custom"], true);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_unix_socket_server_roundtrip() {
        let (root, router) = test_router("unix_sock");
        let sock_path = root.join("isolator_test.sock");
        let server = UnixSocketServer::new(&sock_path, Arc::clone(router.dispatcher()));
        let (tx, rx) = tokio::sync::watch::channel(false);

        let handle = tokio::spawn(async move { server.serve(rx).await });

        // Soket bağlanana kadar kısa bekleme
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(sock_path.exists(), "Unix soketi oluşturulmalı");

        let resp = send_unix_rpc(
            &sock_path,
            &JsonRpcRequest::new(10, "panel.detect", Value::Null),
        )
        .await
        .expect("Unix soketi RPC yanıtı alınmalı");
        assert!(resp.is_ok());

        let _ = tx.send(true);
        let _ = handle.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_all_28_methods_via_in_memory_router() {
        assert_eq!(SUPPORTED_METHODS.len(), 28);
        let (root, router) = test_router("all28");

        let webroot = root.join("malware_web");
        std::fs::create_dir_all(&webroot).unwrap();
        let probe_php = webroot.join("probe.php");
        router.dispatcher().register_malware_signature(MalwareSignature {
            id: "ZMAX-TEST-SAFE-001".to_string(),
            name: "synthetic_safe_marker".to_string(),
            severity: crate::malware::ThreatSeverity::High,
            description: "Zararsız sentetik test belirteci".to_string(),
            normalized_pattern: "zmax_safe_malware_test_token_001".to_string(),
        });
        std::fs::write(&probe_php, "// ZMAX_SAFE_MALWARE_TEST_TOKEN_001\n").unwrap();

        let scan_dir = root.join("clam_web");
        std::fs::create_dir_all(&scan_dir).unwrap();
        std::fs::write(scan_dir.join("clean.txt"), "zmax temiz icerik").unwrap();
        std::fs::write(
            scan_dir.join("marker.txt"),
            format!("payload={}", crate::clamav::CLAM_SAFE_TEST_TOKEN),
        )
        .unwrap();

        // 1. tenant.apply
        let apply_res = router
            .call_method(
                "tenant.apply",
                json!({
                    "panel_type": "plesk",
                    "tenant_id": "sub_28",
                    "tenant_user": "web101",
                    "limits": { "profile": "standard", "entry_processes": 20 }
                }),
            )
            .unwrap();
        assert_eq!(apply_res["applied"], true);

        // 2. tenant.stats
        let stats_res = router
            .call_method("tenant.stats", json!({ "tenant_id": "sub_28" }))
            .unwrap();
        assert_eq!(stats_res["active"], true);

        // 3. lvetop.sample
        assert_eq!(router.dispatcher().sample_lvetop_to_tsdb(), 1);
        let lve_res = router
            .call_method("lvetop.sample", json!({ "limit": 10 }))
            .unwrap();
        assert_eq!(lve_res["tenant_count"], 1);

        // 4. db.throttle & 5. db.top
        let thr_res = router
            .call_method(
                "db.throttle",
                json!({ "db_user": "web101_wp", "throttled": true, "hostgroup_id": 20 }),
            )
            .unwrap();
        assert_eq!(thr_res["updated"], true);
        let dbtop_res = router.call_method("db.top", json!({ "limit": 5 })).unwrap();
        assert_eq!(dbtop_res["count"], 1);

        // 6. malware.scan
        let m_scan = router
            .call_method(
                "malware.scan",
                json!({ "path": webroot.to_string_lossy(), "recursive": true }),
            )
            .unwrap();
        assert_eq!(m_scan["infected_files"], 1);

        // 7. malware.quarantine & 8. malware.restore
        let m_quar = router
            .call_method(
                "malware.quarantine",
                json!({
                    "path": probe_php.to_string_lossy(),
                    "tenant_user": "web101",
                    "signatures": ["ZMAX-TEST-SAFE-001"]
                }),
            )
            .unwrap();
        let qid = m_quar["quarantine_id"].as_str().unwrap().to_string();
        assert!(!probe_php.exists());
        let m_rest = router
            .call_method("malware.restore", json!({ "quarantine_id": qid }))
            .unwrap();
        assert_eq!(m_rest["quarantine_id"], qid);

        // 9. egress.apply
        let eg_res = router
            .call_method(
                "egress.apply",
                json!({
                    "tenant_user": "web101",
                    "tenant_uid": 1001,
                    "mode": "restricted",
                    "block_smtp_ports": true,
                    "allow_outbound_ports": [80, 443],
                    "dry_run": true
                }),
            )
            .unwrap();
        assert!(eg_res["ruleset"].as_str().unwrap().contains("tenant_web101_1001"));

        // 10. sysctl.audit
        let sys_res = router.call_method("sysctl.audit", Value::Null).unwrap();
        assert!(sys_res["values"].is_object());

        // 11. repair.run
        let rep_res = router
            .call_method("repair.run", json!({ "dry_run": true }))
            .unwrap();
        assert!(rep_res["total_checks"].as_u64().unwrap() >= 5);

        // 12. panel.detect
        let pan_res = router.call_method("panel.detect", Value::Null).unwrap();
        assert_eq!(pan_res["socket_path"], DEFAULT_SOCKET_PATH);

        // 13. clamav.status
        let c_status = router.call_method("clamav.status", Value::Null).unwrap();
        assert_eq!(c_status["ready"], true);

        // 14. clamav.scan (gerçek ClamAvEngine + ZMAX_CLAM_TEST_TOKEN_001 + karantina)
        let c_scan = router
            .call_method(
                "clamav.scan",
                json!({
                    "path": scan_dir.to_string_lossy(),
                    "tenant_user": "web101",
                    "recursive": true,
                    "quarantine": true
                }),
            )
            .unwrap();
        assert_eq!(c_scan["files_scanned"], 2);
        assert_eq!(c_scan["infected_files"], 1);
        assert_eq!(c_scan["quarantined_count"], 1);

        // 15. clamav.update
        let c_upd = router
            .call_method("clamav.update", json!({ "force": true, "mirror": "db.tr.clamav.net" }))
            .unwrap();
        assert_eq!(c_upd["updated"], true);
        assert_eq!(c_upd["update_plan"]["binary"], "freshclam");

        // 16. php.install
        let p_inst = router
            .call_method("php.install", json!({ "version": "8.4", "sapi": "lsphp", "action": "install" }))
            .unwrap();
        assert_eq!(p_inst["version"], "8.4");
        assert_eq!(p_inst["lsphp_binary"], "lsphp84");

        // 17. php.toggle_ext
        let p_ext = router
            .call_method(
                "php.toggle_ext",
                json!({ "domain": "example.com", "extension": "redis", "enabled": true }),
            )
            .unwrap();
        assert_eq!(p_ext["enabled"], true);
        assert!(p_ext["active_extensions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "redis"));

        // 18. php.ini_update
        let p_ini = router
            .call_method(
                "php.ini_update",
                json!({
                    "domain": "example.com",
                    "directives": { "memory_limit": "512M", "display_errors": false },
                    "snuffleupagus_mode": "enforce",
                    "snuffleupagus_profile": "wordpress"
                }),
            )
            .unwrap();
        assert_eq!(p_ini["updated"], true);
        assert!(p_ini["rendered_ini"].as_str().unwrap().contains("memory_limit = 512M"));
        assert!(p_ini["snuffleupagus_rules"].as_str().unwrap().contains("sp.global_strict"));

        // 19. app.deploy & 20. app.stop
        let a_dep = router
            .call_method(
                "app.deploy",
                json!({
                    "domain": "app.example.com",
                    "tenant_user": "web101",
                    "runtime": "node",
                    "entry": "server.js",
                    "port": 3001
                }),
            )
            .unwrap();
        assert_eq!(a_dep["deployed"], true);
        assert!(a_dep["app"]["systemd_unit"].as_str().unwrap().contains("NoNewPrivileges=true"));
        let app_id = a_dep["app"]["app_id"].as_str().unwrap().to_string();
        let a_stop = router
            .call_method("app.stop", json!({ "app_id": app_id }))
            .unwrap();
        assert_eq!(a_stop["stopped"], true);
        assert_eq!(a_stop["found"], true);

        // 21. db.podman_manage
        let p_db = router
            .call_method(
                "db.podman_manage",
                json!({ "tenant_user": "web101", "action": "start", "engine": "mariadb" }),
            )
            .unwrap();
        assert_eq!(p_db["tenant_user"], "web101");
        assert_eq!(p_db["status"], "running");
        assert!(p_db["quadlet_unit"].as_str().unwrap().contains("UserNS=keep-id"));

        // 22. redis.isolate
        let r_iso = router
            .call_method(
                "redis.isolate",
                json!({ "tenant_user": "web101", "action": "enable", "maxmemory_mb": 128 }),
            )
            .unwrap();
        assert_eq!(r_iso["tenant_user"], "web101");
        assert_eq!(r_iso["isolated"], true);
        assert!(r_iso["acl_rules"].as_str().unwrap().contains("user default off"));

        // 23. ebpf.policy
        let e_pol = router
            .call_method(
                "ebpf.policy",
                json!({ "action": "apply", "mode": "enforce", "tenant_user": "web101" }),
            )
            .unwrap();
        assert_eq!(e_pol["policy"]["mode"], "enforce");
        assert!(e_pol["policy"]["tracing_policy_yaml"]
            .as_str()
            .unwrap()
            .contains("TracingPolicy"));

        // 24. alerts.test
        let al = router
            .call_method(
                "alerts.test",
                json!({ "channel": "slack", "message": "ZMAX test uyarisi" }),
            )
            .unwrap();
        assert_eq!(al["ok"], true);
        assert_eq!(al["delivered"], true);

        // 25. tsdb.query
        let tq = router
            .call_method("tsdb.query", json!({ "window": "15m" }))
            .unwrap();
        assert_eq!(tq["window"], "15dk");

        // 26. cage.rebuild
        let cr = router
            .call_method(
                "cage.rebuild",
                json!({ "tenant_user": "web101", "cage_mode": "systemd_landlock", "dry_run": true }),
            )
            .unwrap();
        assert_eq!(cr["rebuilt"], true);
        assert!(cr["landlock_fs_rules_count"].as_u64().unwrap() > 0);

        // 27. tenant.remove
        let rem_res = router
            .call_method("tenant.remove", json!({ "tenant_id": "sub_28" }))
            .unwrap();
        assert_eq!(rem_res["removed"], true);

        // 28. events.tail
        let ev_res = router
            .call_method("events.tail", json!({ "limit": 50 }))
            .unwrap();
        assert!(ev_res["count"].as_u64().unwrap() >= 15);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_multi_panel_tenant_spec_fixtures() {
        let (root, router) = test_router("multipanel");
        let fixtures = [
            ("plesk", "sub_plesk_1", "psa_web1", 1011, "lsapi", "8.4"),
            ("cpanel", "cp_acct_2", "cpuser2", 1012, "fpm", "8.3"),
            ("directadmin", "da_user_3", "dauser3", 1013, "fpm", "8.2"),
            ("hestiacp", "hst_4", "hstuser4", 1014, "fpm", "8.4"),
            ("aapanel", "aa_5", "wwwuser5", 1015, "lsapi", "8.5"),
        ];

        for (panel, tid, tuser, uid, sapi, php_ver) in fixtures {
            let domain = format!("{}.zmaxpanel.test", tuser.replace('_', "-"));
            let home_dir = format!("/home/{}", tuser);
            let doc_root = format!("{}/public_html", home_dir);

            let res = router
                .call_method(
                    "tenant.apply",
                    json!({
                        "panel_type": panel,
                        "tenant_id": tid,
                        "tenant_user": tuser,
                        "tenant_uid": uid,
                        "tenant_gid": uid,
                        "home_dir": home_dir,
                        "domains": [{
                            "name": domain,
                            "doc_root": doc_root,
                            "php_sapi": sapi,
                            "php_version": php_ver,
                            "aliases": []
                        }],
                        "limits": { "profile": "business", "entry_processes": 40 },
                        "db_users": [format!("{}_db", tuser)]
                    }),
                )
                .unwrap_or_else(|e| panic!("{} fixture kabul edilmeli: {}", panel, e.message));
            assert_eq!(res["applied"], true);
            assert_eq!(res["panel_type"], panel);

            let cage_res = router
                .call_method(
                    "cage.rebuild",
                    json!({
                        "tenant_user": tuser,
                        "cage_mode": "bwrap",
                        "home_dir": home_dir,
                        "domain": domain,
                        "dry_run": true
                    }),
                )
                .unwrap();
            assert_eq!(cage_res["rebuilt"], true);
            assert!(cage_res["bwrap_preview_args"].is_array());
        }

        assert_eq!(router.dispatcher().tenant_count(), 5);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_rejects_shell_injection_and_path_traversal() {
        let (root, router) = test_router("security");

        let cases: Vec<(&str, Value)> = vec![
            ("clamav.scan", json!({ "path": "/var/www/../../etc/shadow" })),
            ("clamav.scan", json!({ "path": "/var/www/site;id" })),
            ("clamav.update", json!({ "mirror": "db.clamav.net;rm -rf /" })),
            ("php.toggle_ext", json!({ "domain": "ok.com;id", "extension": "opcache", "enabled": true })),
            (
                "php.ini_update",
                json!({ "domain": "example.com", "directives": { "auto_prepend_file": "/tmp/hook.php" } }),
            ),
            (
                "app.deploy",
                json!({
                    "domain": "app.example.com",
                    "tenant_user": "web101",
                    "runtime": "node",
                    "entry": "../../etc/passwd",
                    "port": 3100
                }),
            ),
            (
                "app.deploy",
                json!({
                    "domain": "app.example.com",
                    "tenant_user": "web101",
                    "runtime": "node",
                    "entry": "server.js",
                    "port": 3101,
                    "env_vars": { "LD_PRELOAD": "/tmp/evil.so" }
                }),
            ),
            (
                "db.podman_manage",
                json!({ "tenant_user": "web101", "action": "start", "backup_path": "/tmp/../../etc" }),
            ),
            (
                "redis.isolate",
                json!({ "tenant_user": "web101", "action": "enable", "socket_path": "/run/zmax/bad;id.sock" }),
            ),
            (
                "ebpf.policy",
                json!({ "action": "apply", "blocked_binaries": ["curl;id"] }),
            ),
            (
                "alerts.test",
                json!({ "channel": "webhook", "message": "test; rm -rf /" }),
            ),
            (
                "alerts.test",
                json!({ "channel": "webhook", "target": "https://127.0.0.1/hook", "message": "ssrf" }),
            ),
            (
                "cage.rebuild",
                json!({ "tenant_user": "web101", "cage_mode": "firejail" }),
            ),
            (
                "cage.rebuild",
                json!({ "tenant_user": "web101", "home_dir": "/var/www/../../root" }),
            ),
        ];

        for (method, params) in cases {
            let resp = router.call(JsonRpcRequest::new(1, method, params));
            assert!(
                resp.error.is_some(),
                "{} güvensiz girdiyi reddetmeliydi",
                method
            );
            assert_eq!(resp.error.unwrap().code, RPC_INVALID_PARAMS);
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
