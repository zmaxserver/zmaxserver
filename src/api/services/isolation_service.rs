use super::super::*;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use zmax_config::{validate_domain, LoadedVHost, SandboxConfig};

const ISOLATOR_SOCKET_PATH: &str = "/run/zmax/isolator.sock";
const MAX_ISOLATION_STREAMS: usize = 20;
const SSE_KEEPALIVE_SECS: u64 = 15;

static ACTIVE_ISOLATION_STREAMS: AtomicUsize = AtomicUsize::new(0);
static ISOLATION_EVENT_BUS: OnceLock<broadcast::Sender<IsolationSseItem>> = OnceLock::new();

#[derive(Debug, Clone)]
struct IsolationSseItem {
    tenant: String,
    domain: String,
    frame: String,
}

fn event_bus() -> &'static broadcast::Sender<IsolationSseItem> {
    ISOLATION_EVENT_BUS.get_or_init(|| broadcast::channel(256).0)
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// İzolasyon olay akışına (`GET /api/v1/isolation/events`) canlı olay yayınlar.
pub fn emit_isolation_event(
    kind: &str,
    tenant: &str,
    domain: &str,
    severity: &str,
    message: &str,
) {
    let payload = serde_json::json!({
        "ts": unix_timestamp_secs(),
        "time": current_hms_utc(),
        "kind": kind,
        "tenant": tenant,
        "domain": domain,
        "severity": severity,
        "message": message,
    })
    .to_string();
    let frame = format!("event: isolation\ndata: {}\n\n", payload);
    let _ = event_bus().send(IsolationSseItem {
        tenant: tenant.to_ascii_lowercase(),
        domain: domain.to_ascii_lowercase(),
        frame,
    });
}

struct IsolationStreamSlot;
impl IsolationStreamSlot {
    fn acquire() -> Option<Self> {
        let prev = ACTIVE_ISOLATION_STREAMS.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_ISOLATION_STREAMS {
            ACTIVE_ISOLATION_STREAMS.fetch_sub(1, Ordering::AcqRel);
            None
        } else {
            Some(Self)
        }
    }
}
impl Drop for IsolationStreamSlot {
    fn drop(&mut self) {
        ACTIVE_ISOLATION_STREAMS.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone)]
struct TenantSnapshot {
    domain: String,
    aliases: Vec<String>,
    document_root: String,
    tenant_user: String,
    subscription_id: String,
    enabled: bool,
    profile: String,
    cpu_quota_percent: u32,
    mem_high_mb: u64,
    mem_max_mb: u64,
    mem_swap_max_mb: u64,
    io_read_bps: u64,
    io_write_bps: u64,
    iops_max: u32,
    nproc_max: u32,
    entry_processes: u32,
    ep_queue_timeout_ms: u64,
    ep_status_code: u16,
    cage_mode: String,
    cli_allowlist: Vec<String>,
    snuffleupagus_mode: String,
    snuffleupagus_profile: String,
    redis_isolated_socket: String,
    db_mode: String,
    db_max_connections: u32,
    db_max_query_time_sec: u64,
    db_window_1s_cpu_ms: u64,
    db_window_1m_cpu_ms: u64,
    egress_mode: String,
    egress_block_smtp_ports: bool,
    egress_allow_outbound_ports: Vec<u16>,
    app_enabled: bool,
    app_runtime: String,
    app_entry: String,
    app_port: u16,
    app_socket: String,
    php_enabled: bool,
    php_sapi: String,
    php_upstream: String,
    cpu_percent_used: f64,
    mem_used_mb: u64,
    active_ep: u32,
    ep_faults_508: u64,
    tasks_current: u32,
}

pub(crate) fn sanitize_tenant_user(domain: &str) -> String {
    let mut out = String::with_capacity(domain.len().min(24));
    for ch in domain.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '.' || ch == '-' || ch == '_' {
            out.push('_');
        }
        if out.len() >= 24 {
            break;
        }
    }
    if out.is_empty() {
        "tenant".to_string()
    } else {
        out
    }
}

fn profile_defaults(profile: &str) -> (u32, u64, u64, u64, u64, u32, u32, u32, &'static str, u32) {
    match profile.to_ascii_lowercase().as_str() {
        "starter" => (50, 384, 512, 20_971_520, 10_485_760, 1000, 32, 10, "shared_governed", 15),
        "business" => (200, 1536, 2048, 104_857_600, 52_428_800, 4000, 128, 40, "shared_governed", 50),
        "vip" => (400, 3072, 4096, 262_144_000, 157_286_400, 8000, 256, 80, "isolated_podman", 100),
        _ => (100, 768, 1024, 52_428_800, 26_214_400, 2000, 64, 20, "shared_governed", 25),
    }
}

#[cfg(target_os = "linux")]
fn read_cgroup_live_usage(tenant_user: &str) -> (u64, u32) {
    let base = Path::new("/sys/fs/cgroup").join(format!("zmax-tenant-{}.slice", tenant_user));
    let mem_bytes = std::fs::read_to_string(base.join("memory.current"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let pids = std::fs::read_to_string(base.join("pids.current"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    (mem_bytes / (1024 * 1024), pids)
}

#[cfg(not(target_os = "linux"))]
fn read_cgroup_live_usage(_tenant_user: &str) -> (u64, u32) {
    (0, 0)
}

fn extract_tenant_snapshot(vh: &LoadedVHost, sandbox: &SandboxConfig) -> TenantSnapshot {
    let val = serde_json::to_value(&vh.entry).unwrap_or(serde_json::Value::Null);
    let iso = val.get("isolation");

    let profile = iso
        .and_then(|v| v.get("profile"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "standard".to_string());

    let (
        def_cpu,
        def_mem_h,
        def_mem_m,
        def_io_r,
        def_io_w,
        def_iops,
        def_nproc,
        def_ep,
        def_db_mode,
        def_db_conns,
    ) = profile_defaults(&profile);

    let enabled = iso
        .and_then(|v| v.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(sandbox.enabled);

    let tenant_user = iso
        .and_then(|v| v.get("tenant_user"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_tenant_user(&vh.entry.name));

    let subscription_id = iso
        .and_then(|v| v.get("subscription_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let cpu_quota_percent = iso
        .and_then(|v| v.get("cpu_quota_percent"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .unwrap_or_else(|| {
            if sandbox.enabled && sandbox.cgroup_cpu_percent > 0 {
                sandbox.cgroup_cpu_percent
            } else {
                def_cpu
            }
        });

    let mem_max_mb = iso
        .and_then(|v| v.get("mem_max_mb"))
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| {
            if sandbox.enabled && sandbox.cgroup_mem_limit_mb > 0 {
                sandbox.cgroup_mem_limit_mb
            } else {
                def_mem_m
            }
        });

    let mem_high_mb = iso
        .and_then(|v| v.get("mem_high_mb"))
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| def_mem_h.min(mem_max_mb));

    let mem_swap_max_mb = iso
        .and_then(|v| v.get("mem_swap_max_mb"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let io_read_bps = iso
        .and_then(|v| v.get("io_read_bps"))
        .and_then(|v| v.as_u64())
        .unwrap_or(def_io_r);

    let io_write_bps = iso
        .and_then(|v| v.get("io_write_bps"))
        .and_then(|v| v.as_u64())
        .unwrap_or(def_io_w);

    let iops_max = iso
        .and_then(|v| v.get("iops_max"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .unwrap_or(def_iops);

    let nproc_max = iso
        .and_then(|v| v.get("nproc_max"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .unwrap_or_else(|| {
            if sandbox.enabled && sandbox.cgroup_pids_limit > 0 {
                sandbox.cgroup_pids_limit
            } else {
                def_nproc
            }
        });

    let entry_processes = iso
        .and_then(|v| v.get("entry_processes"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .unwrap_or(def_ep);

    let ep_queue_timeout_ms = iso
        .and_then(|v| v.get("ep_queue_timeout_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(1500);

    let ep_status_code = iso
        .and_then(|v| v.get("ep_status_code"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u16)
        .unwrap_or(508);

    let cage_mode = iso
        .and_then(|v| v.get("cage_mode"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            if enabled {
                "systemd_landlock".to_string()
            } else {
                "off".to_string()
            }
        });

    let cli_allowlist: Vec<String> = iso
        .and_then(|v| v.get("cli_allowlist"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let snuffleupagus_mode = iso
        .and_then(|v| v.get("snuffleupagus_mode"))
        .and_then(|v| v.as_str())
        .unwrap_or("off")
        .to_string();

    let snuffleupagus_profile = iso
        .and_then(|v| v.get("snuffleupagus_profile"))
        .and_then(|v| v.as_str())
        .unwrap_or("wordpress")
        .to_string();

    let redis_isolated_socket = iso
        .and_then(|v| v.get("redis_isolated_socket"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let db = iso.and_then(|v| v.get("db"));
    let db_mode = db
        .and_then(|d| d.get("mode"))
        .and_then(|v| v.as_str())
        .unwrap_or(def_db_mode)
        .to_string();
    let db_max_connections = db
        .and_then(|d| d.get("max_connections"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .unwrap_or(def_db_conns);
    let db_max_query_time_sec = db
        .and_then(|d| d.get("max_query_time_sec"))
        .and_then(|v| v.as_u64())
        .unwrap_or(15);
    let db_window_1s_cpu_ms = db
        .and_then(|d| d.get("window_1s_cpu_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(800);
    let db_window_1m_cpu_ms = db
        .and_then(|d| d.get("window_1m_cpu_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(15000);

    let egress = iso.and_then(|v| v.get("egress"));
    let egress_mode = egress
        .and_then(|e| e.get("mode"))
        .and_then(|v| v.as_str())
        .unwrap_or("restricted")
        .to_string();
    let egress_block_smtp_ports = egress
        .and_then(|e| e.get("block_smtp_ports"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let egress_allow_outbound_ports: Vec<u16> = egress
        .and_then(|e| e.get("allow_outbound_ports"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().map(|n| n as u16))
                .collect()
        })
        .unwrap_or_else(|| vec![80, 443]);

    let app = iso.and_then(|v| v.get("app"));
    let app_enabled = app
        .and_then(|a| a.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let app_runtime = app
        .and_then(|a| a.get("runtime"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let app_entry = app
        .and_then(|a| a.get("entry"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let app_port = app
        .and_then(|a| a.get("port"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u16)
        .unwrap_or(0);
    let app_socket = app
        .and_then(|a| a.get("socket"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let (mem_used_mb, tasks_current) = read_cgroup_live_usage(&tenant_user);

    TenantSnapshot {
        domain: vh.entry.name.clone(),
        aliases: vh.entry.aliases.clone(),
        document_root: vh.entry.document_root.clone(),
        tenant_user,
        subscription_id,
        enabled,
        profile,
        cpu_quota_percent,
        mem_high_mb,
        mem_max_mb,
        mem_swap_max_mb,
        io_read_bps,
        io_write_bps,
        iops_max,
        nproc_max,
        entry_processes,
        ep_queue_timeout_ms,
        ep_status_code,
        cage_mode,
        cli_allowlist,
        snuffleupagus_mode,
        snuffleupagus_profile,
        redis_isolated_socket,
        db_mode,
        db_max_connections,
        db_max_query_time_sec,
        db_window_1s_cpu_ms,
        db_window_1m_cpu_ms,
        egress_mode,
        egress_block_smtp_ports,
        egress_allow_outbound_ports,
        app_enabled,
        app_runtime,
        app_entry,
        app_port,
        app_socket,
        php_enabled: vh.entry.php.enabled,
        php_sapi: vh.entry.php.sapi.clone(),
        php_upstream: vh.entry.php.upstream.clone(),
        cpu_percent_used: 0.0,
        mem_used_mb,
        active_ep: 0,
        ep_faults_508: 0,
        tasks_current,
    }
}

pub(crate) fn tenant_matches_scope(t: &TenantSnapshot, scope: &str) -> bool {
    t.tenant_user.eq_ignore_ascii_case(scope)
        || t.domain.eq_ignore_ascii_case(scope)
        || t.aliases.iter().any(|a| a.eq_ignore_ascii_case(scope))
}

fn tenant_to_json(t: &TenantSnapshot) -> serde_json::Value {
    serde_json::json!({
        "domain": t.domain,
        "aliases": t.aliases,
        "document_root": t.document_root,
        "tenant_user": t.tenant_user,
        "subscription_id": t.subscription_id,
        "enabled": t.enabled,
        "profile": t.profile,
        "limits": {
            "cpu_quota_percent": t.cpu_quota_percent,
            "mem_high_mb": t.mem_high_mb,
            "mem_max_mb": t.mem_max_mb,
            "mem_swap_max_mb": t.mem_swap_max_mb,
            "io_read_bps": t.io_read_bps,
            "io_write_bps": t.io_write_bps,
            "iops_max": t.iops_max,
            "nproc_max": t.nproc_max,
            "entry_processes": t.entry_processes,
            "ep_queue_timeout_ms": t.ep_queue_timeout_ms,
            "ep_status_code": t.ep_status_code,
        },
        "usage": {
            "cpu_percent": t.cpu_percent_used,
            "mem_used_mb": t.mem_used_mb,
            "active_ep": t.active_ep,
            "ep_faults_508": t.ep_faults_508,
            "tasks_current": t.tasks_current,
        },
        "cage_mode": t.cage_mode,
        "cli_allowlist": t.cli_allowlist,
        "snuffleupagus_mode": t.snuffleupagus_mode,
        "snuffleupagus_profile": t.snuffleupagus_profile,
        "redis_isolated_socket": t.redis_isolated_socket,
        "db": {
            "mode": t.db_mode,
            "max_connections": t.db_max_connections,
            "max_query_time_sec": t.db_max_query_time_sec,
            "window_1s_cpu_ms": t.db_window_1s_cpu_ms,
            "window_1m_cpu_ms": t.db_window_1m_cpu_ms,
        },
        "egress": {
            "mode": t.egress_mode,
            "block_smtp_ports": t.egress_block_smtp_ports,
            "allow_outbound_ports": t.egress_allow_outbound_ports,
        },
        "app": {
            "enabled": t.app_enabled,
            "runtime": t.app_runtime,
            "entry": t.app_entry,
            "port": t.app_port,
            "socket": t.app_socket,
        },
        "php": {
            "enabled": t.php_enabled,
            "sapi": t.php_sapi,
            "upstream": t.php_upstream,
        }
    })
}

fn check_isolatord_socket() -> (bool, &'static str) {
    #[cfg(target_os = "linux")]
    {
        let p = Path::new(ISOLATOR_SOCKET_PATH);
        if p.exists() {
            (true, "connected")
        } else {
            (false, "disconnected")
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ISOLATOR_SOCKET_PATH;
        (false, "mock_unavailable")
    }
}

fn preset_profiles_json() -> serde_json::Value {
    serde_json::json!([
        {
            "id": "starter",
            "label": "Starter",
            "cpu_quota_percent": 50,
            "mem_high_mb": 384,
            "mem_max_mb": 512,
            "io_read_mbps": 20,
            "io_write_mbps": 10,
            "iops_max": 1000,
            "entry_processes": 10,
            "nproc_max": 32,
            "db_mode": "shared_governed",
            "db_max_connections": 15,
            "egress_mode": "restricted"
        },
        {
            "id": "standard",
            "label": "Standard",
            "cpu_quota_percent": 100,
            "mem_high_mb": 768,
            "mem_max_mb": 1024,
            "io_read_mbps": 50,
            "io_write_mbps": 25,
            "iops_max": 2000,
            "entry_processes": 20,
            "nproc_max": 64,
            "db_mode": "shared_governed",
            "db_max_connections": 25,
            "egress_mode": "restricted"
        },
        {
            "id": "business",
            "label": "Business",
            "cpu_quota_percent": 200,
            "mem_high_mb": 1536,
            "mem_max_mb": 2048,
            "io_read_mbps": 100,
            "io_write_mbps": 50,
            "iops_max": 4000,
            "entry_processes": 40,
            "nproc_max": 128,
            "db_mode": "shared_governed",
            "db_max_connections": 50,
            "egress_mode": "restricted"
        },
        {
            "id": "vip",
            "label": "VIP",
            "cpu_quota_percent": 400,
            "mem_high_mb": 3072,
            "mem_max_mb": 4096,
            "io_read_mbps": 250,
            "io_write_mbps": 150,
            "iops_max": 8000,
            "entry_processes": 80,
            "nproc_max": 256,
            "db_mode": "isolated_podman",
            "db_max_connections": 100,
            "egress_mode": "monitor"
        }
    ])
}

async fn collect_tenants(state: &Arc<ServerState>) -> (Vec<TenantSnapshot>, SandboxConfig) {
    let rt = state.runtime.read().await;
    let sandbox = rt.config.sandbox.clone();
    let scope = super::super::auth::current_tenant_scope();
    let mut list: Vec<TenantSnapshot> = rt
        .vhosts
        .iter()
        .map(|v| extract_tenant_snapshot(v, &sandbox))
        .filter(|t| match scope.as_deref() {
            Some(s) => tenant_matches_scope(t, s),
            None => true,
        })
        .collect();
    list.sort_by(|a, b| a.domain.cmp(&b.domain));
    (list, sandbox)
}

pub(crate) async fn get_status<S>(
    socket: &mut S,
    _req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    cors_origin: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let (tenants, sandbox) = collect_tenants(state).await;
    let total_vhosts = tenants.len();
    let isolated_vhosts = tenants.iter().filter(|t| t.enabled).count();
    let (reachable, daemon_status) = check_isolatord_socket();
    let cgroups_v2 = cfg!(target_os = "linux") && Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    let platform = if cfg!(target_os = "linux") { "linux" } else { "windows" };
    let backend = if cfg!(target_os = "linux") && (reachable || cgroups_v2) {
        "linux"
    } else {
        "mock"
    };
    let total_requests = state.stats.total_requests.load(Ordering::Relaxed);
    let tenant_508_sum: u64 = tenants.iter().map(|t| t.ep_faults_508).sum();
    let ep_508_faults = tenant_508_sum.max(state.stats.ep_508_faults.load(Ordering::Relaxed));

    let json = serde_json::json!({
        "ok": true,
        "status": "ready",
        "platform": platform,
        "backend": backend,
        "cgroups_v2": cgroups_v2,
        "tenant_scope": super::super::auth::current_tenant_scope(),
        "isolatord": {
            "socket": ISOLATOR_SOCKET_PATH,
            "reachable": reachable,
            "status": daemon_status,
        },
        "sandbox": {
            "enabled": sandbox.enabled,
            "engine": sandbox.engine,
            "profile": sandbox.profile,
            "seccomp_policy": sandbox.seccomp_policy,
            "cgroup_mem_limit_mb": sandbox.cgroup_mem_limit_mb,
            "cgroup_pids_limit": sandbox.cgroup_pids_limit,
            "cgroup_cpu_percent": sandbox.cgroup_cpu_percent,
            "read_only_root": sandbox.read_only_root,
            "network_isolated": sandbox.network_isolated,
        },
        "counts": {
            "total_vhosts": total_vhosts,
            "isolated_vhosts": isolated_vhosts,
            "ep_508_faults": ep_508_faults,
            "oom_faults": 0,
            "total_requests": total_requests,
        },
        "profiles": preset_profiles_json(),
    })
    .to_string();

    send_json_response(socket, 200, "OK", cors_origin, &json).await
}

pub(crate) async fn get_tenants<S>(
    socket: &mut S,
    req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    cors_origin: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let profile_filter = super::super::guard::parse_query_param(&req.query, "profile")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let query_filter = super::super::guard::parse_query_param(&req.query, "q")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let (tenants, _) = collect_tenants(state).await;
    let items: Vec<serde_json::Value> = tenants
        .iter()
        .filter(|t| match profile_filter.as_deref() {
            Some(p) => t.profile.eq_ignore_ascii_case(p),
            None => true,
        })
        .filter(|t| match query_filter.as_deref() {
            Some(q) => {
                t.domain.to_ascii_lowercase().contains(q)
                    || t.tenant_user.to_ascii_lowercase().contains(q)
            }
            None => true,
        })
        .map(tenant_to_json)
        .collect();

    let json = serde_json::json!({
        "ok": true,
        "count": items.len(),
        "tenants": items,
    })
    .to_string();
    send_json_response(socket, 200, "OK", cors_origin, &json).await
}

pub(crate) async fn get_tenant_detail<S>(
    socket: &mut S,
    _req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    raw_domain: &str,
    cors_origin: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let domain = match validate_domain(raw_domain) {
        Ok(d) => d,
        Err(msg) => {
            let err = format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(msg));
            send_json_response(socket, 400, "Bad Request", cors_origin, &err).await?;
            return Ok(());
        }
    };

    let rt = state.runtime.read().await;
    let found = rt.vhosts.iter().find(|v| {
        v.entry.name.eq_ignore_ascii_case(&domain)
            || v.entry
                .aliases
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&domain))
    });
    let Some(vh) = found else {
        let err = r#"{"ok":false,"error":"Kiraci / sanal konak bulunamadi"}"#;
        send_json_response(socket, 404, "Not Found", cors_origin, err).await?;
        return Ok(());
    };
    let snapshot = extract_tenant_snapshot(vh, &rt.config.sandbox);
    drop(rt);

    if let Some(scope) = super::super::auth::current_tenant_scope() {
        if !tenant_matches_scope(&snapshot, &scope) {
            let err = r#"{"ok":false,"error":"Yasak: bu kiraci kaydina erisim yetkiniz yok."}"#;
            send_json_response(socket, 403, "Forbidden", cors_origin, err).await?;
            return Ok(());
        }
    }

    let json = serde_json::json!({
        "ok": true,
        "tenant": tenant_to_json(&snapshot),
    })
    .to_string();
    send_json_response(socket, 200, "OK", cors_origin, &json).await
}

pub(crate) async fn get_lvetop<S>(
    socket: &mut S,
    req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    cors_origin: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let sort_by = super::super::guard::parse_query_param(&req.query, "sort")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "ep".to_string());
    let limit = super::super::guard::parse_query_param(&req.query, "limit")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 500);

    let (mut tenants, _) = collect_tenants(state).await;
    match sort_by.as_str() {
        "cpu" => tenants.sort_by(|a, b| {
            b.cpu_percent_used
                .partial_cmp(&a.cpu_percent_used)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.domain.cmp(&b.domain))
        }),
        "mem" => tenants.sort_by(|a, b| {
            b.mem_used_mb
                .cmp(&a.mem_used_mb)
                .then_with(|| a.domain.cmp(&b.domain))
        }),
        _ => tenants.sort_by(|a, b| {
            b.active_ep
                .cmp(&a.active_ep)
                .then_with(|| b.ep_faults_508.cmp(&a.ep_faults_508))
                .then_with(|| a.domain.cmp(&b.domain))
        }),
    }

    let items: Vec<serde_json::Value> = tenants
        .into_iter()
        .take(limit)
        .map(|t| {
            let status = if t.ep_faults_508 > 0 || (t.entry_processes > 0 && t.active_ep >= t.entry_processes) {
                "throttled"
            } else if t.mem_max_mb > 0 && t.mem_used_mb >= t.mem_high_mb {
                "warning"
            } else {
                "ok"
            };
            serde_json::json!({
                "domain": t.domain,
                "tenant_user": t.tenant_user,
                "profile": t.profile,
                "enabled": t.enabled,
                "cpu_percent": t.cpu_percent_used,
                "cpu_quota_percent": t.cpu_quota_percent,
                "mem_used_mb": t.mem_used_mb,
                "mem_high_mb": t.mem_high_mb,
                "mem_max_mb": t.mem_max_mb,
                "active_ep": t.active_ep,
                "entry_processes": t.entry_processes,
                "ep_faults_508": t.ep_faults_508,
                "io_read_bps": t.io_read_bps,
                "io_write_bps": t.io_write_bps,
                "tasks_current": t.tasks_current,
                "nproc_max": t.nproc_max,
                "status": status,
            })
        })
        .collect();

    let json = serde_json::json!({
        "ok": true,
        "timestamp_unix": unix_timestamp_secs(),
        "sort": sort_by,
        "count": items.len(),
        "items": items,
    })
    .to_string();
    send_json_response(socket, 200, "OK", cors_origin, &json).await
}

pub(crate) async fn get_db_top<S>(
    socket: &mut S,
    _req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    cors_origin: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let (tenants, _) = collect_tenants(state).await;
    let items: Vec<serde_json::Value> = tenants
        .iter()
        .map(|t| {
            serde_json::json!({
                "domain": t.domain,
                "tenant_user": t.tenant_user,
                "profile": t.profile,
                "db_mode": t.db_mode,
                "max_connections": t.db_max_connections,
                "active_connections": 0,
                "max_query_time_sec": t.db_max_query_time_sec,
                "window_1s_cpu_ms": t.db_window_1s_cpu_ms,
                "window_1m_cpu_ms": t.db_window_1m_cpu_ms,
                "cpu_1s_ms": 0,
                "cpu_15s_ms": 0,
                "cpu_1m_ms": 0,
                "cpu_5m_ms": 0,
                "slow_queries": 0,
                "throttled": false,
            })
        })
        .collect();

    let (reachable, _) = check_isolatord_socket();
    let json = serde_json::json!({
        "ok": true,
        "timestamp_unix": unix_timestamp_secs(),
        "governor": {
            "status": if reachable { "active" } else { "standby" },
            "proxysql_connected": false,
            "windows": ["1s", "15s", "1m", "5m"],
        },
        "count": items.len(),
        "items": items,
    })
    .to_string();
    send_json_response(socket, 200, "OK", cors_origin, &json).await
}

struct SysctlSpec {
    key: &'static str,
    expected: &'static [&'static str],
    severity: &'static str,
    description: &'static str,
}

const SYSCTL_AUDIT_SPECS: &[SysctlSpec] = &[
    SysctlSpec {
        key: "fs.protected_symlinks",
        expected: &["1"],
        severity: "critical",
        description: "Symlink yarisi (symlink race) saldirilarina karsi koruma",
    },
    SysctlSpec {
        key: "fs.protected_hardlinks",
        expected: &["1"],
        severity: "critical",
        description: "Kiracilar arasi yetkisiz hardlink olusturma engeli",
    },
    SysctlSpec {
        key: "fs.protected_regular",
        expected: &["1", "2"],
        severity: "high",
        description: "Ortak dizinlerdeki (/tmp) sahipsiz dosya yazma korumasi",
    },
    SysctlSpec {
        key: "fs.protected_fifos",
        expected: &["1", "2"],
        severity: "medium",
        description: "Ortak dizinlerde FIFO/pipe yonlendirme korumasi",
    },
    SysctlSpec {
        key: "fs.suid_dumpable",
        expected: &["0"],
        severity: "high",
        description: "Setuid sureclerin cekirdek dokumu (core dump) almasi engellenir",
    },
    SysctlSpec {
        key: "kernel.kptr_restrict",
        expected: &["1", "2"],
        severity: "high",
        description: "Cekirdek isaretci adreslerinin /proc uzerinden gizlenmesi",
    },
    SysctlSpec {
        key: "kernel.dmesg_restrict",
        expected: &["1"],
        severity: "medium",
        description: "Yetkisiz kullanicilarin dmesg ciktisini okumasini engeller",
    },
    SysctlSpec {
        key: "kernel.unprivileged_bpf_disabled",
        expected: &["1", "2"],
        severity: "high",
        description: "Yetkisiz kiracilarin eBPF programi yuklemesini engeller",
    },
    SysctlSpec {
        key: "net.ipv4.conf.all.rp_filter",
        expected: &["1"],
        severity: "medium",
        description: "IP sahteciligine karsi ters yol filtrelemesi",
    },
];

pub(crate) async fn post_sysctl_audit<S>(
    socket: &mut S,
    _req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    cors_origin: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let is_linux = cfg!(target_os = "linux");
    let mut checks = Vec::with_capacity(SYSCTL_AUDIT_SPECS.len());
    let mut passed_count = 0usize;

    for spec in SYSCTL_AUDIT_SPECS {
        let actual: Option<String> = if is_linux {
            let rel = spec.key.replace('.', "/");
            let path = Path::new("/proc/sys").join(rel);
            std::fs::read_to_string(path)
                .ok()
                .map(|s| s.trim().to_string())
        } else {
            None
        };

        let passed = actual
            .as_deref()
            .map(|val| spec.expected.iter().any(|exp| *exp == val))
            .unwrap_or(false);
        if passed {
            passed_count += 1;
        }

        let status = if !is_linux {
            "unsupported_os"
        } else if passed {
            "pass"
        } else {
            "fail"
        };

        checks.push(serde_json::json!({
            "key": spec.key,
            "expected": spec.expected.join(" | "),
            "actual": actual,
            "ok": passed,
            "status": status,
            "severity": spec.severity,
            "description": spec.description,
        }));
    }

    let total_count = SYSCTL_AUDIT_SPECS.len();
    let score_percent = if total_count > 0 {
        (passed_count * 100) / total_count
    } else {
        100
    };

    super::super::audit::kayit(
        state,
        "api",
        "isolation_sysctl_audit",
        &format!("passed={}/{}", passed_count, total_count),
        true,
    )
    .await;

    emit_isolation_event(
        "sysctl_audit",
        "system",
        "",
        if !is_linux || passed_count == total_count {
            "info"
        } else {
            "warning"
        },
        &format!(
            "Sysctl guvenlik denetimi tamamlandi: {}/{} gecerli (%{})",
            passed_count, total_count, score_percent
        ),
    );

    let json = serde_json::json!({
        "ok": true,
        "timestamp_unix": unix_timestamp_secs(),
        "platform": if is_linux { "linux" } else { "windows" },
        "simulated": !is_linux,
        "passed_count": passed_count,
        "total_count": total_count,
        "score_percent": score_percent,
        "checks": checks,
    })
    .to_string();
    send_json_response(socket, 200, "OK", cors_origin, &json).await
}

pub(crate) async fn get_events_sse<S>(
    socket: &mut S,
    req: &ParsedHttpRequest,
    state: &Arc<ServerState>,
    cors_origin: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let Some(_slot) = IsolationStreamSlot::acquire() else {
        let err = r#"{"ok":false,"error":"Cok fazla eszamanli izolasyon olay akisi (en fazla 20)"}"#;
        send_json_response(socket, 503, "Service Unavailable", cors_origin, err).await?;
        return Ok(());
    };

    let scope = super::super::auth::current_tenant_scope();
    let domain_q = super::super::guard::parse_query_param(&req.query, "domain")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let tenant_q = super::super::guard::parse_query_param(&req.query, "tenant")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let (tenants, _) = collect_tenants(state).await;
    let isolated_count = tenants.iter().filter(|t| t.enabled).count();
    let (reachable, _) = check_isolatord_socket();

    let cors_header = if cors_origin.trim().is_empty() {
        String::new()
    } else {
        format!("Access-Control-Allow-Origin: {}\r\n", cors_origin.trim())
    };
    let initial_payload = serde_json::json!({
        "ts": unix_timestamp_secs(),
        "time": current_hms_utc(),
        "kind": "status_snapshot",
        "tenant": scope.clone().unwrap_or_else(|| "system".to_string()),
        "domain": "",
        "severity": "info",
        "message": format!(
            "Izolasyon SSE akisi baglandi (izole vhost: {}, isolatord: {})",
            isolated_count,
            if reachable { "connected" } else { "standby" }
        ),
    })
    .to_string();

    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\nX-Accel-Buffering: no\r\n{}\r\n: connected\n\nevent: isolation\ndata: {}\n\n",
        cors_header, initial_payload
    );
    socket.write_all(head.as_bytes()).await?;
    socket.flush().await?;

    let mut rx = event_bus().subscribe();
    let mut keepalive = tokio::time::interval(Duration::from_secs(SSE_KEEPALIVE_SECS));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;

    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Ok(item) => {
                    if let Some(ref sc) = scope {
                        if !item.tenant.eq_ignore_ascii_case(sc) && !item.domain.eq_ignore_ascii_case(sc) {
                            continue;
                        }
                    }
                    if let Some(ref d) = domain_q {
                        if !item.domain.eq_ignore_ascii_case(d) {
                            continue;
                        }
                    }
                    if let Some(ref t) = tenant_q {
                        if !item.tenant.eq_ignore_ascii_case(t) {
                            continue;
                        }
                    }
                    if socket.write_all(item.frame.as_bytes()).await.is_err() || socket.flush().await.is_err() {
                        break;
                    }
                }
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => break,
            },
            _ = keepalive.tick() => {
                if socket.write_all(b": keepalive\n\n").await.is_err() || socket.flush().await.is_err() {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Verilen alan adının etkin `TenantScoped` kiracısına ait olup olmadığını doğrular.
pub(crate) async fn domain_belongs_to_scope(
    state: &Arc<ServerState>,
    domain: &str,
    scope: &str,
) -> bool {
    let rt = state.runtime.read().await;
    let sandbox = rt.config.sandbox.clone();
    rt.vhosts.iter().any(|vh| {
        let snap = extract_tenant_snapshot(vh, &sandbox);
        let domain_match = snap.domain.eq_ignore_ascii_case(domain)
            || snap.aliases.iter().any(|a| a.eq_ignore_ascii_case(domain));
        domain_match && tenant_matches_scope(&snap, scope)
    })
}

/// Etkin kiracı kapsamına ait alan adları ve kiracı kullanıcılarını döndürür (`None` = tümü).
pub(crate) async fn scoped_tenant_domains(
    state: &Arc<ServerState>,
    scope: Option<&str>,
) -> Vec<(String, String)> {
    let rt = state.runtime.read().await;
    let sandbox = rt.config.sandbox.clone();
    rt.vhosts
        .iter()
        .map(|vh| extract_tenant_snapshot(vh, &sandbox))
        .filter(|t| match scope {
            Some(sc) => tenant_matches_scope(t, sc),
            None => true,
        })
        .map(|t| (t.domain, t.tenant_user))
        .collect()
}

/// VHost'un `[vhost.isolation]` bölümünü JSON yamasıyla güncelleyip atomik olarak diske yazar.
pub(crate) async fn update_vhost_isolation_from_json(
    state: &Arc<ServerState>,
    raw_domain: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, (u16, String)> {
    let domain = validate_domain(raw_domain).map_err(|e| (400, e.to_string()))?;

    let (mut entry, vhosts_dir, sandbox) = {
        let rt = state.runtime.read().await;
        let found = rt
            .vhosts
            .iter()
            .find(|v| v.entry.name.eq_ignore_ascii_case(&domain))
            .map(|v| v.entry.clone());
        let Some(e) = found else {
            return Err((404, "Sanal konak bulunamadi".to_string()));
        };
        (e, rt.vhosts_dir.clone(), rt.config.sandbox.clone())
    };

    let obj = body
        .as_object()
        .ok_or_else(|| (400, "JSON govdesi nesne olmalidir".to_string()))?;

    let mut iso = entry.isolation.clone();
    if let Some(p) = obj.get("profile").and_then(|v| v.as_str()) {
        let p_low = p.trim().to_ascii_lowercase();
        if !p_low.is_empty() && p_low != "custom" && p_low != iso.profile {
            let preset = zmax_config::VHostIsolationSection::from_profile(&p_low);
            let prev_user = iso.tenant_user.clone();
            let prev_redis = iso.redis_isolated_socket.clone();
            iso = preset;
            if !prev_user.is_empty() {
                iso.tenant_user = prev_user;
            }
            if !prev_redis.is_empty() {
                iso.redis_isolated_socket = prev_redis;
            }
        }
        iso.profile = p_low;
    }
    if let Some(v) = obj.get("enabled").and_then(|v| v.as_bool()) {
        iso.enabled = v;
    }
    if let Some(v) = obj.get("tenant_user").and_then(|v| v.as_str()) {
        let clean = v.trim();
        if !clean.is_empty() {
            if clean.contains("..") || clean.chars().any(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-') {
                return Err((400, "Gecersiz tenant_user adi".to_string()));
            }
            iso.tenant_user = clean.to_string();
        }
    }
    if let Some(v) = obj.get("subscription_id").and_then(|v| v.as_str()) {
        iso.subscription_id = v.trim().to_string();
    }
    if let Some(v) = obj.get("cpu_quota_percent").and_then(|v| v.as_u64()) {
        iso.cpu_quota_percent = v.clamp(10, 3200) as u32;
    }
    if let Some(v) = obj.get("mem_high_mb").and_then(|v| v.as_u64()) {
        iso.mem_high_mb = v.clamp(64, 262_144);
    }
    if let Some(v) = obj.get("mem_max_mb").and_then(|v| v.as_u64()) {
        iso.mem_max_mb = v.clamp(64, 262_144);
    }
    if let Some(v) = obj.get("mem_swap_max_mb").and_then(|v| v.as_u64()) {
        iso.mem_swap_max_mb = v;
    }
    if let Some(v) = obj.get("io_read_bps").and_then(|v| v.as_u64()) {
        iso.io_read_bps = v;
    }
    if let Some(v) = obj.get("io_write_bps").and_then(|v| v.as_u64()) {
        iso.io_write_bps = v;
    }
    if let Some(v) = obj.get("iops_max").and_then(|v| v.as_u64()) {
        iso.iops_max = v as u32;
    }
    if let Some(v) = obj.get("nproc_max").and_then(|v| v.as_u64()) {
        iso.nproc_max = v.clamp(8, 65535) as u32;
    }
    if let Some(v) = obj.get("entry_processes").and_then(|v| v.as_u64()) {
        iso.entry_processes = v.clamp(1, 2048) as usize;
    }
    if let Some(v) = obj.get("ep_queue_timeout_ms").and_then(|v| v.as_u64()) {
        iso.ep_queue_timeout_ms = v;
    }
    if let Some(v) = obj.get("ep_status_code").and_then(|v| v.as_u64()) {
        if matches!(v, 429 | 503 | 508) {
            iso.ep_status_code = v as u16;
        }
    }
    if let Some(v) = obj.get("cage_mode").and_then(|v| v.as_str()) {
        let mode = v.trim().to_ascii_lowercase();
        if matches!(mode.as_str(), "off" | "systemd" | "systemd_landlock" | "nsjail") {
            iso.cage_mode = mode;
        }
    }
    if let Some(arr) = obj.get("cli_allowlist").and_then(|v| v.as_array()) {
        iso.cli_allowlist = arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty() && !s.contains(".."))
            .collect();
    }
    if let Some(v) = obj.get("snuffleupagus_mode").and_then(|v| v.as_str()) {
        let mode = v.trim().to_ascii_lowercase();
        if matches!(mode.as_str(), "off" | "simulation" | "enforce") {
            iso.snuffleupagus_mode = mode;
        }
    }
    if let Some(v) = obj.get("snuffleupagus_profile").and_then(|v| v.as_str()) {
        let p = v.trim().to_ascii_lowercase();
        if !p.is_empty() {
            iso.snuffleupagus_profile = p;
        }
    }
    if let Some(v) = obj.get("redis_isolated_socket").and_then(|v| v.as_str()) {
        let sock = v.trim();
        if sock.contains("..") {
            return Err((400, "Gecersiz Redis soket yolu".to_string()));
        }
        iso.redis_isolated_socket = sock.to_string();
    }

    if let Some(db_obj) = obj.get("db").and_then(|v| v.as_object()) {
        if let Some(m) = db_obj.get("mode").and_then(|v| v.as_str()) {
            iso.db.mode = m.trim().to_string();
        }
        if let Some(c) = db_obj.get("max_connections").and_then(|v| v.as_u64()) {
            iso.db.max_connections = c.clamp(1, 2000) as u32;
        }
        if let Some(q) = db_obj.get("max_query_time_sec").and_then(|v| v.as_u64()) {
            iso.db.max_query_time_sec = q.clamp(1, 3600) as u32;
        }
    }

    if let Some(eg_obj) = obj.get("egress").and_then(|v| v.as_object()) {
        if let Some(m) = eg_obj.get("mode").and_then(|v| v.as_str()) {
            let mode = m.trim().to_ascii_lowercase();
            if matches!(mode.as_str(), "restricted" | "monitor" | "open") {
                iso.egress.mode = mode;
            }
        }
        if let Some(b) = eg_obj.get("block_smtp_ports").and_then(|v| v.as_bool()) {
            iso.egress.block_smtp_ports = b;
        }
        if let Some(ports) = eg_obj.get("allow_outbound_ports").and_then(|v| v.as_array()) {
            iso.egress.allow_outbound_ports = ports
                .iter()
                .filter_map(|p| p.as_u64().and_then(|n| u16::try_from(n).ok()))
                .filter(|&p| p > 0)
                .collect();
        }
    }

    entry.isolation = iso;

    super::vhost_service::write_vhost_atomic_with_rollback(&vhosts_dir, &domain, &entry, state)
        .await
        .map_err(|e| (500, e))?;

    super::super::audit::kayit(state, "api", "vhost_isolation_update", &domain, true).await;
    emit_isolation_event(
        "isolation_updated",
        if entry.isolation.tenant_user.is_empty() {
            "tenant"
        } else {
            &entry.isolation.tenant_user
        },
        &domain,
        "info",
        &format!("Kiraci izolasyon profili guncellendi (profil={})", entry.isolation.profile),
    );

    let loaded_dummy = LoadedVHost {
        file_name: format!("{}.toml", domain),
        resolved_doc_root: std::path::PathBuf::from(&entry.document_root),
        entry,
    };
    let snap = extract_tenant_snapshot(&loaded_dummy, &sandbox);
    Ok(tenant_to_json(&snap))
}
