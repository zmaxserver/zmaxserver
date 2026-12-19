//! # zmax-isolatord
//! ZMAX Server çok kiracılı izolasyon ve savunma orkestratörü.
//! Unix/Linux ortamında `/run/zmax/isolator.sock` (`0660 root:zmaxadm`) üzerinde
//! JSON-RPC 2.0 isteklerini dinler ve periyodik `lvetop` -> TSDB örnekleme döngüsü
//! çalıştırır; Windows üzerinde güvenli dry-run/test döngüsü ve `InMemoryRpcRouter`
//! doğrulaması ile çalışır.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zmax_isolation::ipc::{
    DispatcherConfig, InMemoryRpcRouter, IsolatorDispatcher, JsonRpcRequest,
    SocketPermissionsSpec, DEFAULT_SOCKET_GROUP, DEFAULT_SOCKET_MODE, DEFAULT_SOCKET_PATH,
    SUPPORTED_METHODS,
};
use zmax_isolation::repair::{RepairConfig, SelfHealingRepair};

/// Varsayılan periyodik `lvetop` -> TSDB örnekleme aralığı (saniye).
const DEFAULT_SAMPLE_INTERVAL_SECS: u64 = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
struct DaemonCliOptions {
    check: bool,
    once: bool,
    help: bool,
    socket: PathBuf,
    sample_interval_secs: u64,
}

impl Default for DaemonCliOptions {
    fn default() -> Self {
        Self {
            check: false,
            once: false,
            help: false,
            socket: PathBuf::from(DEFAULT_SOCKET_PATH),
            sample_interval_secs: DEFAULT_SAMPLE_INTERVAL_SECS,
        }
    }
}

fn parse_args<I, S>(args: I) -> Result<DaemonCliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = DaemonCliOptions::default();
    let mut iter = args.into_iter().skip(1);

    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        match s {
            "--check" => opts.check = true,
            "--once" => opts.once = true,
            "--help" | "-h" => opts.help = true,
            "--socket" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--socket parametresi bir dosya yolu bekler".to_string())?;
                opts.socket = PathBuf::from(val.as_ref());
            }
            _ if s.starts_with("--socket=") => {
                let val = &s["--socket=".len()..];
                if val.is_empty() {
                    return Err("--socket= boş olamaz".to_string());
                }
                opts.socket = PathBuf::from(val);
            }
            "--sample-interval" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--sample-interval saniye cinsinden sayı bekler".to_string())?;
                let secs = val
                    .as_ref()
                    .parse::<u64>()
                    .map_err(|_| format!("Geçersiz --sample-interval değeri: {}", val.as_ref()))?;
                if !(1..=3600).contains(&secs) {
                    return Err("--sample-interval 1..=3600 saniye aralığında olmalıdır".to_string());
                }
                opts.sample_interval_secs = secs;
            }
            _ if s.starts_with("--sample-interval=") => {
                let val = &s["--sample-interval=".len()..];
                let secs = val
                    .parse::<u64>()
                    .map_err(|_| format!("Geçersiz --sample-interval= değeri: {}", val))?;
                if !(1..=3600).contains(&secs) {
                    return Err("--sample-interval 1..=3600 saniye aralığında olmalıdır".to_string());
                }
                opts.sample_interval_secs = secs;
            }
            other => {
                return Err(format!("Bilinmeyen bayrak: {}", other));
            }
        }
    }
    Ok(opts)
}

fn build_dispatcher(socket_path: &Path, live_enforce: bool) -> Arc<IsolatorDispatcher> {
    let mut cfg = DispatcherConfig::default();
    cfg.live_os_enforce = live_enforce;
    #[cfg(target_os = "linux")]
    {
        let var_base = PathBuf::from("/var/lib/zmax");
        cfg.quarantine_dir = var_base.join("quarantine");
        cfg.tsdb_jsonl_path = Some(var_base.join("tsdb").join("metrics.jsonl"));
        cfg.repair_config = RepairConfig {
            socket_dir: socket_path
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/run/zmax")),
            socket_path: socket_path.to_path_buf(),
            vhosts_dir: PathBuf::from("/usr/local/zmax/conf/vhosts"),
            quarantine_dir: var_base.join("quarantine"),
            tsdb_dir: var_base.join("tsdb"),
            ..cfg.repair_config
        };
        if live_enforce {
            use std::os::unix::fs::PermissionsExt;
            for d in [
                cfg.repair_config.socket_dir.as_path(),
                cfg.repair_config.quarantine_dir.as_path(),
                cfg.repair_config.tsdb_dir.as_path(),
            ] {
                let _ = std::fs::create_dir_all(d);
                let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o750));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        cfg.repair_config = RepairConfig {
            socket_dir: socket_path
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/run/zmax")),
            socket_path: socket_path.to_path_buf(),
            ..cfg.repair_config
        };
    }
    Arc::new(IsolatorDispatcher::new(cfg))
}

fn probe_cgroups_summary() -> Value {
    #[cfg(target_os = "linux")]
    let (v2_mounted, v1_controllers, controllers, version_str) = {
        let ctrl_path = Path::new("/sys/fs/cgroup/cgroup.controllers");
        let mounted = ctrl_path.exists();
        if mounted {
            let ctrls: Vec<String> = std::fs::read_to_string(ctrl_path)
                .map(|s| s.split_whitespace().map(str::to_string).collect())
                .unwrap_or_default();
            (true, Vec::<String>::new(), ctrls, "v2")
        } else {
            let mut v1 = Vec::new();
            for c in ["cpu", "memory", "pids", "blkio"] {
                if Path::new("/sys/fs/cgroup").join(c).exists() {
                    v1.push(c.to_string());
                }
            }
            let ver = if v1.is_empty() { "none" } else { "v1" };
            (false, v1.clone(), v1, ver)
        }
    };
    #[cfg(not(target_os = "linux"))]
    let (v2_mounted, v1_controllers, controllers, version_str) =
        (false, Vec::<String>::new(), Vec::<String>::new(), "none");

    json!({
        "platform": std::env::consts::OS,
        "cgroup_version": version_str,
        "cgroup_v2_mounted": v2_mounted,
        "cgroup_v1_controllers": v1_controllers,
        "controllers": controllers,
        "enforced_controllers": ["cpu", "memory", "io", "pids"],
        "slice_prefix": "zmax-tenant-"
    })
}

/// Tekil `lvetop` -> TSDB örnekleme adımını çalıştırır ve kaydedilen kiracı sayısını döner.
fn run_sampling_tick(dispatcher: &IsolatorDispatcher) -> usize {
    dispatcher.sample_lvetop_to_tsdb()
}

/// Kapatma sinyaline kadar periyodik olarak `lvetop` metriklerini TSDB'ye kaydeder.
fn spawn_sampling_loop(
    dispatcher: Arc<IsolatorDispatcher>,
    interval_secs: u64,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs.max(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let count = run_sampling_tick(&dispatcher);
                    tracing::debug!(sampled_tenants = count, "Periyodik lvetop TSDB örneklemesi tamamlandı");
                }
            }
        }
    })
}

fn run_check_mode(opts: &DaemonCliOptions) -> Result<Value, String> {
    let dispatcher = build_dispatcher(&opts.socket, false);
    let router = InMemoryRpcRouter::new(Arc::clone(&dispatcher));

    #[cfg(target_os = "linux")]
    let repair_cfg = RepairConfig {
        socket_dir: opts
            .socket
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/zmax")),
        socket_path: opts.socket.clone(),
        vhosts_dir: PathBuf::from("/usr/local/zmax/conf/vhosts"),
        quarantine_dir: PathBuf::from("/var/lib/zmax/quarantine"),
        tsdb_dir: PathBuf::from("/var/lib/zmax/tsdb"),
        ..DispatcherConfig::default().repair_config
    };
    #[cfg(not(target_os = "linux"))]
    let repair_cfg = RepairConfig {
        socket_dir: opts
            .socket
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/zmax")),
        socket_path: opts.socket.clone(),
        ..DispatcherConfig::default().repair_config
    };
    let repair_plan = SelfHealingRepair::new(repair_cfg).plan();
    let panel_detect = router
        .call_method("panel.detect", Value::Null)
        .map_err(|e| e.message)?;
    let sysctl_audit = router
        .call_method("sysctl.audit", Value::Null)
        .map_err(|e| e.message)?;
    let clamav_status = router
        .call_method("clamav.status", Value::Null)
        .map_err(|e| e.message)?;
    let ebpf_status = router
        .call_method("ebpf.policy", Value::Null)
        .map_err(|e| e.message)?;
    let cgroups_summary = probe_cgroups_summary();
    let sock_spec = SocketPermissionsSpec::default();

    Ok(json!({
        "service": "zmax-isolatord",
        "mode": "check",
        "os": std::env::consts::OS,
        "socket_path": opts.socket,
        "default_socket_path": DEFAULT_SOCKET_PATH,
        "socket_permissions": {
            "path": sock_spec.path,
            "mode_octal": format!("{:04o}", DEFAULT_SOCKET_MODE),
            "owner": sock_spec.owner,
            "group": DEFAULT_SOCKET_GROUP
        },
        "sample_interval_secs": opts.sample_interval_secs,
        "supported_methods_count": SUPPORTED_METHODS.len(),
        "supported_methods": SUPPORTED_METHODS,
        "panel_detect": panel_detect,
        "sysctl_audit": sysctl_audit,
        "clamav_status": clamav_status,
        "ebpf_status": ebpf_status,
        "ebpf_capabilities": ebpf_status.get("capabilities").cloned().unwrap_or(Value::Null),
        "cgroups_summary": cgroups_summary,
        "repair_plan": repair_plan
    }))
}

fn run_once_mode(opts: &DaemonCliOptions) -> Result<Value, String> {
    let dispatcher = build_dispatcher(&opts.socket, false);
    let router = InMemoryRpcRouter::new(Arc::clone(&dispatcher));

    let panel_resp = router.call(JsonRpcRequest::new(1, "panel.detect", Value::Null));
    let sysctl_resp = router.call(JsonRpcRequest::new(2, "sysctl.audit", Value::Null));
    let _sampled = run_sampling_tick(&dispatcher);
    let lvetop_resp = router.call(JsonRpcRequest::new(3, "lvetop.sample", json!({ "limit": 5 })));
    let dbtop_resp = router.call(JsonRpcRequest::new(4, "db.top", json!({ "limit": 5 })));
    let repair_resp = router.call(JsonRpcRequest::new(5, "repair.run", json!({ "dry_run": true })));
    let events_resp = router.call(JsonRpcRequest::new(6, "events.tail", json!({ "limit": 10 })));
    let clamav_resp = router.call(JsonRpcRequest::new(7, "clamav.status", Value::Null));
    let ebpf_resp = router.call(JsonRpcRequest::new(8, "ebpf.policy", Value::Null));
    let tsdb_resp = router.call(JsonRpcRequest::new(9, "tsdb.query", json!({ "window": "15m" })));

    let all_ok = panel_resp.is_ok()
        && sysctl_resp.is_ok()
        && lvetop_resp.is_ok()
        && dbtop_resp.is_ok()
        && repair_resp.is_ok()
        && events_resp.is_ok()
        && clamav_resp.is_ok()
        && ebpf_resp.is_ok()
        && tsdb_resp.is_ok();

    Ok(json!({
        "service": "zmax-isolatord",
        "mode": "once",
        "os": std::env::consts::OS,
        "socket_path": opts.socket,
        "sample_interval_secs": opts.sample_interval_secs,
        "all_checks_ok": all_ok,
        "checks": {
            "panel_detect": panel_resp.result,
            "sysctl_audit": sysctl_resp.result,
            "lvetop_sample": lvetop_resp.result,
            "db_top": dbtop_resp.result,
            "repair_plan": repair_resp.result,
            "events_tail": events_resp.result,
            "clamav_status": clamav_resp.result,
            "ebpf_status": ebpf_resp.result,
            "tsdb_query": tsdb_resp.result
        }
    }))
}

fn print_usage() {
    println!(
        "Kullanım: zmax-isolatord [--check] [--once] [--socket <yol>] [--sample-interval <sn>] [--help]\n\
         \n\
         Seçenekler:\n\
         \t--check                 Yapılandırma, ClamAV, 28 RPC metodu, eBPF/cgroups ve soket kontrolünü JSON basar\n\
         \t--once                  InMemoryRpcRouter ile tek seferlik tam doğrulama döngüsü çalıştırır ve çıkar\n\
         \t--socket <yol>          Dinlenecek Unix soket yolu (varsayılan: {}, 0660 root:{})\n\
         \t--sample-interval <sn>  Periyodik lvetop/TSDB örnekleme aralığı (varsayılan: {} sn)\n\
         \t-h, --help              Bu yardım iletisini gösterir",
        DEFAULT_SOCKET_PATH, DEFAULT_SOCKET_GROUP, DEFAULT_SAMPLE_INTERVAL_SECS
    );
}

#[tokio::main]
async fn main() {
    let _ = tracing_subscriber::fmt().with_target(false).try_init();

    let opts = match parse_args(std::env::args()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", json!({ "ok": false, "error": e }));
            std::process::exit(2);
        }
    };

    if opts.help {
        print_usage();
        return;
    }

    if opts.check {
        match run_check_mode(&opts) {
            Ok(report) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| report.to_string())
                );
                let failed = report
                    .get("repair_plan")
                    .and_then(|r| r.get("failed_count"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if failed > 0 {
                    std::process::exit(1);
                }
                return;
            }
            Err(e) => {
                eprintln!("{}", json!({ "ok": false, "error": e }));
                std::process::exit(1);
            }
        }
    }

    if opts.once {
        match run_once_mode(&opts) {
            Ok(summary) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).unwrap_or_else(|_| summary.to_string())
                );
                let ok = summary
                    .get("all_checks_ok")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !ok {
                    std::process::exit(1);
                }
                return;
            }
            Err(e) => {
                eprintln!("{}", json!({ "ok": false, "error": e }));
                std::process::exit(1);
            }
        }
    }

    let dispatcher = build_dispatcher(&opts.socket, true);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let sampler_handle = spawn_sampling_loop(
        Arc::clone(&dispatcher),
        opts.sample_interval_secs,
        rx.clone(),
    );

    #[cfg(unix)]
    {
        use zmax_isolation::ipc::UnixSocketServer;
        let server = UnixSocketServer::new(&opts.socket, Arc::clone(&dispatcher));

        tracing::info!(
            socket = %opts.socket.display(),
            sample_interval_secs = opts.sample_interval_secs,
            "zmax-isolatord Unix soket sunucusu başlatılıyor"
        );

        let ctrl_tx = tx.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = ctrl_tx.send(true);
        });

        if let Err(e) = server.serve(rx).await {
            tracing::error!(error = %e, "zmax-isolatord soket sunucusu hatası");
            let _ = tx.send(true);
            let _ = sampler_handle.await;
            std::process::exit(1);
        }
    }

    #[cfg(not(unix))]
    {
        let router = InMemoryRpcRouter::new(Arc::clone(&dispatcher));
        let check = router.call_method("panel.detect", Value::Null);
        tracing::info!(
            socket = %opts.socket.display(),
            sample_interval_secs = opts.sample_interval_secs,
            in_memory_ok = check.is_ok(),
            "zmax-isolatord Windows dry-run modunda çalışıyor (kapatmak için Ctrl-C)"
        );
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(true);
    }

    let _ = sampler_handle.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_arg_parsing() {
        let opts = parse_args([
            "zmax-isolatord",
            "--check",
            "--once",
            "--socket",
            "/tmp/custom.sock",
            "--sample-interval",
            "30",
        ])
        .unwrap();
        assert!(opts.check);
        assert!(opts.once);
        assert_eq!(opts.socket, PathBuf::from("/tmp/custom.sock"));
        assert_eq!(opts.sample_interval_secs, 30);

        let eq_opts =
            parse_args(["zmax-isolatord", "--socket=/tmp/eq.sock", "--sample-interval=10"])
                .unwrap();
        assert_eq!(eq_opts.socket, PathBuf::from("/tmp/eq.sock"));
        assert_eq!(eq_opts.sample_interval_secs, 10);

        assert!(parse_args(["zmax-isolatord", "--unknown"]).is_err());
        assert!(parse_args(["zmax-isolatord", "--socket"]).is_err());
        assert!(parse_args(["zmax-isolatord", "--sample-interval", "0"]).is_err());
    }

    #[test]
    fn test_check_and_once_modes_succeed() {
        let opts = DaemonCliOptions {
            check: true,
            once: true,
            help: false,
            socket: std::env::temp_dir().join("zmax_isolatord_test.sock"),
            sample_interval_secs: 15,
        };

        let check_val = run_check_mode(&opts).expect("--check başarılı olmalı");
        assert_eq!(check_val["service"], "zmax-isolatord");
        assert_eq!(check_val["mode"], "check");
        assert_eq!(check_val["supported_methods_count"], 28);
        assert_eq!(check_val["default_socket_path"], "/run/zmax/isolator.sock");
        assert_eq!(check_val["socket_permissions"]["mode_octal"], "0660");
        assert_eq!(check_val["socket_permissions"]["owner"], "root");
        assert_eq!(check_val["socket_permissions"]["group"], "zmaxadm");
        assert_eq!(check_val["clamav_status"]["ready"], true);
        assert!(check_val["ebpf_capabilities"].is_object());
        assert!(check_val["cgroups_summary"]["enforced_controllers"].is_array());
        assert!(check_val["repair_plan"]["total_checks"].as_u64().unwrap() >= 5);

        let once_val = run_once_mode(&opts).expect("--once başarılı olmalı");
        assert_eq!(once_val["all_checks_ok"], true);
        assert!(once_val["checks"]["panel_detect"].is_object());
        assert!(once_val["checks"]["clamav_status"].is_object());
        assert!(once_val["checks"]["ebpf_status"].is_object());
        assert!(once_val["checks"]["tsdb_query"].is_object());
    }

    #[tokio::test]
    async fn test_periodic_lvetop_tsdb_sampling_loop() {
        let dispatcher = build_dispatcher(&std::env::temp_dir().join("zmax_sampler_test.sock"), false);
        let router = InMemoryRpcRouter::new(Arc::clone(&dispatcher));

        router
            .call_method(
                "tenant.apply",
                json!({
                    "panel_type": "plesk",
                    "tenant_id": "sub_sampler",
                    "tenant_user": "web_sampler",
                    "limits": { "profile": "standard", "entry_processes": 25 }
                }),
            )
            .unwrap();

        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = spawn_sampling_loop(Arc::clone(&dispatcher), 1, rx);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = tx.send(true);
        handle.await.unwrap();

        let tsdb_res = router
            .call_method(
                "tsdb.query",
                json!({ "tenant": "sub_sampler", "window": "15m" }),
            )
            .unwrap();
        assert!(tsdb_res["result"]["sample_count"].as_u64().unwrap() >= 2);
    }
}
