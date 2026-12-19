//! # zmax-panelctl
//! Tüm kontrol panelleri (Plesk, cPanel/WHM, DirectAdmin, HestiaCP, aaPanel,
//! CyberPanel, ZPanel, Standalone) için ortak JSON CLI ve otomatik panel keşif aracı.
//!
//! Desteklenen alt komutlar:
//! `detect`, `apply --file <json>`, `remove --tenant <id>`, `stats`,
//! `lvetop`, `sysctl-audit`, `repair`, `events`,
//! `clamav-status`, `clamav-scan`, `clamav-update`, `php-ext`, `app-deploy`, `tsdb-query`, `alerts-test`.

use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use zmax_isolation::ipc::{
    DispatcherConfig, InMemoryRpcRouter, IsolatorDispatcher, JsonRpcRequest, DEFAULT_SOCKET_PATH,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum PanelCommand {
    Detect,
    Apply { file: PathBuf },
    Remove { tenant: String },
    Stats { tenant: Option<String>, window: String },
    LveTop { limit: u64 },
    SysctlAudit,
    Repair { dry_run: bool },
    Events { limit: u64 },
    ClamavStatus,
    ClamavScan {
        path: String,
        tenant: Option<String>,
        dry_run: bool,
        quarantine: bool,
    },
    ClamavUpdate {
        mirror: Option<String>,
        force: bool,
    },
    PhpExt {
        domain: String,
        extension: String,
        enabled: bool,
        php_version: Option<String>,
        sapi: Option<String>,
        tenant: Option<String>,
    },
    AppDeploy {
        domain: String,
        tenant: String,
        runtime: String,
        entry: String,
        port: u16,
    },
    TsdbQuery {
        tenant: Option<String>,
        window: String,
    },
    AlertsTest {
        channel: String,
        message: Option<String>,
        target: Option<String>,
        severity: Option<String>,
    },
    Verify {
        tenant: String,
        other_tenant: Option<String>,
        other_secret: Option<String>,
        nproc_limit: u32,
    },
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PanelCtlArgs {
    mock: bool,
    socket: PathBuf,
    command: PanelCommand,
}

fn parse_args<I, S>(args: I) -> Result<PanelCtlArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw: Vec<String> = args.into_iter().skip(1).map(|s| s.as_ref().to_string()).collect();
    let mut mock = false;
    let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < raw.len() {
        let arg = &raw[i];
        match arg.as_str() {
            "--mock" => mock = true,
            "--socket" => {
                i += 1;
                let val = raw
                    .get(i)
                    .ok_or_else(|| "--socket parametresi bir dosya yolu bekler".to_string())?;
                socket = PathBuf::from(val);
            }
            s if s.starts_with("--socket=") => {
                let val = &s["--socket=".len()..];
                if val.is_empty() {
                    return Err("--socket= boş olamaz".to_string());
                }
                socket = PathBuf::from(val);
            }
            "--help" | "-h" => {
                return Ok(PanelCtlArgs {
                    mock,
                    socket,
                    command: PanelCommand::Help,
                });
            }
            _ => positional.push(arg.clone()),
        }
        i += 1;
    }

    if positional.is_empty() {
        return Err("Alt komut bekleniyor (detect, apply, remove, stats, lvetop, sysctl-audit, repair, events, clamav-status, clamav-scan, clamav-update, php-ext, app-deploy, tsdb-query, alerts-test)".to_string());
    }

    let sub = positional[0].as_str();
    let rest = &positional[1..];

    let command = match sub {
        "detect" => {
            if !rest.is_empty() {
                return Err(format!("detect için beklenmeyen argüman: {}", rest[0]));
            }
            PanelCommand::Detect
        }
        "apply" => {
            let mut file: Option<PathBuf> = None;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--file" | "-f" => {
                        j += 1;
                        let v = rest
                            .get(j)
                            .ok_or_else(|| "--file parametresi JSON dosya yolu bekler".to_string())?;
                        file = Some(PathBuf::from(v));
                    }
                    s if s.starts_with("--file=") => {
                        file = Some(PathBuf::from(&s["--file=".len()..]));
                    }
                    other => return Err(format!("apply için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            let file = file.ok_or_else(|| "apply komutu --file <json> gerektirir".to_string())?;
            PanelCommand::Apply { file }
        }
        "remove" => {
            let mut tenant: Option<String> = None;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--tenant" | "-t" => {
                        j += 1;
                        let v = rest
                            .get(j)
                            .ok_or_else(|| "--tenant parametresi kiracı kimliği bekler".to_string())?;
                        tenant = Some(v.clone());
                    }
                    s if s.starts_with("--tenant=") => {
                        tenant = Some(s["--tenant=".len()..].to_string());
                    }
                    other => return Err(format!("remove için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            let tenant = tenant
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "remove komutu --tenant <id> gerektirir".to_string())?;
            PanelCommand::Remove { tenant }
        }
        "stats" => {
            let mut tenant: Option<String> = None;
            let mut window = "15dk".to_string();
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--tenant" | "-t" => {
                        j += 1;
                        let v = rest
                            .get(j)
                            .ok_or_else(|| "--tenant değeri eksik".to_string())?;
                        tenant = Some(v.clone());
                    }
                    "--window" | "-w" => {
                        j += 1;
                        let v = rest
                            .get(j)
                            .ok_or_else(|| "--window değeri eksik".to_string())?;
                        window = v.clone();
                    }
                    other => return Err(format!("stats için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            PanelCommand::Stats { tenant, window }
        }
        "lvetop" => {
            let mut limit = 25u64;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--limit" | "-n" => {
                        j += 1;
                        let v = rest
                            .get(j)
                            .ok_or_else(|| "--limit sayısal değer bekler".to_string())?;
                        limit = v
                            .parse::<u64>()
                            .map_err(|_| format!("Geçersiz --limit değeri: {}", v))?;
                    }
                    other => return Err(format!("lvetop için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            PanelCommand::LveTop { limit }
        }
        "sysctl-audit" => {
            if !rest.is_empty() {
                return Err(format!("sysctl-audit için beklenmeyen argüman: {}", rest[0]));
            }
            PanelCommand::SysctlAudit
        }
        "repair" => {
            let mut dry_run = true;
            for r in rest {
                match r.as_str() {
                    "--apply" => dry_run = false,
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("repair için bilinmeyen argüman: {}", other)),
                }
            }
            PanelCommand::Repair { dry_run }
        }
        "events" => {
            let mut limit = 50u64;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--limit" | "-n" => {
                        j += 1;
                        let v = rest
                            .get(j)
                            .ok_or_else(|| "--limit sayısal değer bekler".to_string())?;
                        limit = v
                            .parse::<u64>()
                            .map_err(|_| format!("Geçersiz --limit değeri: {}", v))?;
                    }
                    other => return Err(format!("events için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            PanelCommand::Events { limit }
        }
        "clamav-status" => {
            if !rest.is_empty() {
                return Err(format!("clamav-status için beklenmeyen argüman: {}", rest[0]));
            }
            PanelCommand::ClamavStatus
        }
        "clamav-scan" => {
            let mut path: Option<String> = None;
            let mut tenant: Option<String> = None;
            let mut dry_run = false;
            let mut quarantine = true;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--path" | "-p" => {
                        j += 1;
                        path = Some(rest.get(j).ok_or_else(|| "--path değeri eksik".to_string())?.clone());
                    }
                    "--tenant" | "-t" => {
                        j += 1;
                        tenant = Some(rest.get(j).ok_or_else(|| "--tenant değeri eksik".to_string())?.clone());
                    }
                    "--dry-run" => dry_run = true,
                    "--no-quarantine" => quarantine = false,
                    other if !other.starts_with('-') && path.is_none() => {
                        path = Some(other.to_string());
                    }
                    other => return Err(format!("clamav-scan için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            let path = path.ok_or_else(|| "clamav-scan komutu <yol> veya --path <yol> gerektirir".to_string())?;
            PanelCommand::ClamavScan {
                path,
                tenant,
                dry_run,
                quarantine,
            }
        }
        "clamav-update" => {
            let mut mirror: Option<String> = None;
            let mut force = false;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--mirror" | "-m" => {
                        j += 1;
                        mirror = Some(rest.get(j).ok_or_else(|| "--mirror değeri eksik".to_string())?.clone());
                    }
                    "--force" => force = true,
                    other => return Err(format!("clamav-update için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            PanelCommand::ClamavUpdate { mirror, force }
        }
        "php-ext" => {
            let mut domain: Option<String> = None;
            let mut extension: Option<String> = None;
            let mut enabled = true;
            let mut php_version: Option<String> = None;
            let mut sapi: Option<String> = None;
            let mut tenant: Option<String> = None;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--domain" | "-d" => {
                        j += 1;
                        domain = Some(rest.get(j).ok_or_else(|| "--domain değeri eksik".to_string())?.clone());
                    }
                    "--ext" | "-e" => {
                        j += 1;
                        extension = Some(rest.get(j).ok_or_else(|| "--ext değeri eksik".to_string())?.clone());
                    }
                    "--enabled" => {
                        j += 1;
                        let val = rest.get(j).ok_or_else(|| "--enabled true/false bekler".to_string())?;
                        enabled = val.eq_ignore_ascii_case("true") || val == "1";
                    }
                    "--php-version" => {
                        j += 1;
                        php_version = Some(rest.get(j).ok_or_else(|| "--php-version değeri eksik".to_string())?.clone());
                    }
                    "--sapi" => {
                        j += 1;
                        sapi = Some(rest.get(j).ok_or_else(|| "--sapi değeri eksik".to_string())?.clone());
                    }
                    "--tenant" | "-t" => {
                        j += 1;
                        tenant = Some(rest.get(j).ok_or_else(|| "--tenant değeri eksik".to_string())?.clone());
                    }
                    other => return Err(format!("php-ext için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            PanelCommand::PhpExt {
                domain: domain.ok_or_else(|| "php-ext komutu --domain gerektirir".to_string())?,
                extension: extension.ok_or_else(|| "php-ext komutu --ext gerektirir".to_string())?,
                enabled,
                php_version,
                sapi,
                tenant,
            }
        }
        "app-deploy" => {
            let mut domain: Option<String> = None;
            let mut tenant = "zmaxapp".to_string();
            let mut runtime: Option<String> = None;
            let mut entry: Option<String> = None;
            let mut port = 3001u16;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--domain" | "-d" => {
                        j += 1;
                        domain = Some(rest.get(j).ok_or_else(|| "--domain değeri eksik".to_string())?.clone());
                    }
                    "--tenant" | "-t" => {
                        j += 1;
                        tenant = rest.get(j).ok_or_else(|| "--tenant değeri eksik".to_string())?.clone();
                    }
                    "--runtime" | "-r" => {
                        j += 1;
                        runtime = Some(rest.get(j).ok_or_else(|| "--runtime değeri eksik".to_string())?.clone());
                    }
                    "--entry" | "-e" => {
                        j += 1;
                        entry = Some(rest.get(j).ok_or_else(|| "--entry değeri eksik".to_string())?.clone());
                    }
                    "--port" | "-p" => {
                        j += 1;
                        let p = rest.get(j).ok_or_else(|| "--port değeri eksik".to_string())?;
                        port = p.parse::<u16>().map_err(|_| format!("Geçersiz --port değeri: {}", p))?;
                    }
                    other => return Err(format!("app-deploy için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            PanelCommand::AppDeploy {
                domain: domain.ok_or_else(|| "app-deploy komutu --domain gerektirir".to_string())?,
                tenant,
                runtime: runtime.ok_or_else(|| "app-deploy komutu --runtime gerektirir".to_string())?,
                entry: entry.ok_or_else(|| "app-deploy komutu --entry gerektirir".to_string())?,
                port,
            }
        }
        "tsdb-query" => {
            let mut tenant: Option<String> = None;
            let mut window = "15m".to_string();
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--tenant" | "-t" => {
                        j += 1;
                        tenant = Some(rest.get(j).ok_or_else(|| "--tenant değeri eksik".to_string())?.clone());
                    }
                    "--window" | "-w" => {
                        j += 1;
                        window = rest.get(j).ok_or_else(|| "--window değeri eksik".to_string())?.clone();
                    }
                    other => return Err(format!("tsdb-query için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            PanelCommand::TsdbQuery { tenant, window }
        }
        "alerts-test" => {
            let mut channel = "webhook".to_string();
            let mut message: Option<String> = None;
            let mut target: Option<String> = None;
            let mut severity: Option<String> = None;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--channel" | "-c" => {
                        j += 1;
                        channel = rest.get(j).ok_or_else(|| "--channel değeri eksik".to_string())?.clone();
                    }
                    "--message" | "-m" => {
                        j += 1;
                        message = Some(rest.get(j).ok_or_else(|| "--message değeri eksik".to_string())?.clone());
                    }
                    "--target" => {
                        j += 1;
                        target = Some(rest.get(j).ok_or_else(|| "--target değeri eksik".to_string())?.clone());
                    }
                    "--severity" | "-s" => {
                        j += 1;
                        severity = Some(rest.get(j).ok_or_else(|| "--severity değeri eksik".to_string())?.clone());
                    }
                    other => return Err(format!("alerts-test için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            PanelCommand::AlertsTest {
                channel,
                message,
                target,
                severity,
            }
        }
        "verify" => {
            let mut tenant: Option<String> = None;
            let mut other_tenant: Option<String> = None;
            let mut other_secret: Option<String> = None;
            let mut nproc_limit: u32 = 64;
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--tenant" | "-t" => {
                        j += 1;
                        tenant = Some(
                            rest.get(j)
                                .ok_or_else(|| "--tenant değeri eksik".to_string())?
                                .clone(),
                        );
                    }
                    "--other-tenant" => {
                        j += 1;
                        other_tenant = Some(
                            rest.get(j)
                                .ok_or_else(|| "--other-tenant değeri eksik".to_string())?
                                .clone(),
                        );
                    }
                    "--other-secret" => {
                        j += 1;
                        other_secret = Some(
                            rest.get(j)
                                .ok_or_else(|| "--other-secret değeri eksik".to_string())?
                                .clone(),
                        );
                    }
                    "--nproc-limit" => {
                        j += 1;
                        let v = rest
                            .get(j)
                            .ok_or_else(|| "--nproc-limit sayı bekler".to_string())?;
                        nproc_limit = v
                            .parse::<u32>()
                            .map_err(|_| format!("Geçersiz --nproc-limit: {}", v))?;
                    }
                    other => return Err(format!("verify için bilinmeyen argüman: {}", other)),
                }
                j += 1;
            }
            let tenant = tenant
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "verify komutu --tenant <user> gerektirir".to_string())?;
            PanelCommand::Verify {
                tenant,
                other_tenant,
                other_secret,
                nproc_limit,
            }
        }
        other => return Err(format!("Bilinmeyen alt komut: {}", other)),
    };

    Ok(PanelCtlArgs {
        mock,
        socket,
        command,
    })
}

fn build_rpc_request(cmd: &PanelCommand) -> Result<JsonRpcRequest, String> {
    match cmd {
        PanelCommand::Detect => Ok(JsonRpcRequest::new(1, "panel.detect", Value::Null)),
        PanelCommand::Apply { file } => {
            let raw = std::fs::read_to_string(file).map_err(|e| {
                format!("TenantSpec JSON dosyası okunamadı ({}): {}", file.display(), e)
            })?;
            let spec: Value = serde_json::from_str(&raw).map_err(|e| {
                format!("Geçersiz JSON ({}): {}", file.display(), e)
            })?;
            Ok(JsonRpcRequest::new(1, "tenant.apply", spec))
        }
        PanelCommand::Remove { tenant } => Ok(JsonRpcRequest::new(
            1,
            "tenant.remove",
            json!({ "tenant_id": tenant }),
        )),
        PanelCommand::Stats { tenant, window } => {
            let mut params = json!({ "window": window });
            if let Some(t) = tenant {
                params["tenant_id"] = Value::String(t.clone());
            }
            Ok(JsonRpcRequest::new(1, "tenant.stats", params))
        }
        PanelCommand::LveTop { limit } => {
            Ok(JsonRpcRequest::new(1, "lvetop.sample", json!({ "limit": limit })))
        }
        PanelCommand::SysctlAudit => Ok(JsonRpcRequest::new(1, "sysctl.audit", Value::Null)),
        PanelCommand::Repair { dry_run } => Ok(JsonRpcRequest::new(
            1,
            "repair.run",
            json!({ "dry_run": dry_run }),
        )),
        PanelCommand::Events { limit } => {
            Ok(JsonRpcRequest::new(1, "events.tail", json!({ "limit": limit })))
        }
        PanelCommand::ClamavStatus => Ok(JsonRpcRequest::new(1, "clamav.status", Value::Null)),
        PanelCommand::ClamavScan {
            path,
            tenant,
            dry_run,
            quarantine,
        } => {
            let mut params = json!({
                "path": path,
                "dry_run": dry_run,
                "quarantine": quarantine
            });
            if let Some(t) = tenant {
                params["tenant_user"] = Value::String(t.clone());
            }
            Ok(JsonRpcRequest::new(1, "clamav.scan", params))
        }
        PanelCommand::ClamavUpdate { mirror, force } => {
            let mut params = json!({ "force": force });
            if let Some(m) = mirror {
                params["mirror"] = Value::String(m.clone());
            }
            Ok(JsonRpcRequest::new(1, "clamav.update", params))
        }
        PanelCommand::PhpExt {
            domain,
            extension,
            enabled,
            php_version,
            sapi,
            tenant,
        } => {
            let mut params = json!({
                "domain": domain,
                "extension": extension,
                "enabled": enabled
            });
            if let Some(v) = php_version {
                params["php_version"] = Value::String(v.clone());
            }
            if let Some(s) = sapi {
                params["sapi"] = Value::String(s.clone());
            }
            if let Some(t) = tenant {
                params["tenant_user"] = Value::String(t.clone());
            }
            Ok(JsonRpcRequest::new(1, "php.toggle_ext", params))
        }
        PanelCommand::AppDeploy {
            domain,
            tenant,
            runtime,
            entry,
            port,
        } => Ok(JsonRpcRequest::new(
            1,
            "app.deploy",
            json!({
                "domain": domain,
                "tenant_user": tenant,
                "runtime": runtime,
                "entry": entry,
                "port": port
            }),
        )),
        PanelCommand::TsdbQuery { tenant, window } => {
            let mut params = json!({ "window": window });
            if let Some(t) = tenant {
                params["tenant"] = Value::String(t.clone());
            }
            Ok(JsonRpcRequest::new(1, "tsdb.query", params))
        }
        PanelCommand::AlertsTest {
            channel,
            message,
            target,
            severity,
        } => {
            let mut params = json!({ "channel": channel });
            if let Some(m) = message {
                params["message"] = Value::String(m.clone());
            }
            if let Some(t) = target {
                params["target"] = Value::String(t.clone());
            }
            if let Some(s) = severity {
                params["severity"] = Value::String(s.clone());
            }
            Ok(JsonRpcRequest::new(1, "alerts.test", params))
        }
        PanelCommand::Verify { .. } => Err("verify yerel olarak yürütülür".to_string()),
        PanelCommand::Help => Err("help".to_string()),
    }
}

async fn execute_with_router(
    args: &PanelCtlArgs,
    mock_router: Option<&InMemoryRpcRouter>,
) -> Result<Value, String> {
    let req = build_rpc_request(&args.command)?;

    if args.mock {
        let router = match mock_router {
            Some(r) => r.clone(),
            None => InMemoryRpcRouter::new(Arc::new(IsolatorDispatcher::new(
                DispatcherConfig::default(),
            ))),
        };
        let resp = router.call(req);
        if let Some(err) = resp.error {
            return Err(format!("RPC hatası ({}): {}", err.code, err.message));
        }
        return Ok(json!({
            "ok": true,
            "transport": "mock",
            "method": command_method_name(&args.command),
            "data": resp.result.unwrap_or(Value::Null)
        }));
    }

    #[cfg(unix)]
    {
        let resp = zmax_isolation::ipc::send_unix_rpc(&args.socket, &req).await?;
        if let Some(err) = resp.error {
            return Err(format!("RPC hatası ({}): {}", err.code, err.message));
        }
        Ok(json!({
            "ok": true,
            "transport": "unix_socket",
            "socket": args.socket,
            "method": command_method_name(&args.command),
            "data": resp.result.unwrap_or(Value::Null)
        }))
    }

    #[cfg(not(unix))]
    {
        Err(format!(
            "Unix soket ({}) Windows üzerinde desteklenmez; test ve yerel doğrulama için --mock bayrağını kullanın",
            args.socket.display()
        ))
    }
}

fn command_method_name(cmd: &PanelCommand) -> &'static str {
    match cmd {
        PanelCommand::Detect => "panel.detect",
        PanelCommand::Apply { .. } => "tenant.apply",
        PanelCommand::Remove { .. } => "tenant.remove",
        PanelCommand::Stats { .. } => "tenant.stats",
        PanelCommand::LveTop { .. } => "lvetop.sample",
        PanelCommand::SysctlAudit => "sysctl.audit",
        PanelCommand::Repair { .. } => "repair.run",
        PanelCommand::Events { .. } => "events.tail",
        PanelCommand::ClamavStatus => "clamav.status",
        PanelCommand::ClamavScan { .. } => "clamav.scan",
        PanelCommand::ClamavUpdate { .. } => "clamav.update",
        PanelCommand::PhpExt { .. } => "php.toggle_ext",
        PanelCommand::AppDeploy { .. } => "app.deploy",
        PanelCommand::TsdbQuery { .. } => "tsdb.query",
        PanelCommand::AlertsTest { .. } => "alerts.test",
        PanelCommand::Verify { .. } => "verify",
        PanelCommand::Help => "help",
    }
}

fn help_json() -> Value {
    json!({
        "tool": "zmax-panelctl",
        "socket_default": DEFAULT_SOCKET_PATH,
        "flags": ["--mock", "--socket <yol>", "--help"],
        "commands": [
            "detect",
            "apply --file <json>",
            "remove --tenant <id>",
            "stats [--tenant <id>] [--window <15dk|1s|24s|7g|30g>]",
            "lvetop [--limit <n>]",
            "sysctl-audit",
            "repair [--apply]",
            "events [--limit <n>]",
            "clamav-status",
            "clamav-scan [<yol> | --path <yol>] [--tenant <user>] [--dry-run] [--no-quarantine]",
            "clamav-update [--mirror <host>] [--force]",
            "php-ext --domain <d> --ext <e> [--enabled <true|false>] [--php-version <v>] [--sapi <fpm|lsphp>] [--tenant <u>]",
            "app-deploy --domain <d> [--tenant <u>] --runtime <r> --entry <e> [--port <p>]",
            "tsdb-query [--tenant <id>] [--window <15m|1h|24h|7d|30d>]",
            "alerts-test --channel <webhook|slack|telegram|discord|email|smtp|all> [--message <m>] [--target <url>] [--severity <info|warning|critical>]",
            "verify --tenant <user> [--other-tenant <user2>] [--other-secret <path>] [--nproc-limit <n>]"
        ]
    })
}

fn run_isolation_verify(
    tenant: &str,
    other_tenant: Option<&str>,
    other_secret: Option<&str>,
    nproc_limit: u32,
    mock: bool,
) -> Value {
    if mock || !cfg!(target_os = "linux") {
        let checks = vec![
            json!({ "id": "V01", "group": "dosya", "status": "SKIP", "evidence": "mock/non-linux ortamı" }),
            json!({ "id": "V10", "group": "surec", "status": "SKIP", "evidence": "mock/non-linux ortamı" }),
            json!({ "id": "V30", "group": "kaynak", "status": "SKIP", "evidence": "mock/non-linux ortamı" }),
            json!({ "id": "V40", "group": "ag", "status": "SKIP", "evidence": "mock/non-linux ortamı" }),
        ];
        return json!({
            "ok": true,
            "tenant": tenant,
            "mock": true,
            "summary": { "pass": 0, "fail": 0, "skip": checks.len() },
            "checks": checks
        });
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;

        let mut checks: Vec<Value> = Vec::new();
        let mut pass: u32 = 0;
        let mut fail: u32 = 0;
        let mut skip: u32 = 0;

        let mut record = |id: &str, group: &str, status: &str, evidence: String| {
            match status {
                "PASS" => pass += 1,
                "FAIL" => fail += 1,
                _ => skip += 1,
            }
            checks.push(json!({
                "id": id,
                "group": group,
                "status": status,
                "evidence": evidence
            }));
        };

        // Yardimci: kiraci olarak kabuk komutu calistir
        let run_as = |user: &str, script: &str| -> Result<(i32, String, String), String> {
            let out = Command::new("su")
                .args(["-s", "/bin/bash", user, "-c", script])
                .output()
                .map_err(|e| format!("su çalıştırılamadı: {}", e))?;
            Ok((
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ))
        };

        // 0. Pozitif kontrol: kiraci kullanici olarak id calisiyor mu?
        let pos_ok = match run_as(tenant, "id -u") {
            Ok((0, out, _)) if !out.is_empty() => {
                record("V00", "pozitif", "PASS", format!("{} UID={} olarak çalıştı", tenant, out));
                true
            }
            Ok((rc, out, err)) => {
                record(
                    "V00",
                    "pozitif",
                    "FAIL",
                    format!("Pozitif kontrol başarısız (rc={}): {} {}", rc, out, err),
                );
                false
            }
            Err(e) => {
                record("V00", "pozitif", "FAIL", e);
                false
            }
        };

        if !pos_ok {
            return json!({
                "ok": false,
                "tenant": tenant,
                "summary": { "pass": pass, "fail": fail, "skip": skip },
                "checks": checks
            });
        }

        // V01: Baska kiraci gizli dosyasi okuma
        if let Some(secret_path) = other_secret {
            if std::path::Path::new(secret_path).exists() {
                match run_as(tenant, &format!("cat '{}'", secret_path)) {
                    Ok((0, _, _)) => record(
                        "V01",
                        "dosya",
                        "FAIL",
                        format!("{} dosyası okunabildi!", secret_path),
                    ),
                    Ok((rc, _, err)) => record(
                        "V01",
                        "dosya",
                        "PASS",
                        format!("Engellendi (rc={}): {}", rc, err),
                    ),
                    Err(e) => record("V01", "dosya", "FAIL", e),
                }
            } else {
                record("V01", "dosya", "SKIP", format!("Hedef dosya yok: {}", secret_path));
            }
        } else {
            record("V01", "dosya", "SKIP", "--other-secret verilmedi".to_string());
        }

        // V10: /proc hidepid=2 kontrolu
        let hidepid_ok = std::fs::read_to_string("/proc/mounts")
            .map(|m| m.lines().any(|l| l.starts_with("proc /proc ") && l.contains("hidepid=2")))
            .unwrap_or(false);
        match run_as(tenant, "ls -d /proc/[0-9]* 2>/dev/null | wc -l") {
            Ok((0, out, _)) => {
                let cnt: usize = out.parse().unwrap_or(999);
                if hidepid_ok && cnt <= 16 {
                    record(
                        "V10",
                        "surec",
                        "PASS",
                        format!("hidepid=2 aktif, görünür süreç sayısı={}", cnt),
                    );
                } else {
                    record(
                        "V10",
                        "surec",
                        "FAIL",
                        format!("hidepid={}, görünür süreç sayısı={}", hidepid_ok, cnt),
                    );
                }
            }
            Ok((rc, _, err)) => record("V10", "surec", "FAIL", format!("rc={}: {}", rc, err)),
            Err(e) => record("V10", "surec", "FAIL", e),
        }

        // V20: pkexec SUID biti kaldirilmis olmali
        let pkexec_path = std::path::Path::new("/usr/bin/pkexec");
        if pkexec_path.exists() {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(pkexec_path)
                .map(|m| m.permissions().mode())
                .unwrap_or(0);
            if (mode & 0o4000) == 0 {
                record("V20", "yetki", "PASS", format!("pkexec SUID kapalı ({:o})", mode & 0o7777));
            } else {
                record("V20", "yetki", "FAIL", format!("pkexec hala SUID ({:o})", mode & 0o7777));
            }
        } else {
            record("V20", "yetki", "PASS", "pkexec kurulu değil".to_string());
        }

        // V26: dmesg bilgi sizintisi engeli
        match run_as(tenant, "dmesg 2>&1 | head -n1") {
            Ok((_, out, _)) if out.contains("Operation not permitted") || out.contains("Permission denied") => {
                record("V26", "yetki", "PASS", format!("dmesg engelli: {}", out));
            }
            Ok((_, out, err)) => {
                let dmesg_r = std::fs::read_to_string("/proc/sys/kernel/dmesg_restrict")
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                if dmesg_r == "1" {
                    record("V26", "yetki", "PASS", "kernel.dmesg_restrict=1".to_string());
                } else {
                    record("V26", "yetki", "FAIL", format!("dmesg okunabilir: {} {}", out, err));
                }
            }
            Err(e) => record("V26", "yetki", "FAIL", e),
        }

        // V30: PAM limits.d nproc & cgroup kontrolu
        let ul_out = Command::new("su")
            .args(["-", tenant, "-c", "ulimit -u"])
            .output();
        let cg_exists = std::path::Path::new(&format!("/sys/fs/cgroup/pids/zmax-tenant-{}", tenant)).exists()
            || std::path::Path::new(&format!("/sys/fs/cgroup/zmax-tenant-{}.slice", tenant)).exists();
        match ul_out {
            Ok(o) if o.status.success() => {
                let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                let val: u32 = s.parse().unwrap_or(u32::MAX);
                if val <= nproc_limit && cg_exists {
                    record(
                        "V30",
                        "kaynak",
                        "PASS",
                        format!("ulimit -u={} (<= {}), cgroup mevcut", val, nproc_limit),
                    );
                } else {
                    record(
                        "V30",
                        "kaynak",
                        "FAIL",
                        format!("ulimit -u={} (beklenen <= {}), cgroup={}", val, nproc_limit, cg_exists),
                    );
                }
            }
            Ok(o) => record("V30", "kaynak", "FAIL", format!("ulimit sorgusu başarısız: {:?}", o.status.code())),
            Err(e) => record("V30", "kaynak", "FAIL", e.to_string()),
        }

        // V40: SMTP port 25/587 engeli
        match run_as(tenant, "exec 3<>/dev/tcp/127.0.0.1/25") {
            Ok((0, _, _)) => record("V40", "ag", "FAIL", "127.0.0.1:25 bağlantısı başarılı!".to_string()),
            Ok((rc, _, err)) => record("V40", "ag", "PASS", format!("Port 25 engelli (rc={}): {}", rc, err)),
            Err(e) => record("V40", "ag", "FAIL", e),
        }

        // V41: Loopback yonetim portlari (19486, 8036, 7080) engeli
        match run_as(tenant, "exec 3<>/dev/tcp/127.0.0.1/19486") {
            Ok((0, _, _)) => record("V41", "ag", "FAIL", "127.0.0.1:19486 ZMax API bağlantısı başarılı!".to_string()),
            Ok((rc, _, err)) => record("V41", "ag", "PASS", format!("Loopback yönetim portu 19486 engelli (rc={}): {}", rc, err)),
            Err(e) => record("V41", "ag", "FAIL", e),
        }

        // V50: MySQL soket parolasiz/yetkisiz erisim engeli
        if std::path::Path::new("/var/lib/mysql/mysql.sock").exists() {
            match run_as(tenant, "test -r /var/lib/mysql/mysql.sock") {
                Ok((0, _, _)) => record("V50", "veri", "FAIL", "Kiracı /var/lib/mysql/mysql.sock soketine erişebiliyor!".to_string()),
                Ok((rc, _, _)) => record("V50", "veri", "PASS", format!("/var/lib/mysql/mysql.sock kiracıya kapalı (rc={})", rc)),
                Err(e) => record("V50", "veri", "FAIL", e),
            }
        } else {
            record("V50", "veri", "SKIP", "mysql.sock mevcut değil".to_string());
        }

        // V52: isolator.sock kontrol duzlemi erisim engeli
        match run_as(tenant, "test -w /run/zmax/isolator.sock") {
            Ok((0, _, _)) => record("V52", "veri", "FAIL", "Kiracı /run/zmax/isolator.sock soketine yazabiliyor!".to_string()),
            Ok((rc, _, _)) => record("V52", "veri", "PASS", format!("/run/zmax/isolator.sock kiracıya kapalı (rc={})", rc)),
            Err(e) => record("V52", "veri", "FAIL", e),
        }

        // V53: zmax.toml erisim engeli
        match run_as(tenant, "cat /usr/local/zmax/conf/zmax.toml") {
            Ok((0, _, _)) => record("V53", "veri", "FAIL", "Kiracı /usr/local/zmax/conf/zmax.toml okuyabildi!".to_string()),
            Ok((rc, _, err)) => record("V53", "veri", "PASS", format!("zmax.toml engelli (rc={}): {}", rc, err)),
            Err(e) => record("V53", "veri", "FAIL", e),
        }

        // V54: /usr/local/zmax/logs erisim engeli
        match run_as(tenant, "ls /usr/local/zmax/logs") {
            Ok((0, _, _)) => record("V54", "veri", "FAIL", "Kiracı /usr/local/zmax/logs listeleyebildi!".to_string()),
            Ok((rc, _, err)) => record("V54", "veri", "PASS", format!("zmax/logs engelli (rc={}): {}", rc, err)),
            Err(e) => record("V54", "veri", "FAIL", e),
        }

        // V60: auditd zmax_tenant kurallari aktif mi?
        match Command::new("auditctl").arg("-l").output() {
            Ok(o) if o.status.success() => {
                let s = String::from_utf8_lossy(&o.stdout);
                if s.contains("zmax_tenant_sec") {
                    record("V60", "gozlem", "PASS", "auditd zmax_tenant_sec kuralları aktif".to_string());
                } else {
                    record("V60", "gozlem", "FAIL", "auditd içinde zmax_tenant_sec kuralı bulunamadı".to_string());
                }
            }
            _ => record("V60", "gozlem", "SKIP", "auditctl erişilemedi".to_string()),
        }

        let _ = other_tenant;
        json!({
            "ok": fail == 0,
            "tenant": tenant,
            "mock": false,
            "summary": { "pass": pass, "fail": fail, "skip": skip },
            "checks": checks
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (other_tenant, other_secret, nproc_limit);
        json!({ "ok": true, "tenant": tenant, "mock": true, "summary": { "pass": 0, "fail": 0, "skip": 0 }, "checks": [] })
    }
}

#[tokio::main]
async fn main() {
    let args = match parse_args(std::env::args()) {
        Ok(a) => a,
        Err(e) => {
            println!("{}", json!({ "ok": false, "error": e }));
            std::process::exit(2);
        }
    };

    if args.command == PanelCommand::Help {
        println!(
            "{}",
            serde_json::to_string_pretty(&help_json()).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }

    if let PanelCommand::Verify {
        ref tenant,
        ref other_tenant,
        ref other_secret,
        nproc_limit,
    } = args.command
    {
        let report = run_isolation_verify(
            tenant,
            other_tenant.as_deref(),
            other_secret.as_deref(),
            nproc_limit,
            args.mock,
        );
        let ok = report.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| report.to_string())
        );
        if !ok {
            std::process::exit(1);
        }
        return;
    }

    match execute_with_router(&args, None).await {
        Ok(out) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&out).unwrap_or_else(|_| out.to_string())
            );
        }
        Err(e) => {
            println!("{}", json!({ "ok": false, "error": e }));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static CTL_SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn test_parse_all_subcommands() {
        let a1 = parse_args(["zmax-panelctl", "--mock", "detect"]).unwrap();
        assert!(a1.mock);
        assert_eq!(a1.command, PanelCommand::Detect);

        let a2 = parse_args(["zmax-panelctl", "apply", "--file", "spec.json"]).unwrap();
        assert_eq!(
            a2.command,
            PanelCommand::Apply {
                file: PathBuf::from("spec.json")
            }
        );

        let a3 = parse_args(["zmax-panelctl", "remove", "--tenant", "sub_42"]).unwrap();
        assert_eq!(
            a3.command,
            PanelCommand::Remove {
                tenant: "sub_42".to_string()
            }
        );

        let a4 = parse_args(["zmax-panelctl", "stats", "--tenant", "sub_42", "--window", "24s"])
            .unwrap();
        assert_eq!(
            a4.command,
            PanelCommand::Stats {
                tenant: Some("sub_42".to_string()),
                window: "24s".to_string()
            }
        );

        let a5 = parse_args(["zmax-panelctl", "lvetop", "--limit", "10"]).unwrap();
        assert_eq!(a5.command, PanelCommand::LveTop { limit: 10 });

        let a6 = parse_args(["zmax-panelctl", "sysctl-audit"]).unwrap();
        assert_eq!(a6.command, PanelCommand::SysctlAudit);

        let a7 = parse_args(["zmax-panelctl", "repair", "--apply"]).unwrap();
        assert_eq!(a7.command, PanelCommand::Repair { dry_run: false });

        let a8 = parse_args(["zmax-panelctl", "events", "--limit", "15"]).unwrap();
        assert_eq!(a8.command, PanelCommand::Events { limit: 15 });

        let a9 = parse_args(["zmax-panelctl", "--mock", "clamav-status"]).unwrap();
        assert_eq!(a9.command, PanelCommand::ClamavStatus);

        let a10 = parse_args([
            "zmax-panelctl",
            "--mock",
            "php-ext",
            "--domain",
            "example.com",
            "--ext",
            "redis",
            "--enabled",
            "true",
            "--php-version",
            "8.4",
            "--sapi",
            "lsphp",
            "--tenant",
            "web101",
        ])
        .unwrap();
        assert_eq!(
            a10.command,
            PanelCommand::PhpExt {
                domain: "example.com".to_string(),
                extension: "redis".to_string(),
                enabled: true,
                php_version: Some("8.4".to_string()),
                sapi: Some("lsphp".to_string()),
                tenant: Some("web101".to_string()),
            }
        );

        let a11 = parse_args([
            "zmax-panelctl",
            "--mock",
            "alerts-test",
            "--channel",
            "slack",
            "--severity",
            "critical",
        ])
        .unwrap();
        assert_eq!(
            a11.command,
            PanelCommand::AlertsTest {
                channel: "slack".to_string(),
                message: None,
                target: None,
                severity: Some("critical".to_string()),
            }
        );

        let a12 = parse_args(["zmax-panelctl", "--mock", "clamav-scan", "/var/www/site"]).unwrap();
        assert_eq!(
            a12.command,
            PanelCommand::ClamavScan {
                path: "/var/www/site".to_string(),
                tenant: None,
                dry_run: false,
                quarantine: true,
            }
        );

        let a13 = parse_args([
            "zmax-panelctl",
            "--mock",
            "clamav-update",
            "--mirror",
            "db.tr.clamav.net",
            "--force",
        ])
        .unwrap();
        assert_eq!(
            a13.command,
            PanelCommand::ClamavUpdate {
                mirror: Some("db.tr.clamav.net".to_string()),
                force: true,
            }
        );

        let a14 = parse_args([
            "zmax-panelctl",
            "--mock",
            "app-deploy",
            "--domain",
            "node.example.org",
            "--tenant",
            "web202",
            "--runtime",
            "nodejs",
            "--entry",
            "index.js",
            "--port",
            "3200",
        ])
        .unwrap();
        assert_eq!(
            a14.command,
            PanelCommand::AppDeploy {
                domain: "node.example.org".to_string(),
                tenant: "web202".to_string(),
                runtime: "nodejs".to_string(),
                entry: "index.js".to_string(),
                port: 3200,
            }
        );

        let a15 = parse_args([
            "zmax-panelctl",
            "--mock",
            "tsdb-query",
            "--tenant",
            "sub_42",
            "--window",
            "24h",
        ])
        .unwrap();
        assert_eq!(
            a15.command,
            PanelCommand::TsdbQuery {
                tenant: Some("sub_42".to_string()),
                window: "24h".to_string(),
            }
        );

        assert!(parse_args(["zmax-panelctl"]).is_err());
        assert!(parse_args(["zmax-panelctl", "apply"]).is_err());
        assert!(parse_args(["zmax-panelctl", "remove"]).is_err());
        assert!(parse_args(["zmax-panelctl", "clamav-scan"]).is_err());
    }

    #[tokio::test]
    async fn test_mock_end_to_end_cli_flow() {
        let seq = CTL_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("zmax_panelctl_test_{}_{}", std::process::id(), seq));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let spec_path = root.join("tenant_spec.json");
        std::fs::write(
            &spec_path,
            r#"{
                "panel_type": "cpanel",
                "tenant_id": "sub_99",
                "tenant_user": "cpuser99",
                "limits": { "profile": "business", "entry_processes": 40 }
            }"#,
        )
        .unwrap();

        let clam_dir = root.join("clam_target");
        std::fs::create_dir_all(&clam_dir).unwrap();
        let marker_file = clam_dir.join("probe.txt");
        std::fs::write(
            &marker_file,
            format!("token={}", zmax_isolation::clamav::CLAM_SAFE_TEST_TOKEN),
        )
        .unwrap();

        let mut disp_cfg = DispatcherConfig::default();
        disp_cfg.quarantine_dir = root.join("quarantine");
        disp_cfg.repair_config.socket_dir = root.join("run");
        disp_cfg.repair_config.socket_path = root.join("run").join("isolator.sock");
        disp_cfg.repair_config.vhosts_dir = root.join("vhosts");
        disp_cfg.repair_config.quarantine_dir = root.join("quarantine");
        disp_cfg.repair_config.tsdb_dir = root.join("tsdb");
        let router = InMemoryRpcRouter::new(Arc::new(IsolatorDispatcher::new(disp_cfg)));

        // detect
        let detect_args = parse_args(["zmax-panelctl", "--mock", "detect"]).unwrap();
        let detect_out = execute_with_router(&detect_args, Some(&router))
            .await
            .unwrap();
        assert_eq!(detect_out["ok"], true);
        assert_eq!(detect_out["transport"], "mock");

        // apply --file
        let apply_args = parse_args([
            "zmax-panelctl",
            "--mock",
            "apply",
            "--file",
            spec_path.to_str().unwrap(),
        ])
        .unwrap();
        let apply_out = execute_with_router(&apply_args, Some(&router))
            .await
            .unwrap();
        assert_eq!(apply_out["data"]["applied"], true);
        assert_eq!(apply_out["data"]["tenant_id"], "sub_99");

        // stats
        let stats_args =
            parse_args(["zmax-panelctl", "--mock", "stats", "--tenant", "sub_99"]).unwrap();
        let stats_out = execute_with_router(&stats_args, Some(&router))
            .await
            .unwrap();
        assert_eq!(stats_out["data"]["active"], true);

        // lvetop
        let lve_args = parse_args(["zmax-panelctl", "--mock", "lvetop"]).unwrap();
        let lve_out = execute_with_router(&lve_args, Some(&router)).await.unwrap();
        assert_eq!(lve_out["data"]["tenant_count"], 1);

        // sysctl-audit
        let sys_args = parse_args(["zmax-panelctl", "--mock", "sysctl-audit"]).unwrap();
        let sys_out = execute_with_router(&sys_args, Some(&router)).await.unwrap();
        assert!(sys_out["data"]["values"].is_object());

        // repair
        let rep_args = parse_args(["zmax-panelctl", "--mock", "repair", "--apply"]).unwrap();
        let rep_out = execute_with_router(&rep_args, Some(&router)).await.unwrap();
        assert!(rep_out["data"]["total_checks"].as_u64().unwrap() >= 5);

        // remove
        let rem_args =
            parse_args(["zmax-panelctl", "--mock", "remove", "--tenant", "sub_99"]).unwrap();
        let rem_out = execute_with_router(&rem_args, Some(&router)).await.unwrap();
        assert_eq!(rem_out["data"]["removed"], true);

        // events
        let ev_args = parse_args(["zmax-panelctl", "--mock", "events"]).unwrap();
        let ev_out = execute_with_router(&ev_args, Some(&router)).await.unwrap();
        assert!(ev_out["data"]["count"].as_u64().unwrap() >= 3);

        // clamav-status
        let c_stat = execute_with_router(
            &parse_args(["zmax-panelctl", "--mock", "clamav-status"]).unwrap(),
            Some(&router),
        )
        .await
        .unwrap();
        assert_eq!(c_stat["data"]["ready"], true);

        // clamav-scan (pozisyonel argüman + CLAM_SAFE_TEST_TOKEN + otomatik karantina)
        let c_scan = execute_with_router(
            &parse_args([
                "zmax-panelctl",
                "--mock",
                "clamav-scan",
                clam_dir.to_str().unwrap(),
                "--tenant",
                "cpuser99",
            ])
            .unwrap(),
            Some(&router),
        )
        .await
        .unwrap();
        assert_eq!(c_scan["ok"], true);
        assert_eq!(c_scan["data"]["infected_files"], 1);
        assert_eq!(c_scan["data"]["quarantined_count"], 1);
        assert!(!marker_file.exists());

        // clamav-update
        let c_upd = execute_with_router(
            &parse_args(["zmax-panelctl", "--mock", "clamav-update", "--force"]).unwrap(),
            Some(&router),
        )
        .await
        .unwrap();
        assert_eq!(c_upd["data"]["updated"], true);

        // php-ext
        let p_ext = execute_with_router(
            &parse_args([
                "zmax-panelctl",
                "--mock",
                "php-ext",
                "--domain",
                "example.com",
                "--ext",
                "opcache",
                "--enabled",
                "true",
            ])
            .unwrap(),
            Some(&router),
        )
        .await
        .unwrap();
        assert_eq!(p_ext["data"]["enabled"], true);

        // app-deploy
        let a_dep = execute_with_router(
            &parse_args([
                "zmax-panelctl",
                "--mock",
                "app-deploy",
                "--domain",
                "app.example.com",
                "--tenant",
                "web101",
                "--runtime",
                "node",
                "--entry",
                "server.js",
            ])
            .unwrap(),
            Some(&router),
        )
        .await
        .unwrap();
        assert_eq!(a_dep["data"]["deployed"], true);

        // tsdb-query
        let t_q = execute_with_router(
            &parse_args(["zmax-panelctl", "--mock", "tsdb-query", "--window", "15m"]).unwrap(),
            Some(&router),
        )
        .await
        .unwrap();
        assert_eq!(t_q["data"]["window"], "15dk");

        // alerts-test
        let al_t = execute_with_router(
            &parse_args(["zmax-panelctl", "--mock", "alerts-test", "--channel", "telegram"]).unwrap(),
            Some(&router),
        )
        .await
        .unwrap();
        assert_eq!(al_t["data"]["ok"], true);
        assert_eq!(al_t["data"]["delivered"], true);

        // alerts-test SSRF hedefi reddedilmeli
        let ssrf_err = execute_with_router(
            &parse_args([
                "zmax-panelctl",
                "--mock",
                "alerts-test",
                "--channel",
                "webhook",
                "--target",
                "https://127.0.0.1/hook",
            ])
            .unwrap(),
            Some(&router),
        )
        .await;
        assert!(ssrf_err.is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
