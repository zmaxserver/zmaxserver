//! # Çoklu Uygulama Seçici (Node.js / Python WSGI-ASGI / Ruby / Go / Statik)
//!
//! Kiracı bazlı ters vekil arkası uygulama birimlerinin (`systemd` izole servis birimi,
//! Unix socket veya `127.0.0.1` loopback port çakışma kontrolü, `.env` güvenli anahtar/değer
//! doğrulaması ve başlat/durdur/yeniden başlat yaşam döngüsü yönetimi) güvenli orkestrasyonunu sağlar.

use crate::tenant_spec::{contains_shell_metachar, validate_safe_abs_path, validate_safe_identifier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use zmax_config::validate_domain;

/// Desteklenen uygulama çalışma zamanı türleri.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppRuntimeKind {
    NodeJs,
    Python,
    PythonWsgi,
    PythonAsgi,
    Ruby,
    Go,
    Static,
}

impl AppRuntimeKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nodejs" | "node" => Ok(Self::NodeJs),
            "python" | "py" => Ok(Self::Python),
            "python_wsgi" | "wsgi" => Ok(Self::PythonWsgi),
            "python_asgi" | "asgi" => Ok(Self::PythonAsgi),
            "ruby" | "rb" => Ok(Self::Ruby),
            "go" | "golang" => Ok(Self::Go),
            "static" => Ok(Self::Static),
            other => Err(format!("Desteklenmeyen uygulama türü: {}", other)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NodeJs => "nodejs",
            Self::Python => "python",
            Self::PythonWsgi => "python_wsgi",
            Self::PythonAsgi => "python_asgi",
            Self::Ruby => "ruby",
            Self::Go => "go",
            Self::Static => "static",
        }
    }
}

/// Uygulama yaşam döngüsü durumu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppState {
    Running,
    Stopped,
}

/// Uygulama dağıtım spesifikasyonu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppDeploySpec {
    pub tenant_id: String,
    pub domain: String,
    pub runtime: AppRuntimeKind,
    pub version: String,
    pub app_root: String,
    pub startup_file: String,
    pub port: u16,
    #[serde(default)]
    pub unix_socket: Option<String>,
    #[serde(default = "default_loopback")]
    pub bind_host: String,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub auto_restart: bool,
}

/// Kurumsal API uyumluluğu için uygulama dağıtım spesifikasyonu takma adı.
pub type AppDeploymentSpec = AppDeploySpec;

fn default_true() -> bool {
    true
}

fn default_loopback() -> String {
    "127.0.0.1".to_string()
}

impl Default for AppDeploySpec {
    fn default() -> Self {
        Self {
            tenant_id: String::new(),
            domain: String::new(),
            runtime: AppRuntimeKind::NodeJs,
            version: "22".to_string(),
            app_root: String::new(),
            startup_file: String::new(),
            port: 3000,
            unix_socket: None,
            bind_host: default_loopback(),
            env_vars: BTreeMap::new(),
            auto_restart: true,
        }
    }
}

impl AppDeploySpec {
    /// Yol geçişi, kabuk enjeksiyonu, Unix soket/loopback port, tehlikeli env ve sürüm denetimi yapar.
    pub fn validate(&self) -> Result<(), String> {
        validate_safe_identifier("tenant_id", &self.tenant_id)?;
        validate_domain(&self.domain)?;
        if self.version.trim().is_empty() || contains_shell_metachar(&self.version) {
            return Err("Geçersiz çalışma zamanı sürümü".to_string());
        }
        validate_safe_abs_path("app_root", &self.app_root)?;
        if self.startup_file.trim().is_empty()
            || self.startup_file.contains("..")
            || self.startup_file.chars().any(char::is_whitespace)
            || contains_shell_metachar(&self.startup_file)
        {
            return Err("Geçersiz startup_file değeri".to_string());
        }

        let host = self.bind_host.trim();
        if host != "127.0.0.1" && host != "::1" {
            return Err(format!(
                "Güvenlik gereği uygulama yalnızca loopback (127.0.0.1 veya ::1) bağlayabilir: '{}'",
                self.bind_host
            ));
        }

        if let Some(ref sock) = self.unix_socket {
            validate_safe_abs_path("unix_socket", sock)?;
        } else if !(3000..=60000).contains(&self.port) {
            return Err("Uygulama portu 3000..60000 aralığında olmalıdır".to_string());
        }

        validate_env_map(&self.env_vars)?;
        Ok(())
    }

    /// Güvenli `.env` dosya içeriğini üretir.
    pub fn render_env_file(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = format!(
            "APP_ENV=production\nPORT={}\nHOST={}\n",
            self.port,
            self.bind_host.trim()
        );
        if let Some(ref sock) = self.unix_socket {
            out.push_str(&format!("APP_SOCKET={}\n", sock));
        }
        for (k, v) in &self.env_vars {
            out.push_str(&format!("{}={}\n", k.trim(), v.trim()));
        }
        Ok(out)
    }
}

/// `.env` anahtar ve değerlerini katı biçimde doğrular (`LD_PRELOAD` vb. yasaklıdır).
pub fn validate_env_map(env_vars: &BTreeMap<String, String>) -> Result<(), String> {
    for (k, v) in env_vars {
        validate_safe_identifier("env_key", k)?;
        let upper = k.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "LD_PRELOAD" | "LD_LIBRARY_PATH" | "LD_AUDIT" | "DYLD_INSERT_LIBRARIES"
        ) {
            return Err(format!("Güvenlik politikası gereği {} yasaklıdır", k));
        }
        if v.contains('\n') || v.contains('\r') || v.contains('\0') || contains_shell_metachar(v) {
            return Err(format!("Ortam değişkeni değerinde güvensiz karakter: {}", k));
        }
    }
    Ok(())
}

/// Dağıtılmış uygulama kaydı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployedAppRecord {
    pub spec: AppDeploySpec,
    pub state: AppState,
    pub systemd_unit_name: String,
}

/// Uygulama seçici ve yaşam döngüsü yöneticisi.
#[derive(Debug, Clone, Default)]
pub struct AppSelectorManager {
    apps: BTreeMap<String, DeployedAppRecord>,
}

/// Kurumsal API uyumluluğu için uygulama yaşam döngüsü yöneticisi takma adı.
pub type AppRuntimeManager = AppSelectorManager;

impl AppSelectorManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(tenant_id: &str, domain: &str) -> String {
        format!("{}:{}", tenant_id, domain)
    }

    /// Uygulamayı doğrular, port ve Unix soket çakışmasını kontrol eder ve kaydeder.
    pub fn deploy(&mut self, spec: AppDeploySpec) -> Result<DeployedAppRecord, String> {
        spec.validate()?;
        let target_key = Self::key(&spec.tenant_id, &spec.domain);

        if let Some(ref sock) = spec.unix_socket {
            let used_socks: HashSet<String> = self
                .apps
                .iter()
                .filter(|(k, rec)| *k != &target_key && rec.state == AppState::Running)
                .filter_map(|(_, rec)| rec.spec.unix_socket.clone())
                .collect();
            if used_socks.contains(sock) {
                return Err(format!(
                    "Unix soket {} başka bir aktif uygulama tarafından kullanılıyor",
                    sock
                ));
            }
        } else {
            let used_ports: HashSet<u16> = self
                .apps
                .iter()
                .filter(|(k, rec)| *k != &target_key && rec.state == AppState::Running)
                .filter(|(_, rec)| rec.spec.unix_socket.is_none())
                .map(|(_, rec)| rec.spec.port)
                .collect();
            if used_ports.contains(&spec.port) {
                return Err(format!(
                    "Port {} başka bir aktif uygulama tarafından kullanılıyor",
                    spec.port
                ));
            }
        }

        let unit_name = format!("zmax-app-{}.service", spec.domain.replace('.', "-"));
        let rec = DeployedAppRecord {
            spec,
            state: AppState::Running,
            systemd_unit_name: unit_name,
        };
        self.apps.insert(target_key, rec.clone());
        Ok(rec)
    }

    /// Durdurulmuş uygulamayı yeniden başlatır.
    pub fn start(&mut self, tenant_id: &str, domain: &str) -> Result<DeployedAppRecord, String> {
        let k = Self::key(tenant_id, domain);
        let rec = self
            .apps
            .get_mut(&k)
            .ok_or_else(|| format!("Uygulama bulunamadı: {}", k))?;
        rec.state = AppState::Running;
        Ok(rec.clone())
    }

    /// Çalışan uygulamayı durdurur.
    pub fn stop(&mut self, tenant_id: &str, domain: &str) -> Result<DeployedAppRecord, String> {
        let k = Self::key(tenant_id, domain);
        let rec = self
            .apps
            .get_mut(&k)
            .ok_or_else(|| format!("Uygulama bulunamadı: {}", k))?;
        rec.state = AppState::Stopped;
        Ok(rec.clone())
    }

    /// Uygulamayı kayıttan kaldırır.
    pub fn remove(&mut self, tenant_id: &str, domain: &str) -> bool {
        let k = Self::key(tenant_id, domain);
        self.apps.remove(&k).is_some()
    }

    /// İzole `systemd` servis birim dosyasını üretir.
    pub fn render_systemd_unit(&self, tenant_id: &str, domain: &str) -> Result<String, String> {
        let k = Self::key(tenant_id, domain);
        let rec = self
            .apps
            .get(&k)
            .ok_or_else(|| format!("Uygulama bulunamadı: {}", k))?;

        let bind_target = if let Some(ref sock) = rec.spec.unix_socket {
            format!("unix:{}", sock)
        } else {
            format!("{}:{}", rec.spec.bind_host, rec.spec.port)
        };

        let exec_cmd = match rec.spec.runtime {
            AppRuntimeKind::NodeJs => format!("/usr/bin/node {}", rec.spec.startup_file),
            AppRuntimeKind::Python => format!("/usr/bin/python3 {}", rec.spec.startup_file),
            AppRuntimeKind::PythonWsgi => format!(
                "/usr/bin/gunicorn --workers 2 --bind {} {}",
                bind_target, rec.spec.startup_file
            ),
            AppRuntimeKind::PythonAsgi => {
                if let Some(ref sock) = rec.spec.unix_socket {
                    format!("/usr/bin/uvicorn --uds {} {}", sock, rec.spec.startup_file)
                } else {
                    format!(
                        "/usr/bin/uvicorn --host {} --port {} {}",
                        rec.spec.bind_host, rec.spec.port, rec.spec.startup_file
                    )
                }
            }
            AppRuntimeKind::Ruby => format!("/usr/bin/bundle exec puma -b tcp://{}", bind_target),
            AppRuntimeKind::Go => format!("{}/{}", rec.spec.app_root, rec.spec.startup_file),
            AppRuntimeKind::Static => "/usr/bin/true".to_string(),
        };
        let restart = if rec.spec.auto_restart { "on-failure" } else { "no" };
        Ok(format!(
            "[Unit]\nDescription=ZMAX App {dom} ({rt})\nAfter=network.target\n\n\
[Service]\nUser={tenant}\nGroup={tenant}\nWorkingDirectory={root}\n\
Environment=PORT={port}\nEnvironment=HOST={host}\n\
ExecStart={cmd}\nRestart={restart}\nRestartSec=3\n\
NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=read-only\n\
ReadWritePaths={root}\n\n\
[Install]\nWantedBy=multi-user.target\n",
            dom = rec.spec.domain,
            rt = rec.spec.runtime.as_str(),
            tenant = rec.spec.tenant_id,
            root = rec.spec.app_root,
            port = rec.spec.port,
            host = rec.spec.bind_host,
            cmd = exec_cmd,
            restart = restart,
        ))
    }

    pub fn list(&self) -> Vec<DeployedAppRecord> {
        self.apps.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(domain: &str, port: u16) -> AppDeploySpec {
        AppDeploySpec {
            tenant_id: "tenant1".to_string(),
            domain: domain.to_string(),
            runtime: AppRuntimeKind::NodeJs,
            version: "22".to_string(),
            app_root: format!("/var/www/{}/app", domain),
            startup_file: "server.js".to_string(),
            port,
            unix_socket: None,
            bind_host: "127.0.0.1".to_string(),
            env_vars: BTreeMap::new(),
            auto_restart: true,
        }
    }

    #[test]
    fn test_deploy_port_conflict_and_stop_start() {
        let mut mgr = AppRuntimeManager::new();
        let rec = mgr.deploy(sample_spec("app1.test", 3100)).unwrap();
        assert_eq!(rec.state, AppState::Running);

        // Aynı port başka domainde reddedilmeli
        assert!(mgr.deploy(sample_spec("app2.test", 3100)).is_err());

        // Durdurunca port serbest kalmalı
        let stopped = mgr.stop("tenant1", "app1.test").unwrap();
        assert_eq!(stopped.state, AppState::Stopped);
        assert!(mgr.deploy(sample_spec("app2.test", 3100)).is_ok());

        assert_eq!(mgr.start("tenant1", "app1.test").unwrap().state, AppState::Running);
    }

    #[test]
    fn test_python_wsgi_asgi_go_and_unix_socket() {
        let mut mgr = AppRuntimeManager::new();
        let mut py_asgi = sample_spec("api.example.org", 0);
        py_asgi.runtime = AppRuntimeKind::PythonAsgi;
        py_asgi.startup_file = "main:app".to_string();
        py_asgi.unix_socket = Some("/run/zmax/apps/api.sock".to_string());
        mgr.deploy(py_asgi).unwrap();

        let asgi_unit = mgr.render_systemd_unit("tenant1", "api.example.org").unwrap();
        assert!(asgi_unit.contains("/usr/bin/uvicorn --uds /run/zmax/apps/api.sock main:app"));
        assert!(asgi_unit.contains("ProtectSystem=strict"));

        // Aynı Unix soketi başka uygulama kullanamamalı
        let mut conflict = sample_spec("api2.example.org", 0);
        conflict.runtime = AppRuntimeKind::PythonWsgi;
        conflict.startup_file = "wsgi:application".to_string();
        conflict.unix_socket = Some("/run/zmax/apps/api.sock".to_string());
        assert!(mgr.deploy(conflict).is_err());

        let mut go_app = sample_spec("go.example.org", 4100);
        go_app.runtime = AppRuntimeKind::Go;
        go_app.startup_file = "zmax-api-bin".to_string();
        mgr.deploy(go_app).unwrap();
        let go_unit = mgr.render_systemd_unit("tenant1", "go.example.org").unwrap();
        assert!(go_unit.contains("ExecStart=/var/www/go.example.org/app/zmax-api-bin"));
    }

    #[test]
    fn test_rejects_non_loopback_ld_preload_and_renders_env() {
        let mut bad_host = sample_spec("public.test", 3200);
        bad_host.bind_host = "0.0.0.0".to_string();
        assert!(bad_host.validate().is_err());

        let mut bad = sample_spec("secure.test", 3200);
        bad.env_vars.insert("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string());
        assert!(bad.validate().is_err());

        let mut good = sample_spec("secure.test", 3200);
        good.env_vars.insert("APP_NAME".to_string(), "zmax_store".to_string());
        let env_txt = good.render_env_file().unwrap();
        assert!(env_txt.contains("APP_NAME=zmax_store"));

        let mut mgr = AppSelectorManager::new();
        mgr.deploy(good).unwrap();
        let unit = mgr.render_systemd_unit("tenant1", "secure.test").unwrap();
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("Environment=PORT=3200"));
    }
}
