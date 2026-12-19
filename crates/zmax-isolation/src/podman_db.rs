//! # VIP Rootless Podman Veritabanı Orkestratörü
//!
//! Kurumsal/VIP kiracılar için paylaşımlı DB Governor yerine kiracı başına izole
//! kök-hak-gerektirmeyen (rootless) Podman MariaDB / PostgreSQL konteyner planı,
//! cgroup bellek/CPU/PIDs (`--pids-limit`) sınırları, yalnızca Unix soket veya `127.0.0.1`
//! port bağlama, Quadlet `.container` birimi ve yaşam döngüsü yönetimini sağlar.

use crate::tenant_spec::{contains_shell_metachar, validate_safe_abs_path, validate_safe_identifier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Desteklenen izole veritabanı motorları.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PodmanDbEngine {
    MariaDb,
    PostgreSql,
}

impl PodmanDbEngine {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mariadb" | "mysql" => Ok(Self::MariaDb),
            "postgresql" | "postgres" | "pgsql" => Ok(Self::PostgreSql),
            other => Err(format!("Desteklenmeyen VIP DB motoru: {}", other)),
        }
    }

    pub fn image_repo(&self) -> &'static str {
        match self {
            Self::MariaDb => "docker.io/library/mariadb",
            Self::PostgreSql => "docker.io/library/postgres",
        }
    }

    pub fn container_data_dir(&self) -> &'static str {
        match self {
            Self::MariaDb => "/var/lib/mysql",
            Self::PostgreSql => "/var/lib/postgresql/data",
        }
    }

    pub fn container_socket_dir(&self) -> &'static str {
        match self {
            Self::MariaDb => "/run/mysqld",
            Self::PostgreSql => "/var/run/postgresql",
        }
    }

    pub fn default_port(&self) -> u16 {
        match self {
            Self::MariaDb => 3306,
            Self::PostgreSql => 5432,
        }
    }
}

/// Konteyner çalışma durumu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerState {
    Created,
    Running,
    Stopped,
}

/// Kurumsal API uyumluluğu için konteyner durum takma adı.
pub type PodmanDbStatus = ContainerState;

/// VIP kiracı izole DB konteyner tanımı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VipDbContainerSpec {
    pub tenant_id: String,
    pub engine: PodmanDbEngine,
    pub version: String,
    pub memory_mb: u64,
    pub cpu_quota_pct: u32,
    #[serde(default = "default_pids_limit")]
    pub pids_limit: u32,
    pub volume_path: String,
    pub unix_socket_path: String,
    #[serde(default)]
    pub loopback_port: Option<u16>,
    #[serde(default = "default_true")]
    pub rootless: bool,
    #[serde(default)]
    pub read_only_rootfs: bool,
}

/// Kurumsal API uyumluluğu için VIP DB tanım takma adı.
pub type PodmanDbSpec = VipDbContainerSpec;

fn default_true() -> bool {
    true
}

fn default_pids_limit() -> u32 {
    64
}

impl VipDbContainerSpec {
    /// Kiracı ID, rootless modu, cgroup sınırları, port ve yolları doğrular.
    pub fn validate(&self) -> Result<(), String> {
        validate_safe_identifier("tenant_id", &self.tenant_id)?;
        if !self.rootless {
            return Err("VIP Podman DB yalnızca rootless modda çalışabilir".to_string());
        }
        if self.version.trim().is_empty()
            || self.version.chars().any(char::is_whitespace)
            || contains_shell_metachar(&self.version)
        {
            return Err("Geçersiz veritabanı sürümü".to_string());
        }
        if !(128..=65536).contains(&self.memory_mb) {
            return Err("memory_mb 128..65536 MiB aralığında olmalıdır".to_string());
        }
        if !(10..=1600).contains(&self.cpu_quota_pct) {
            return Err("cpu_quota_pct 10..1600 aralığında olmalıdır".to_string());
        }
        if !(16..=4096).contains(&self.pids_limit) {
            return Err("pids_limit 16..4096 aralığında olmalıdır".to_string());
        }
        if let Some(port) = self.loopback_port {
            if port < 1024 {
                return Err("loopback_port 1024..65535 aralığında olmalıdır".to_string());
            }
        }
        validate_safe_abs_path("volume_path", &self.volume_path)?;
        validate_safe_abs_path("unix_socket_path", &self.unix_socket_path)?;
        Ok(())
    }

    pub fn container_name(&self) -> String {
        format!("zmax-vipdb-{}", self.tenant_id)
    }
}

/// VIP Podman konteyner kaydı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VipDbInstanceRecord {
    pub spec: VipDbContainerSpec,
    pub state: ContainerState,
}

/// VIP Rootless Podman yöneticisi.
#[derive(Debug, Clone, Default)]
pub struct PodmanDbManager {
    instances: BTreeMap<String, VipDbInstanceRecord>,
}

impl PodmanDbManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rootless `podman run` argüman vektörü (`shell=false`) üretir.
    pub fn build_run_args(spec: &VipDbContainerSpec) -> Result<Vec<String>, String> {
        spec.validate()?;
        let cpus = format!("{:.2}", (spec.cpu_quota_pct as f64) / 100.0);
        let mem = format!("{}m", spec.memory_mb);
        let pids = spec.pids_limit.to_string();
        let socket_dir = std::path::Path::new(&spec.unix_socket_path)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "/run/zmax/db".to_string());
        let data_mount = format!("{}:{}:Z", spec.volume_path, spec.engine.container_data_dir());
        let sock_mount = format!("{}:{}:Z", socket_dir, spec.engine.container_socket_dir());

        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            spec.container_name(),
            "--userns=keep-id".to_string(),
        ];

        if let Some(port) = spec.loopback_port {
            args.push("-p".to_string());
            args.push(format!("127.0.0.1:{}:{}", port, spec.engine.default_port()));
        } else {
            args.push("--network=none".to_string());
        }

        args.extend([
            "--memory".to_string(),
            mem,
            "--cpus".to_string(),
            cpus,
            "--pids-limit".to_string(),
            pids,
            "--cap-drop=ALL".to_string(),
            "--security-opt=no-new-privileges:true".to_string(),
            "-v".to_string(),
            data_mount,
            "-v".to_string(),
            sock_mount,
        ]);

        if spec.read_only_rootfs {
            args.push("--read-only".to_string());
        }
        args.push(format!("{}:{}", spec.engine.image_repo(), spec.version));
        Ok(args)
    }

    /// Systemd Quadlet `.container` birim içeriğini üretir.
    pub fn render_quadlet_unit(spec: &VipDbContainerSpec) -> Result<String, String> {
        spec.validate()?;
        let net_line = if let Some(port) = spec.loopback_port {
            format!("PublishPort=127.0.0.1:{}:{}\n", port, spec.engine.default_port())
        } else {
            "Network=none\n".to_string()
        };
        let socket_dir = std::path::Path::new(&spec.unix_socket_path)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "/run/zmax/db".to_string());

        Ok(format!(
            "[Unit]\nDescription=ZMAX VIP Rootless DB ({tenant})\nAfter=local-fs.target\n\n\
[Container]\nContainerName={name}\nImage={repo}:{ver}\n{net}UserNS=keep-id\n\
NoNewPrivileges=true\nDropCapability=ALL\nPidsLimit={pids}\n\
Volume={vol}:{data_dir}:Z\nVolume={sock_dir}:{ctr_sock_dir}:Z\n\n\
[Service]\nRestart=always\nMemoryMax={mem}M\nCPUQuota={cpu}%\nTasksMax={pids}\n",
            tenant = spec.tenant_id,
            name = spec.container_name(),
            repo = spec.engine.image_repo(),
            ver = spec.version,
            net = net_line,
            pids = spec.pids_limit,
            vol = spec.volume_path,
            data_dir = spec.engine.container_data_dir(),
            sock_dir = socket_dir,
            ctr_sock_dir = spec.engine.container_socket_dir(),
            mem = spec.memory_mb,
            cpu = spec.cpu_quota_pct
        ))
    }

    pub fn create(&mut self, spec: VipDbContainerSpec) -> Result<VipDbInstanceRecord, String> {
        spec.validate()?;
        let rec = VipDbInstanceRecord {
            spec: spec.clone(),
            state: ContainerState::Created,
        };
        self.instances.insert(spec.tenant_id.clone(), rec.clone());
        Ok(rec)
    }

    pub fn start(&mut self, tenant_id: &str) -> Result<VipDbInstanceRecord, String> {
        let rec = self
            .instances
            .get_mut(tenant_id)
            .ok_or_else(|| format!("VIP DB konteyneri bulunamadı: {}", tenant_id))?;
        rec.state = ContainerState::Running;
        Ok(rec.clone())
    }

    pub fn stop(&mut self, tenant_id: &str) -> Result<VipDbInstanceRecord, String> {
        let rec = self
            .instances
            .get_mut(tenant_id)
            .ok_or_else(|| format!("VIP DB konteyneri bulunamadı: {}", tenant_id))?;
        rec.state = ContainerState::Stopped;
        Ok(rec.clone())
    }

    pub fn remove(&mut self, tenant_id: &str) -> Result<bool, String> {
        Ok(self.instances.remove(tenant_id).is_some())
    }

    pub fn status(&self, tenant_id: &str) -> Option<&VipDbInstanceRecord> {
        self.instances.get(tenant_id)
    }

    /// Rootless Podman VIP DB konteynerini canlı Linux üzerinde Quadlet `.container` dosyası
    /// ve `podman` (`shell=false`) komutuyla uygular (`action`: `"create"|"start"|"stop"|"remove"`).
    pub fn apply_container_live(
        spec: &VipDbContainerSpec,
        action: &str,
        dry_run: bool,
    ) -> Result<PodmanLiveResult, String> {
        spec.validate()?;
        let act = action.trim().to_ascii_lowercase();
        if !matches!(act.as_str(), "create" | "start" | "stop" | "remove") {
            return Err(format!("Desteklenmeyen Podman eylemi: '{}'", action));
        }
        let cname = spec.container_name();
        let quadlet_path = format!("/etc/containers/systemd/{}.container", cname);
        let quadlet_unit = Self::render_quadlet_unit(spec)?;
        let podman_args: Vec<String> = match act.as_str() {
            "create" => Self::build_run_args(spec)?,
            "start" => vec!["start".to_string(), cname.clone()],
            "stop" => vec!["stop".to_string(), "-t".to_string(), "15".to_string(), cname.clone()],
            "remove" => vec!["rm".to_string(), "-f".to_string(), cname.clone()],
            _ => unreachable!(),
        };

        if dry_run {
            return Ok(PodmanLiveResult {
                container_name: cname,
                action: act,
                quadlet_path,
                podman_args,
                executed: false,
                dry_run: true,
                exit_code: None,
                message: "dry-run: Quadlet birimi ve rootless podman komutu planlandı".to_string(),
            });
        }

        #[cfg(target_os = "linux")]
        {
            if act == "create" {
                let _ = std::fs::create_dir_all(&spec.volume_path);
                if let Some(sp) = std::path::Path::new(&spec.unix_socket_path).parent() {
                    let _ = std::fs::create_dir_all(sp);
                }
                if let Some(qp) = std::path::Path::new(&quadlet_path).parent() {
                    let _ = std::fs::create_dir_all(qp);
                }
                std::fs::write(&quadlet_path, &quadlet_unit)
                    .map_err(|e| format!("Quadlet yazılamadı ({}): {}", quadlet_path, e))?;
            } else if act == "remove" && std::path::Path::new(&quadlet_path).exists() {
                let _ = std::fs::remove_file(&quadlet_path);
            }

            let out = std::process::Command::new("podman")
                .args(&podman_args)
                .output()
                .map_err(|e| format!("podman çalıştırılamadı (podman kurulu mu?): {}", e))?;
            let ok = out.status.success();
            let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !ok {
                return Err(format!("podman {} başarısız ({:?}): {}", act, out.status.code(), err_msg));
            }
            return Ok(PodmanLiveResult {
                container_name: cname,
                action: act,
                quadlet_path,
                podman_args,
                executed: true,
                dry_run: false,
                exit_code: out.status.code(),
                message: "Rootless Podman işlemi canlı sistemde başarıyla uygulandı".to_string(),
            });
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = quadlet_unit;
            Ok(PodmanLiveResult {
                container_name: cname,
                action: act,
                quadlet_path,
                podman_args,
                executed: false,
                dry_run: false,
                exit_code: None,
                message: "Linux dışı platform: podman yalnız Linux ortamında çalıştırılır".to_string(),
            })
        }
    }
}

/// Rootless Podman canlı uygulama sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodmanLiveResult {
    pub container_name: String,
    pub action: String,
    pub quadlet_path: String,
    pub podman_args: Vec<String>,
    pub executed: bool,
    pub dry_run: bool,
    pub exit_code: Option<i32>,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vip() -> VipDbContainerSpec {
        VipDbContainerSpec {
            tenant_id: "vip_shop".to_string(),
            engine: PodmanDbEngine::MariaDb,
            version: "11.4".to_string(),
            memory_mb: 1024,
            cpu_quota_pct: 200,
            pids_limit: 64,
            volume_path: "/var/lib/zmax/vipdb/vip_shop".to_string(),
            unix_socket_path: "/run/zmax/db/vip_shop.sock".to_string(),
            loopback_port: None,
            rootless: true,
            read_only_rootfs: false,
        }
    }

    #[test]
    fn test_rootless_args_pids_limit_and_lifecycle() {
        let spec = sample_vip();
        let args = PodmanDbManager::build_run_args(&spec).unwrap();
        assert!(args.contains(&"--userns=keep-id".to_string()));
        assert!(args.contains(&"--network=none".to_string()));
        assert!(args.contains(&"--pids-limit".to_string()));
        assert!(args.contains(&"64".to_string()));
        assert!(args.contains(&"--cap-drop=ALL".to_string()));

        let mut mgr = PodmanDbManager::new();
        assert_eq!(mgr.create(spec).unwrap().state, ContainerState::Created);
        assert_eq!(mgr.start("vip_shop").unwrap().state, ContainerState::Running);
        assert_eq!(mgr.stop("vip_shop").unwrap().state, ContainerState::Stopped);

        let live = PodmanDbManager::apply_container_live(&sample_vip(), "create", true).unwrap();
        assert!(live.dry_run);
        assert!(!live.executed);
        assert_eq!(live.container_name, "zmax-vipdb-vip_shop");
        assert!(live.podman_args.contains(&"--cap-drop=ALL".to_string()));
        assert!(PodmanDbManager::apply_container_live(&sample_vip(), "drop_all", true).is_err());
        assert!(mgr.remove("vip_shop").unwrap());
    }

    #[test]
    fn test_postgres_loopback_port_and_quadlet() {
        let mut pg = sample_vip();
        pg.engine = PodmanDbEngine::PostgreSql;
        pg.version = "16".to_string();
        pg.loopback_port = Some(15432);
        let args = PodmanDbManager::build_run_args(&pg).unwrap();
        assert!(args.contains(&"127.0.0.1:15432:5432".to_string()));

        let quadlet = PodmanDbManager::render_quadlet_unit(&pg).unwrap();
        assert!(quadlet.contains("PublishPort=127.0.0.1:15432:5432"));
        assert!(quadlet.contains("/var/lib/postgresql/data:Z"));
        assert!(quadlet.contains("PidsLimit=64"));
    }

    #[test]
    fn test_rejects_non_rootless_shell_metachar_and_low_port() {
        let mut bad = sample_vip();
        bad.rootless = false;
        assert!(bad.validate().is_err());

        let mut bad_inj = sample_vip();
        bad_inj.volume_path = "/var/lib/zmax;id".to_string();
        assert!(bad_inj.validate().is_err());

        let mut bad_port = sample_vip();
        bad_port.loopback_port = Some(80);
        assert!(bad_port.validate().is_err());

        let quadlet = PodmanDbManager::render_quadlet_unit(&sample_vip()).unwrap();
        assert!(quadlet.contains("UserNS=keep-id"));
        assert!(quadlet.contains("Network=none"));
    }
}
