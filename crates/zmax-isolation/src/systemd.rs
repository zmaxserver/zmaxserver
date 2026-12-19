//! Kiracı bazlı `systemd` slice (`/etc/systemd/system/zmax-tenant-<user>.slice`) ve
//! izole PHP worker (`php-fpm@<user>.service` / `zmax-lsphp@<user>.service`) drop-in üreticisi.

use crate::cgroup::CgroupV2Limits;
use crate::tenant_spec::{validate_linux_username, TenantSpec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// İzole edilecek PHP worker servis şablonu türü.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhpWorkerFlavor {
    PhpFpm,
    ZmaxLsphp,
}

impl PhpWorkerFlavor {
    /// Hedef systemd şablon servis biriminin adını döndürür (`php-fpm@<user>.service` vb.).
    pub fn service_unit_name(&self, tenant_user: &str) -> Result<String, String> {
        validate_linux_username(tenant_user)?;
        Ok(match self {
            Self::PhpFpm => format!("php-fpm@{}.service", tenant_user),
            Self::ZmaxLsphp => format!("zmax-lsphp@{}.service", tenant_user),
        })
    }

    /// `TenantDomainSpec.php_sapi` değerinden uygun PHP worker türünü seçer.
    pub fn from_sapi(sapi: &str) -> Self {
        match sapi.trim().to_ascii_lowercase().as_str() {
            "lsapi" | "lsphp" | "zmax-lsphp" => Self::ZmaxLsphp,
            _ => Self::PhpFpm,
        }
    }
}

/// Üretilen systemd birim ve drop-in dosyalarının tam çıktısı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedSystemdUnits {
    pub tenant_user: String,
    pub slice_unit_name: String,
    pub slice_path: PathBuf,
    pub slice_content: String,
    pub worker_units: Vec<GeneratedWorkerDropin>,
}

/// Tek bir PHP worker servisi için drop-in çıktısı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedWorkerDropin {
    pub flavor: PhpWorkerFlavor,
    pub service_unit_name: String,
    pub dropin_path: PathBuf,
    pub dropin_content: String,
}

/// Systemd slice ve worker drop-in birim üreticisi.
pub struct SystemdUnitGenerator;

impl SystemdUnitGenerator {
    /// Kiracı slice birimi adını döndürür (`zmax-tenant-<user>.slice`).
    pub fn slice_unit_name(tenant_user: &str) -> Result<String, String> {
        validate_linux_username(tenant_user)?;
        Ok(format!("zmax-tenant-{}.slice", tenant_user))
    }

    /// Kiracı slice dosyasının tam yolunu döndürür.
    pub fn slice_unit_path(tenant_user: &str) -> Result<PathBuf, String> {
        let unit = Self::slice_unit_name(tenant_user)?;
        Ok(PathBuf::from("/etc/systemd/system").join(unit))
    }

    /// Worker drop-in dosyasının tam yolunu döndürür.
    pub fn dropin_file_path(flavor: PhpWorkerFlavor, tenant_user: &str) -> Result<PathBuf, String> {
        let svc = flavor.service_unit_name(tenant_user)?;
        Ok(PathBuf::from("/etc/systemd/system")
            .join(format!("{}.d", svc))
            .join("10-zmax-isolation.conf"))
    }

    /// `/etc/systemd/system/zmax-tenant-<user>.slice` içeriğini üretir.
    pub fn render_tenant_slice(
        spec: &TenantSpec,
        block_device: Option<&str>,
    ) -> Result<String, String> {
        spec.validate()?;
        let limits = CgroupV2Limits::from(&spec.limits);
        let props = limits.to_systemd_properties(block_device);

        let mut out = String::new();
        out.push_str("# ZMAX Server tarafindan otomatik uretildi — elle duzenlemeyin\n");
        out.push_str("[Unit]\n");
        out.push_str(&format!(
            "Description=ZMAX Tenant LVE Slice ({} / {})\n",
            spec.tenant_user, spec.tenant_id
        ));
        out.push_str("Before=slices.target\n\n");
        out.push_str("[Slice]\n");
        for (k, v) in props {
            out.push_str(&format!("{}={}\n", k, v));
        }
        // systemd 239 / cgroup v1 uyumu icin MemoryLimit de eklenir
        out.push_str(&format!("MemoryLimit={}M\n", spec.limits.mem_max_mb));
        Ok(out)
    }

    /// İzole `php-fpm@<user>.service` veya `zmax-lsphp@<user>.service` drop-in dosyasını üretir.
    pub fn render_worker_dropin(
        spec: &TenantSpec,
        flavor: PhpWorkerFlavor,
    ) -> Result<String, String> {
        spec.validate()?;
        let slice_name = Self::slice_unit_name(&spec.tenant_user)?;

        let mut bind_paths = BTreeSet::new();
        bind_paths.insert(spec.home_dir.clone());
        for dom in &spec.domains {
            bind_paths.insert(dom.doc_root.clone());
        }

        let mut rw_paths = bind_paths.clone();
        if let Some(sock) = &spec.limits.redis_isolated_socket {
            let trimmed = sock.trim();
            if !trimmed.is_empty() {
                if let Some(parent) = Path::new(trimmed).parent() {
                    let parent_str = parent.to_string_lossy().to_string();
                    if !parent_str.is_empty() && parent_str != "/" {
                        bind_paths.insert(trimmed.to_string());
                        rw_paths.insert(trimmed.to_string());
                    }
                }
            }
        }

        let mut vhost_parents = BTreeSet::new();
        if let Some(parent) = Path::new(&spec.home_dir).parent() {
            let p_str = parent.to_string_lossy().to_string();
            // /home zaten ProtectHome=tmpfs ile gizlenir; /var/www/vhosts gibi vhost koklerini
            // mount namespace icinde tmpfs:ro ile gizleyip yalniz bu kiraciyi bind-mount ederiz.
            if !p_str.is_empty() && p_str != "/" && p_str != "/home" && p_str != "/root" {
                vhost_parents.insert(p_str);
            }
        }

        let bind_joined = bind_paths.into_iter().collect::<Vec<_>>().join(" ");
        let rw_joined = rw_paths.into_iter().collect::<Vec<_>>().join(" ");

        let mut out = String::new();
        out.push_str("# ZMAX Server izole PHP worker drop-in — elle duzenlemeyin\n");
        out.push_str("[Unit]\n");
        out.push_str(&format!("After={}\n", slice_name));
        out.push_str(&format!("Requires={}\n\n", slice_name));
        out.push_str("[Service]\n");
        out.push_str(&format!("Slice={}\n", slice_name));
        out.push_str(&format!("User={}\n", spec.tenant_user));
        out.push_str(&format!("Group={}\n", spec.tenant_user));
        out.push_str("PrivateTmp=true\n");
        out.push_str("ProtectSystem=strict\n");
        out.push_str("ProtectHome=tmpfs\n");
        for vp in &vhost_parents {
            out.push_str(&format!(
                "TemporaryFileSystem={}:ro /tmp:mode=1777,size=256M\n",
                vp
            ));
        }
        out.push_str(&format!("BindPaths={}\n", bind_joined));
        out.push_str(&format!("ReadWritePaths={}\n", rw_joined));
        out.push_str("InaccessiblePaths=/usr/local/zmax /run/zmax /var/log /root /var/lib/mysql /var/lib/pgsql /var/vmail /home\n");
        out.push_str("NoNewPrivileges=true\n");
        out.push_str("RestrictNamespaces=true\n");
        out.push_str("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n");
        out.push_str("CapabilityBoundingSet=\n");
        out.push_str("AmbientCapabilities=\n");
        out.push_str("LimitCORE=0\n");
        out.push_str("PrivateDevices=true\n");
        out.push_str("ProtectKernelTunables=true\n");
        out.push_str("ProtectKernelModules=true\n");
        out.push_str("ProtectControlGroups=true\n");
        out.push_str("RestrictSUIDSGID=true\n");
        out.push_str("LockPersonality=true\n");
        out.push_str("SystemCallArchitectures=native\n");
        out.push_str("SystemCallFilter=@system-service\n");
        out.push_str(
            "SystemCallFilter=~@privileged @resources @mount @raw-io @debug @module @reboot @swap @obsolete bpf perf_event_open keyctl userfaultfd\n",
        );
        out.push_str(&format!(
            "Environment=ZMAX_TENANT_USER={} ZMAX_TENANT_ID={}\n",
            spec.tenant_user, spec.tenant_id
        ));

        let _ = flavor; // Servis dosya yolu ve adı çağrıda kullanılır
        Ok(out)
    }

    /// Kiracı sözleşmesindeki domain SAPI bilgilerine göre tüm slice ve drop-in çıktılarını üretir.
    pub fn generate_for_tenant(
        spec: &TenantSpec,
        block_device: Option<&str>,
    ) -> Result<GeneratedSystemdUnits, String> {
        spec.validate()?;
        let slice_unit_name = Self::slice_unit_name(&spec.tenant_user)?;
        let slice_path = Self::slice_unit_path(&spec.tenant_user)?;
        let slice_content = Self::render_tenant_slice(spec, block_device)?;

        let mut seen_flavors = Vec::new();
        for dom in &spec.domains {
            if dom.php_sapi.eq_ignore_ascii_case("none") {
                continue;
            }
            let flavor = PhpWorkerFlavor::from_sapi(&dom.php_sapi);
            if !seen_flavors.contains(&flavor) {
                seen_flavors.push(flavor);
            }
        }
        if seen_flavors.is_empty() {
            seen_flavors.push(PhpWorkerFlavor::PhpFpm);
        }

        let mut worker_units = Vec::with_capacity(seen_flavors.len());
        for flavor in seen_flavors {
            let service_unit_name = flavor.service_unit_name(&spec.tenant_user)?;
            let dropin_path = Self::dropin_file_path(flavor, &spec.tenant_user)?;
            let dropin_content = Self::render_worker_dropin(spec, flavor)?;
            worker_units.push(GeneratedWorkerDropin {
                flavor,
                service_unit_name,
                dropin_path,
                dropin_content,
            });
        }

        Ok(GeneratedSystemdUnits {
            tenant_user: spec.tenant_user.clone(),
            slice_unit_name,
            slice_path,
            slice_content,
            worker_units,
        })
    }

    /// Üretilen birim dosyalarını verilen kök dizinin altına yazar (testler ve staging için).
    pub fn write_units_under_root(
        root: &Path,
        units: &GeneratedSystemdUnits,
    ) -> Result<Vec<PathBuf>, String> {
        let mut written = Vec::new();
        let rel_slice = units
            .slice_path
            .to_string_lossy()
            .trim_start_matches('/')
            .to_string();
        let target_slice = root.join(rel_slice);
        if let Some(parent) = target_slice.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Slice dizini oluşturulamadı: {}", e))?;
        }
        std::fs::write(&target_slice, &units.slice_content)
            .map_err(|e| format!("Slice dosyası yazılamadı: {}", e))?;
        written.push(target_slice);

        for worker in &units.worker_units {
            let rel_dropin = worker
                .dropin_path
                .to_string_lossy()
                .trim_start_matches('/')
                .to_string();
            let target_dropin = root.join(rel_dropin);
            if let Some(parent) = target_dropin.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Drop-in dizini oluşturulamadı: {}", e))?;
            }
            std::fs::write(&target_dropin, &worker.dropin_content)
                .map_err(|e| format!("Drop-in dosyası yazılamadı: {}", e))?;
            written.push(target_dropin);
        }

        Ok(written)
    }

    /// Kiracıya özel izole PHP-FPM havuz dosyası (`/etc/zmax/php-fpm.d/<user>.conf`) ve
    /// şablon systemd servis birimi (`/etc/systemd/system/zmax-php-fpm@.service`) üretir.
    ///
    /// 500 domainli sunucuda her kiracı kendi UID/GID, ayrı Unix soket (`0660`),
    /// `open_basedir` ve kısıtlı `disable_functions` politikasıyla çalışır.
    pub fn render_tenant_php_fpm_pool(spec: &TenantSpec) -> Result<GeneratedPhpFpmPool, String> {
        spec.validate()?;
        let user = &spec.tenant_user;
        let max_children = spec.limits.entry_processes.clamp(2, 256);
        let mem_mb = (spec.limits.mem_max_mb / 2).clamp(64, 2048);

        let mut basedir_parts = BTreeSet::new();
        basedir_parts.insert(spec.home_dir.clone());
        for d in &spec.domains {
            basedir_parts.insert(d.doc_root.clone());
        }
        basedir_parts.insert("/tmp".to_string());
        let open_basedir = basedir_parts.into_iter().collect::<Vec<_>>().join(":");

        let socket_path = format!("/run/zmax/php/{}.sock", user);
        let pool_path = PathBuf::from(format!("/etc/zmax/php-fpm.d/{}.conf", user));
        let pool_content = format!(
            "; ZMAX Server izole kiraci PHP-FPM havuzu ({user})\n\
[global]\n\
pid = /run/zmax/php/{user}.pid\n\
error_log = /var/log/zmax/php-{user}.log\n\
daemonize = no\n\
\n\
[{user}]\n\
user = {user}\n\
group = {user}\n\
listen = {sock}\n\
listen.owner = {user}\n\
listen.group = zmaxadm\n\
listen.mode = 0660\n\
pm = ondemand\n\
pm.max_children = {max_ch}\n\
pm.process_idle_timeout = 30s\n\
pm.max_requests = 500\n\
catch_workers_output = yes\n\
clear_env = yes\n\
php_admin_value[open_basedir] = {basedir}\n\
php_admin_value[memory_limit] = {mem}M\n\
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,pcntl_fork,dl,show_source,curl_multi_exec\n\
php_admin_flag[allow_url_include] = off\n\
php_admin_flag[expose_php] = off\n",
            user = user,
            sock = socket_path,
            max_ch = max_children,
            basedir = open_basedir,
            mem = mem_mb
        );

        let template_unit_path = PathBuf::from("/etc/systemd/system/zmax-php-fpm@.service");
        let template_unit_content = Self::render_php_fpm_template_service();

        Ok(GeneratedPhpFpmPool {
            tenant_user: user.clone(),
            pool_path,
            pool_content,
            socket_path,
            template_unit_path,
            template_unit_content,
            service_unit_name: format!("zmax-php-fpm@{}.service", user),
        })
    }

    /// Evrensel `zmax-php-fpm@.service` şablon systemd birimini döndürür.
    pub fn render_php_fpm_template_service() -> String {
        "[Unit]\n\
Description=ZMAX Isolated Tenant PHP-FPM Worker (%i)\n\
After=network.target zmax-tenant-%i.slice\n\
Requires=zmax-tenant-%i.slice\n\
\n\
[Service]\n\
Type=simple\n\
RuntimeDirectory=zmax/php\n\
RuntimeDirectoryMode=0755\n\
ExecStart=/bin/sh -c 'BIN=$(command -v php-fpm || ls /usr/sbin/php-fpm* /usr/local/lsws/lsphp*/bin/lsphp 2>/dev/null | head -n1); exec \"$BIN\" -F -y /etc/zmax/php-fpm.d/%i.conf'\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
            .to_string()
    }
}

/// Üretilen kiracı PHP-FPM havuz ve şablon servis tanımı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedPhpFpmPool {
    pub tenant_user: String,
    pub pool_path: PathBuf,
    pub pool_content: String,
    pub socket_path: String,
    pub template_unit_path: PathBuf,
    pub template_unit_content: String,
    pub service_unit_name: String,
}

/// Kiracı PHP-FPM havuz ve systemd birim uygulama raporu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantPoolApplyReport {
    pub tenant_user: String,
    pub service_unit_name: String,
    pub pool_path: PathBuf,
    pub socket_path: String,
    pub applied: bool,
    pub dry_run: bool,
    pub message: String,
}

/// Kiracı PHP-FPM havuzunu, `zmax-php-fpm@.service` şablonunu ve drop-in izolasyonunu uygular.
pub fn apply_tenant_php_pool_and_unit(
    spec: &TenantSpec,
    dry_run: bool,
) -> Result<TenantPoolApplyReport, String> {
    let pool = SystemdUnitGenerator::render_tenant_php_fpm_pool(spec)?;
    let dropin_content = SystemdUnitGenerator::render_worker_dropin(spec, PhpWorkerFlavor::PhpFpm)?;
    let zmax_fpm_dropin_path = PathBuf::from(format!(
        "/etc/systemd/system/{}.d/10-zmax-isolation.conf",
        pool.service_unit_name
    ));

    if dry_run {
        return Ok(TenantPoolApplyReport {
            tenant_user: pool.tenant_user,
            service_unit_name: pool.service_unit_name,
            pool_path: pool.pool_path,
            socket_path: pool.socket_path,
            applied: false,
            dry_run: true,
            message: format!(
                "dry-run: havuz ({}) ve mount-namespace drop-in planlandı",
                zmax_fpm_dropin_path.display()
            ),
        });
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(p) = pool.pool_path.parent() {
            std::fs::create_dir_all(p)
                .map_err(|e| format!("{} oluşturulamadı: {}", p.display(), e))?;
        }
        std::fs::write(&pool.pool_path, &pool.pool_content)
            .map_err(|e| format!("{} yazılamadı: {}", pool.pool_path.display(), e))?;

        if !pool.template_unit_path.exists() {
            std::fs::write(&pool.template_unit_path, &pool.template_unit_content)
                .map_err(|e| format!("{} yazılamadı: {}", pool.template_unit_path.display(), e))?;
        }

        if let Some(p) = zmax_fpm_dropin_path.parent() {
            std::fs::create_dir_all(p)
                .map_err(|e| format!("{} oluşturulamadı: {}", p.display(), e))?;
        }
        std::fs::write(&zmax_fpm_dropin_path, &dropin_content)
            .map_err(|e| format!("{} yazılamadı: {}", zmax_fpm_dropin_path.display(), e))?;

        let _ = std::fs::create_dir_all("/run/zmax/php");
        let _ = std::fs::create_dir_all("/var/log/zmax");

        let units = SystemdUnitGenerator::generate_for_tenant(spec, None)?;
        apply_systemd_units(&units)?;

        let status = std::process::Command::new("systemctl")
            .args(["enable", "--now", &pool.service_unit_name])
            .status()
            .map_err(|e| format!("systemctl enable --now hatası: {}", e))?;
        if !status.success() {
            return Err(format!(
                "systemctl enable --now {} başarısız: {}",
                pool.service_unit_name, status
            ));
        }

        return Ok(TenantPoolApplyReport {
            tenant_user: pool.tenant_user,
            service_unit_name: pool.service_unit_name,
            pool_path: pool.pool_path,
            socket_path: pool.socket_path,
            applied: true,
            dry_run: false,
            message: "Kiracı izole PHP-FPM havuzu ve systemd mount-namespace birimi etkinleştirildi"
                .to_string(),
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (&dropin_content, &zmax_fpm_dropin_path);
        Ok(TenantPoolApplyReport {
            tenant_user: pool.tenant_user,
            service_unit_name: pool.service_unit_name,
            pool_path: pool.pool_path,
            socket_path: pool.socket_path,
            applied: false,
            dry_run: false,
            message: "Linux dışı platform: izole PHP-FPM havuz planı üretildi".to_string(),
        })
    }
}

/// Linux üzerinde üretilen slice ve drop-in birimlerini diske yazar ve `systemctl daemon-reload` çalıştırır.
#[cfg(target_os = "linux")]
pub fn apply_systemd_units(units: &GeneratedSystemdUnits) -> Result<(), String> {
    if let Some(parent) = units.slice_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("{} oluşturulamadı: {}", parent.display(), e))?;
    }
    std::fs::write(&units.slice_path, &units.slice_content)
        .map_err(|e| format!("{} yazılamadı: {}", units.slice_path.display(), e))?;

    for worker in &units.worker_units {
        if let Some(parent) = worker.dropin_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("{} oluşturulamadı: {}", parent.display(), e))?;
        }
        std::fs::write(&worker.dropin_path, &worker.dropin_content)
            .map_err(|e| format!("{} yazılamadı: {}", worker.dropin_path.display(), e))?;
    }

    let status = std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .status()
        .map_err(|e| format!("systemctl daemon-reload çalıştırılamadı: {}", e))?;
    if !status.success() {
        return Err(format!("systemctl daemon-reload başarısız: {}", status));
    }

    let slice_start = std::process::Command::new("systemctl")
        .arg("start")
        .arg(&units.slice_unit_name)
        .status()
        .map_err(|e| format!("systemctl start {} hatası: {}", units.slice_unit_name, e))?;
    if !slice_start.success() {
        return Err(format!(
            "systemctl start {} başarısız: {}",
            units.slice_unit_name, slice_start
        ));
    }

    Ok(())
}

/// Linux üzerinde kiracı slice ve worker drop-in dosyalarını temizler.
#[cfg(target_os = "linux")]
pub fn remove_systemd_units(tenant_user: &str) -> Result<(), String> {
    validate_linux_username(tenant_user)?;
    let slice_unit = SystemdUnitGenerator::slice_unit_name(tenant_user)?;
    let _ = std::process::Command::new("systemctl")
        .arg("stop")
        .arg(&slice_unit)
        .status();

    let slice_path = SystemdUnitGenerator::slice_unit_path(tenant_user)?;
    if slice_path.exists() {
        std::fs::remove_file(&slice_path)
            .map_err(|e| format!("{} silinemedi: {}", slice_path.display(), e))?;
    }

    for flavor in [PhpWorkerFlavor::PhpFpm, PhpWorkerFlavor::ZmaxLsphp] {
        let dropin = SystemdUnitGenerator::dropin_file_path(flavor, tenant_user)?;
        if dropin.exists() {
            let _ = std::fs::remove_file(&dropin);
        }
        if let Some(dir) = dropin.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }

    let _ = std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .status();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant_spec::{PanelType, TenantDomainSpec, TenantLimitsSpec};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_spec() -> TenantSpec {
        TenantSpec {
            panel_type: PanelType::Plesk,
            tenant_id: "sub_42".to_string(),
            tenant_user: "web101".to_string(),
            tenant_uid: 1001,
            tenant_gid: 1001,
            home_dir: "/var/www/vhosts/example.com".to_string(),
            domains: vec![
                TenantDomainSpec {
                    name: "example.com".to_string(),
                    doc_root: "/var/www/vhosts/example.com/httpdocs".to_string(),
                    php_sapi: "lsapi".to_string(),
                    php_version: "8.4".to_string(),
                    aliases: vec![],
                },
                TenantDomainSpec {
                    name: "api.example.com".to_string(),
                    doc_root: "/var/www/vhosts/example.com/api".to_string(),
                    php_sapi: "fpm".to_string(),
                    php_version: "8.3".to_string(),
                    aliases: vec![],
                },
            ],
            limits: TenantLimitsSpec {
                redis_isolated_socket: Some("/run/zmax/redis-web101.sock".to_string()),
                ..TenantLimitsSpec::standard()
            },
            db_users: vec!["web101_wp".to_string()],
        }
    }

    #[test]
    fn generates_slice_and_worker_dropins_with_hardening_directives() {
        let spec = test_spec();
        let units = SystemdUnitGenerator::generate_for_tenant(&spec, Some("/dev/sda1")).unwrap();

        assert_eq!(units.slice_unit_name, "zmax-tenant-web101.slice");
        assert_eq!(
            units.slice_path,
            PathBuf::from("/etc/systemd/system/zmax-tenant-web101.slice")
        );
        assert!(units.slice_content.contains("CPUQuota=100%"));
        assert!(units.slice_content.contains("MemorySwapMax=0"));
        assert!(units.slice_content.contains("TasksMax=64"));
        assert!(units
            .slice_content
            .contains("IOReadBandwidthMax=/dev/sda1 52428800"));

        assert_eq!(units.worker_units.len(), 2);
        let lsphp = &units.worker_units[0];
        assert_eq!(lsphp.service_unit_name, "zmax-lsphp@web101.service");
        assert!(lsphp.dropin_content.contains("PrivateTmp=true"));
        assert!(lsphp.dropin_content.contains("ProtectSystem=strict"));
        assert!(lsphp.dropin_content.contains("ProtectHome=tmpfs"));
        assert!(lsphp.dropin_content.contains("InaccessiblePaths=/usr/local/zmax"));
        assert!(lsphp.dropin_content.contains("LimitCORE=0"));
        assert!(lsphp.dropin_content.contains("RestrictNamespaces=true"));
        assert!(lsphp.dropin_content.contains("NoNewPrivileges=true"));
        assert!(lsphp
            .dropin_content
            .contains("BindPaths=/run/zmax/redis-web101.sock /var/www/vhosts/example.com"));
    }

    #[test]
    fn writes_generated_units_under_temp_root() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "zmax_systemd_test_{}_{}",
            std::process::id(),
            nanos
        ));

        let spec = test_spec();
        let units = SystemdUnitGenerator::generate_for_tenant(&spec, None).unwrap();
        let files = SystemdUnitGenerator::write_units_under_root(&root, &units).unwrap();

        assert_eq!(files.len(), 3);
        for f in &files {
            assert!(f.exists());
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_invalid_tenant_user_in_systemd_paths() {
        assert!(SystemdUnitGenerator::slice_unit_name("../root").is_err());
        assert!(SystemdUnitGenerator::slice_unit_name("root").is_err());
        assert!(PhpWorkerFlavor::PhpFpm
            .service_unit_name("bad;user")
            .is_err());
    }

    #[test]
    fn hides_sibling_vhosts_via_mount_namespace_and_renders_php_fpm_pool() {
        let spec = test_spec();
        let dropin =
            SystemdUnitGenerator::render_worker_dropin(&spec, PhpWorkerFlavor::PhpFpm).unwrap();
        assert!(dropin.contains("TemporaryFileSystem=/var/www/vhosts:ro"));
        assert!(dropin.contains("CapabilityBoundingSet="));
        assert!(dropin.contains("SystemCallFilter=@system-service"));

        let pool = SystemdUnitGenerator::render_tenant_php_fpm_pool(&spec).unwrap();
        assert!(pool.pool_content.contains("user = web101"));
        assert!(pool.pool_content.contains("listen.mode = 0660"));
        assert!(pool.pool_content.contains("php_admin_value[open_basedir]"));
        assert!(pool.pool_content.contains("php_admin_value[disable_functions]"));
        assert!(pool.template_unit_content.contains("zmax-tenant-%i.slice"));

        let rep = apply_tenant_php_pool_and_unit(&spec, true).unwrap();
        assert!(rep.dry_run);
        assert!(!rep.applied);
        assert_eq!(rep.service_unit_name, "zmax-php-fpm@web101.service");
    }
}
