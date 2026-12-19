//! # Kiracı Bazlı İzole Redis / Valkey Örneği
//!
//! Her kiracıya özel Unix Domain Socket (`/run/zmax/redis/<tenant>.sock`, mod `0660`),
//! ACL kullanıcı dosyası, `maxmemory` kotası, tahliye politikası (`maxmemory-policy`),
//! tehlikeli komutların (`FLUSHALL`, `FLUSHDB`, `CONFIG`, `DEBUG`, `SHUTDOWN`) kapatılması
//! ve izole `systemd` servis birimi üretimini sağlar.

use crate::tenant_spec::{validate_safe_abs_path, validate_safe_identifier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Kiracı izole Redis/Valkey tanımı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisInstanceSpec {
    pub tenant_id: String,
    pub socket_path: String,
    #[serde(default = "default_socket_perm")]
    pub socket_perm: String,
    pub maxmemory_mb: u32,
    pub maxmemory_policy: String,
    pub require_acl: bool,
    pub disabled_commands: Vec<String>,
}

fn default_socket_perm() -> String {
    "660".to_string()
}

impl RedisInstanceSpec {
    pub fn for_tenant(tenant_id: &str, maxmemory_mb: u32) -> Result<Self, String> {
        validate_safe_identifier("tenant_id", tenant_id)?;
        Ok(Self {
            tenant_id: tenant_id.to_string(),
            socket_path: format!("/run/zmax/redis/{}.sock", tenant_id),
            socket_perm: default_socket_perm(),
            maxmemory_mb,
            maxmemory_policy: "allkeys-lru".to_string(),
            require_acl: true,
            disabled_commands: vec![
                "FLUSHALL".to_string(),
                "FLUSHDB".to_string(),
                "CONFIG".to_string(),
                "DEBUG".to_string(),
                "SHUTDOWN".to_string(),
            ],
        })
    }

    /// Soket yolu, izin modu, bellek kotası, tahliye politikası ve kapatılan komutları doğrular.
    pub fn validate(&self) -> Result<(), String> {
        validate_safe_identifier("tenant_id", &self.tenant_id)?;
        validate_safe_abs_path("socket_path", &self.socket_path)?;
        if !matches!(self.socket_perm.trim(), "660" | "0660" | "600" | "0600") {
            return Err(format!(
                "Geçersiz Unix soket izin modu '{}': 660 veya 600 beklenir",
                self.socket_perm
            ));
        }
        if !(16..=16384).contains(&self.maxmemory_mb) {
            return Err("maxmemory_mb 16..16384 MiB aralığında olmalıdır".to_string());
        }
        let valid_policies = [
            "noeviction",
            "allkeys-lru",
            "volatile-lru",
            "allkeys-lfu",
            "volatile-lfu",
            "allkeys-random",
            "volatile-random",
            "volatile-ttl",
        ];
        if !valid_policies.contains(&self.maxmemory_policy.as_str()) {
            return Err(format!(
                "Geçersiz Redis maxmemory-policy: {}",
                self.maxmemory_policy
            ));
        }
        for cmd in &self.disabled_commands {
            validate_safe_identifier("disabled_command", cmd)?;
        }
        Ok(())
    }
}

/// İzole Redis yönetici durumu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisInstanceRecord {
    pub spec: RedisInstanceSpec,
    pub redis_conf: String,
    pub acl_rules: String,
    pub systemd_unit: String,
}

/// İzole Redis yöneticisi.
#[derive(Debug, Clone, Default)]
pub struct RedisIsolationManager {
    instances: BTreeMap<String, RedisInstanceRecord>,
}

impl RedisIsolationManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// `redis.conf` ve `users.acl` içeriklerini üretir (TCP port=0 ile yalnızca UDS dinler).
    pub fn render_configs(spec: &RedisInstanceSpec) -> Result<(String, String), String> {
        spec.validate()?;
        let mut rename_lines = String::new();
        for cmd in &spec.disabled_commands {
            rename_lines.push_str(&format!(
                "rename-command {} \"\"\n",
                cmd.to_ascii_uppercase()
            ));
        }

        let perm_normalized = spec.socket_perm.trim().trim_start_matches('0');
        let conf = format!(
            "port 0\n\
unixsocket {sock}\n\
unixsocketperm {perm}\n\
bind 127.0.0.1\n\
protected-mode yes\n\
maxmemory {mem}mb\n\
maxmemory-policy {policy}\n\
save \"\"\n\
appendonly no\n\
aclfile /etc/zmax/redis/{tenant}.acl\n\
{renames}",
            sock = spec.socket_path,
            perm = perm_normalized,
            mem = spec.maxmemory_mb,
            policy = spec.maxmemory_policy,
            tenant = spec.tenant_id,
            renames = rename_lines
        );

        let acl = if spec.require_acl {
            let mut blocked = String::new();
            for cmd in &spec.disabled_commands {
                blocked.push_str(&format!(" -{}", cmd.to_ascii_lowercase()));
            }
            format!(
                "user default off\nuser {tenant} on nopass ~{tenant}:* +@all{blocked}\n",
                tenant = spec.tenant_id,
                blocked = blocked
            )
        } else {
            format!(
                "user {tenant} on nopass ~{tenant}:* +@all\n",
                tenant = spec.tenant_id
            )
        };

        Ok((conf, acl))
    }

    /// Kiracı Redis örneği için izole `systemd` birim dosyasını üretir.
    pub fn render_systemd_unit(spec: &RedisInstanceSpec) -> Result<String, String> {
        spec.validate()?;
        Ok(format!(
            "[Unit]\nDescription=ZMAX İzole Redis ({tenant})\nAfter=network.target\n\n\
[Service]\nUser=redis\nGroup=zmaxadm\nRuntimeDirectory=zmax/redis\nRuntimeDirectoryMode=0750\n\
ExecStart=/usr/bin/redis-server /etc/zmax/redis/{tenant}.conf --supervised systemd\n\
Restart=on-failure\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\n\
MemoryMax={mem}M\n\n\
[Install]\nWantedBy=multi-user.target\n",
            tenant = spec.tenant_id,
            mem = spec.maxmemory_mb.saturating_add(64),
        ))
    }

    pub fn isolate(&mut self, spec: RedisInstanceSpec) -> Result<RedisInstanceRecord, String> {
        let (redis_conf, acl_rules) = Self::render_configs(&spec)?;
        let systemd_unit = Self::render_systemd_unit(&spec)?;
        let rec = RedisInstanceRecord {
            spec: spec.clone(),
            redis_conf,
            acl_rules,
            systemd_unit,
        };
        self.instances.insert(spec.tenant_id, rec.clone());
        Ok(rec)
    }

    pub fn get(&self, tenant_id: &str) -> Option<&RedisInstanceRecord> {
        self.instances.get(tenant_id)
    }

    pub fn remove(&mut self, tenant_id: &str) -> bool {
        self.instances.remove(tenant_id).is_some()
    }

    /// Kiracı izole Redis/Valkey yapılandırmasını (`/etc/zmax/redis/<tenant>.conf` + `.acl`)
    /// ve `systemd` servis birimini canlı Linux sistemine uygular (`shell=false`).
    pub fn apply_redis_instance_live(
        spec: &RedisInstanceSpec,
        dry_run: bool,
    ) -> Result<RedisLiveResult, String> {
        let (redis_conf, acl_rules) = Self::render_configs(spec)?;
        let unit_content = Self::render_systemd_unit(spec)?;
        let conf_path = format!("/etc/zmax/redis/{}.conf", spec.tenant_id);
        let acl_path = format!("/etc/zmax/redis/{}.acl", spec.tenant_id);
        let unit_name = format!("zmax-redis@{}.service", spec.tenant_id);
        let unit_path = format!("/etc/systemd/system/{}", unit_name);

        if dry_run {
            return Ok(RedisLiveResult {
                tenant_id: spec.tenant_id.clone(),
                socket_path: spec.socket_path.clone(),
                conf_path,
                acl_path,
                unit_path,
                unit_name,
                applied: false,
                dry_run: true,
                message: "dry-run: izole Redis UDS conf/acl/systemd dosyaları planlandı".to_string(),
            });
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::create_dir_all("/etc/zmax/redis");
            if let Some(sp) = std::path::Path::new(&spec.socket_path).parent() {
                let _ = std::fs::create_dir_all(sp);
            }
            std::fs::write(&conf_path, &redis_conf)
                .map_err(|e| format!("{} yazılamadı: {}", conf_path, e))?;
            std::fs::write(&acl_path, &acl_rules)
                .map_err(|e| format!("{} yazılamadı: {}", acl_path, e))?;
            let _ = std::fs::set_permissions(&conf_path, std::fs::Permissions::from_mode(0o640));
            let _ = std::fs::set_permissions(&acl_path, std::fs::Permissions::from_mode(0o640));
            std::fs::write(&unit_path, &unit_content)
                .map_err(|e| format!("{} yazılamadı: {}", unit_path, e))?;

            let st_reload = std::process::Command::new("systemctl")
                .arg("daemon-reload")
                .status()
                .map_err(|e| format!("systemctl daemon-reload hatası: {}", e))?;
            if !st_reload.success() {
                return Err(format!("systemctl daemon-reload başarısız: {}", st_reload));
            }
            let st_en = std::process::Command::new("systemctl")
                .args(["enable", "--now", &unit_name])
                .status()
                .map_err(|e| format!("systemctl enable --now {} hatası: {}", unit_name, e))?;
            if !st_en.success() {
                return Err(format!("systemctl enable --now {} başarısız: {}", unit_name, st_en));
            }
            return Ok(RedisLiveResult {
                tenant_id: spec.tenant_id.clone(),
                socket_path: spec.socket_path.clone(),
                conf_path,
                acl_path,
                unit_path,
                unit_name,
                applied: true,
                dry_run: false,
                message: "İzole Redis UDS örneği systemd üzerinden başlatıldı".to_string(),
            });
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&redis_conf, &acl_rules, &unit_content);
            Ok(RedisLiveResult {
                tenant_id: spec.tenant_id.clone(),
                socket_path: spec.socket_path.clone(),
                conf_path,
                acl_path,
                unit_path,
                unit_name,
                applied: false,
                dry_run: false,
                message: "Linux dışı platform: izole Redis yalnız Linux'ta başlatılır".to_string(),
            })
        }
    }
}

/// İzole Redis/Valkey canlı uygulama sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisLiveResult {
    pub tenant_id: String,
    pub socket_path: String,
    pub conf_path: String,
    pub acl_path: String,
    pub unit_path: String,
    pub unit_name: String,
    pub applied: bool,
    pub dry_run: bool,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redis_isolation_renders_uds_only_acl_and_systemd() {
        let mut mgr = RedisIsolationManager::new();
        let spec = RedisInstanceSpec::for_tenant("t_store", 128).unwrap();
        let rec = mgr.isolate(spec).unwrap();
        assert!(rec.redis_conf.contains("port 0"));
        assert!(rec.redis_conf.contains("unixsocket /run/zmax/redis/t_store.sock"));
        assert!(rec.redis_conf.contains("unixsocketperm 660"));
        assert!(rec.redis_conf.contains("rename-command FLUSHALL \"\""));
        assert!(rec.acl_rules.contains("user default off"));
        assert!(rec.acl_rules.contains("-flushall"));
        assert!(rec.systemd_unit.contains("NoNewPrivileges=true"));
    }

    #[test]
    fn test_rejects_invalid_policy_low_memory_and_unsafe_socket() {
        let mut bad = RedisInstanceSpec::for_tenant("t_low", 8).unwrap();
        assert!(bad.validate().is_err());

        bad.maxmemory_mb = 64;
        bad.maxmemory_policy = "invalid-policy".to_string();
        assert!(bad.validate().is_err());

        bad.maxmemory_policy = "allkeys-lru".to_string();
        bad.socket_path = "/run/zmax/redis/bad;rm.sock".to_string();
        assert!(bad.validate().is_err());

        bad.socket_path = "/run/zmax/redis/ok.sock".to_string();
        bad.socket_perm = "777".to_string();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn test_apply_redis_instance_live_dry_run() {
        let spec = RedisInstanceSpec::for_tenant("t_live", 128).unwrap();
        let rep = RedisIsolationManager::apply_redis_instance_live(&spec, true).unwrap();
        assert!(rep.dry_run);
        assert!(!rep.applied);
        assert_eq!(rep.unit_name, "zmax-redis@t_live.service");
        assert!(rep.conf_path.ends_with("/t_live.conf"));
    }
}
