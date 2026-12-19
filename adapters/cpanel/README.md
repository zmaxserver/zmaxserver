# ZMAX Server — cPanel / WHM İnce Adaptörü (`adapters/cpanel/`)

WHM Yönetici (`whm_plugin.php`) ve cPanel Müşteri Self-Servis (`cpanel_uapi.php`) yüzlerini sağlar.

## Dosyalar

- `zmax_rpc.php`: `/run/zmax/isolator.sock` (`0660 root:zmaxadm`) JSON-RPC 2.0 Unix soket istemcisi ve `TenantSpec` dönüştürücü.
- `whm_plugin.php`: Root/WHM yöneticisi için kiracı LVE/CageFS uygulama, ClamAV tarama/güncelleme, onarım ve gömülü WebAdmin (`scope=admin`) yüzü.
- `cpanel_uapi.php`: Son kullanıcı için kendi `tenant:<user>` kapsamıyla sınırlandırılmış kaynak görünümü, malware taraması ve `?embed=1&scope=tenant:<user>` SSO gömme yüzü.
- `css/cpanel-zmax.css` ve `js/cpanel-zmax.js`: Sıfır inline CSS/JS standardıyla harici varlıklar.

## Güvenlik ve Kurulum

```bash
usermod -aG zmaxadm nobody
zmax-panelctl detect
```

- PHP tarafında hiçbir shell komutu (`exec`, `shell_exec`, `system`, `passthru`, `proc_open`) çağrılmaz.
