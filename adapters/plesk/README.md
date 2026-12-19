# ZMAX Server — Plesk Obsidian İnce Adaptörü (`adapters/plesk/`)

Plesk Obsidian için hem Sunucu Yöneticisi (Root/Admin) hem de Müşteri/Abonelik Self-Servis (`?embed=1&scope=tenant:<user>`) yüzünü destekleyen ince adaptördür.

## Bileşenler

- `plib/library/IsolationClient.php`: `/run/zmax/isolator.sock` (`0660 root:zmaxadm`) JSON-RPC 2.0 Unix soket istemcisi (`tenant.apply`, `tenant.remove`, `tenant.stats`, `clamav.status`, `clamav.scan`, `clamav.update`, `lvetop.sample`, `events.tail`).
- `plib/library/VHostManager.php`: Plesk alan adlarını `/etc/zmax/conf/vhosts/<domain>.toml` dosyalarına ve `TenantSpec` JSON-RPC 2.0 nesnelerine dönüştürür.
- `plib/controllers/SecurityController.php`: OWASP CRS v3.3 + Token Bucket + canlı ClamAV durumu ve tarama uçları.
- `htdocs/css/plesk-zmax.css` ve `htdocs/js/plesk-zmax.js`: Sıfır inline CSS/JS standardıyla harici arayüz ve `ZmaxSsoEmbed` entegrasyonu.

## Kurulum ve Grup Yetkisi

```bash
usermod -aG zmaxadm psaadm
zmax-panelctl detect
```

## Güvenlik

- PHP katmanında `exec()`, `shell_exec()`, `system()`, `passthru()` veya `proc_open()` kullanılmaz.
- Tüm kiracı kullanıcı adları (`root`, `nobody` vb. yasaklı hesaplar hariç) ve dosya yolları (`..` traversal hariç) gönderilmeden önce doğrulanır.
