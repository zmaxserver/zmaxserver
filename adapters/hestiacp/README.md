# ZMAX Server — HestiaCP İnce Adaptörü (`adapters/hestiacp/`)

HestiaCP üzerinde hem sunucu yöneticisi (`admin`) hem de müşteri (`tenant:<user>`) yüzünü sağlar.

## Dosyalar

- `zmax_isolation.php`: `/run/zmax/isolator.sock` üzerinden JSON-RPC 2.0 çağrıları (`tenant.apply`, `tenant.stats`, `clamav.status`, `clamav.scan`) ve `?embed=1` gömülü arayüz.
- `css/hestia-zmax.css` ve `js/hestia-zmax.js`: Bootstrap + Semantic HTML + sıfır inline CSS/JS varlıkları.

## Kurulum

```bash
usermod -aG zmaxadm hestiaweb
zmax-panelctl detect
```
