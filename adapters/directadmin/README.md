# ZMAX Server — DirectAdmin İnce Adaptörü (`adapters/directadmin/`)

DirectAdmin için Yönetici (`admin_index.html`) ve Müşteri (`user_index.html`) yüzlerini sağlar.

## Dosyalar

- `admin_index.html`: Sunucu yöneticisi için tam erişimli görünüm ve `scope=admin` SSO gömme.
- `user_index.html`: Müşteri self-servis görünümü (`?embed=1&scope=tenant:<user>`).
- `scripts/rpc_bridge.sh`: Kullanıcı girdisini katı regex ile doğrulayan ve yalnızca sabit/allowlisted `zmax-panelctl` alt komutlarını (`detect`, `apply`, `remove`, `stats`, `repair`) çağıran köprü betiği.
- `assets/css/da-zmax.css` ve `assets/js/da-zmax.js`: Sıfır inline CSS/JS varlıkları.

## Kurulum

```bash
usermod -aG zmaxadm diradmin
zmax-panelctl detect
```
