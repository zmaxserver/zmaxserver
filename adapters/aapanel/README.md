# ZMAX Server — aaPanel / btPanel İnce Adaptörü (`adapters/aapanel/`)

aaPanel ve btPanel için Python Unix soket JSON-RPC 2.0 köprüsü ve Semantic HTML/Bootstrap arayüzüdür.

## Dosyalar

- `zmax_isolation_main.py`: `socket.AF_UNIX` ile doğrudan `/run/zmax/isolator.sock` üzerinden `tenant.apply`, `clamav.status`, `clamav.scan`, `lvetop.sample` ve `events.tail` çağrılarını yürütür.
- `index.html`, `static/css/aapanel-zmax.css`, `static/js/aapanel-zmax.js`: Sıfır inline CSS/JS standardıyla Yönetici (`scope=admin`) ve Müşteri (`?scope=tenant:<user>`) gömme desteği.

## Güvenlik

- `os.system` veya `subprocess(..., shell=True)` kullanılmaz.
- `www` veya kiracı kullanıcıları katı regex ve path-traversal doğrulamasından geçer.
