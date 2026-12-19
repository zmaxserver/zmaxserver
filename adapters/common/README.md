# ZMAX Server — Evrensel Çoklu Panel Adaptör Sözleşmesi

Bu dizin, tüm hosting kontrol paneli adaptörlerinin (`plesk`, `cpanel`, `directadmin`, `hestiacp`, `aapanel`) uyması gereken ortak sözleşme ve SSO/Iframe gömme bileşenlerini barındırır.

## Dosyalar

- [`tenant_spec.schema.json`](file:///D:/lunixpanel/projeler/zmaxserver/adapters/common/tenant_spec.schema.json): Tüm panellerden `zmax-isolatord` servisine gönderilecek `TenantSpec` JSON Schema (Draft 2020-12) tanımı.
- [`sso_embed.js`](file:///D:/lunixpanel/projeler/zmaxserver/adapters/common/sso_embed.js): Yönetici (`scope=admin`) ve Müşteri Self-Servis (`scope=tenant:<user>`) yüzleri için `?embed=1` iframe oluşturucu ve `postMessage` yükseklik/tema senkronizasyon köprüsü.

## Güvenlik İlkeleri

1. **Sıfır Shell Enjeksiyonu:** Panel eklentileri kullanıcı girdisiyle asla `exec()`, `shell_exec()`, `system()`, `passthru()` veya `proc_open()` çağırmaz.
2. **İzinli IPC Kanalı:** Tüm izolasyon ve ClamAV komutları `/run/zmax/isolator.sock` (`0660 root:zmaxadm`) Unix Domain Socket üzerinden **JSON-RPC 2.0** (satır sonu `\n` ile ayrılmış) veya sabit/allowlisted `zmax-panelctl` çağrılarıyla yürütülür.
3. **Sıkı Scope İzolasyonu:** Müşteri yüzü yalnızca oturumdaki kullanıcının kendi `tenant:<user>` kapsamına erişebilir; yönetici parametrelerini geçersiz kılamaz.
4. **Sıfır Inline CSS/JS:** Tüm panel şablonları Bootstrap + Semantic HTML (`<header>`, `<nav>`, `<main>`, `<section>`) kullanır; satır içi stil niteliği, olay niteliği veya satır içi betik bloğu içermez.

## `sso_embed.js` Kullanımı

```js
const controller = window.ZmaxSsoEmbed.mount('#zmax-embed-host', {
    baseUrl: 'https://127.0.0.1:7089',
    panel: 'cpanel',
    scope: 'tenant:web101',
    view: 'isolation',
    token: '<imzali-sso-bileti>'
});
```

### Desteklenen `postMessage` Olayları

| Yön | Mesaj Türü (`type`) | Açıklama |
| :--- | :--- | :--- |
| İçerik -> Panel | `zmax:ready` | WebAdmin gömülü görünümü hazır olduğunda tema ve scope bilgisi ister |
| İçerik -> Panel | `zmax:resize` | `height` (360–8000 px) değeriyle iframe yüksekliğini otomatik ayarlar |
| İçerik -> Panel | `zmax:theme-request` | Host panelden güncel açık/koyu tema bilgisini ister |
| Panel -> İçerik | `zmax:theme` | Host paneldeki tema değişikliğini WebAdmin arayüzüne iletir |
| Panel -> İçerik | `zmax:navigate` | Alt görünüm sekmesini değiştirir |
