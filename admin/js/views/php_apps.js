// ZMax WebAdmin - PHP Selector & Çoklu Dil Uygulama Yöneticisi (php_apps.js)
// U9 Bileşeni: PHP 7.4–8.5 & lsphp kurulumu, uzantı anahtarları, php.ini düzenleyici, Node/Python/Ruby/Go App Manager

(function (window) {
    'use strict';

    const DEFAULT_PHP_VERSIONS = [
        { version: '8.5', package_name: 'lsphp85', status: 'available', installed: false, active_sites: 0, port: 9085, memory_limit: '256M' },
        { version: '8.4', package_name: 'lsphp84', status: 'installed', installed: true, active_sites: 2, port: 9084, memory_limit: '256M' },
        { version: '8.3', package_name: 'lsphp83', status: 'default', installed: true, active_sites: 8, port: 9083, memory_limit: '256M' },
        { version: '8.2', package_name: 'lsphp82', status: 'installed', installed: true, active_sites: 3, port: 9082, memory_limit: '256M' },
        { version: '8.1', package_name: 'lsphp81', status: 'installed', installed: true, active_sites: 1, port: 9081, memory_limit: '192M' },
        { version: '8.0', package_name: 'lsphp80', status: 'available', installed: false, active_sites: 0, port: 9080, memory_limit: '128M' },
        { version: '7.4', package_name: 'lsphp74', status: 'installed', installed: true, active_sites: 1, port: 9074, memory_limit: '128M' }
    ];

    const DEFAULT_EXTENSIONS = [
        { name: 'opcache', category: 'Performans', enabled: true, desc: 'Zend OPcache JIT & Bytecode önbelleği' },
        { name: 'redis', category: 'Önbellek', enabled: true, desc: 'phpredis ikili istemci modülü' },
        { name: 'imagick', category: 'Medya', enabled: true, desc: 'ImageMagick görsel işleme' },
        { name: 'intl', category: 'Yerelleştirme', enabled: true, desc: 'ICU uluslararası biçimlendirme' },
        { name: 'mbstring', category: 'Çekirdek', enabled: true, desc: 'Çok baytlı karakter dizisi desteği' },
        { name: 'curl', category: 'Ağ', enabled: true, desc: 'libcurl HTTP/HTTPS istemcisi' },
        { name: 'zip', category: 'Arşiv', enabled: true, desc: 'ZipArchive okuma/yazma' },
        { name: 'bcmath', category: 'Matematik', enabled: true, desc: 'Yüksek hassasiyetli aritmetik' },
        { name: 'apcu', category: 'Önbellek', enabled: false, desc: 'APCu kullanıcı önbelleği' },
        { name: 'soap', category: 'Protokol', enabled: false, desc: 'SOAP XML servis istemcisi' },
        { name: 'gd', category: 'Medya', enabled: true, desc: 'GD2 grafik ve WebP/AVIF desteği' },
        { name: 'pdo_mysql', category: 'Veritabanı', enabled: true, desc: 'MariaDB / MySQL PDO sürücüsü' }
    ];

    const DEFAULT_INI_PRESET = [
        'memory_limit = 256M',
        'upload_max_filesize = 64M',
        'post_max_size = 64M',
        'max_execution_time = 120',
        'max_input_vars = 3000',
        'opcache.enable = 1',
        'opcache.memory_consumption = 128',
        'expose_php = Off'
    ].join('\n');

    const DEFAULT_APPS = [
        {
            id: 'app_next_api',
            name: 'api-gateway-node',
            runtime: 'nodejs',
            version: '20 LTS',
            domain: 'api.example.com',
            entry: 'dist/server.js',
            port: 3000,
            workers: 2,
            status: 'running',
            mem_mb: 148
        },
        {
            id: 'app_fastapi_ml',
            name: 'uvicorn-worker',
            runtime: 'python',
            version: '3.12',
            domain: 'ml.example.com',
            entry: 'app.main:app',
            port: 8000,
            workers: 4,
            status: 'running',
            mem_mb: 210
        }
    ];

    window.ZMaxViewPhpApps = {
        name: 'ViewPhpApps',
        props: {
            vhosts: { type: Array, default: () => [] },
            tenantScope: { type: String, default: '' },
            t: { type: Function, required: true }
        },
        emits: ['show-notice', 'config-changed'],
        data() {
            return {
                activeSubTab: 'php_versions', // 'php_versions' | 'extensions' | 'php_ini' | 'app_manager'
                loading: false,
                saving: false,
                installingVersion: '',
                selectedPhpVersion: '8.3',
                selectedDomain: '',
                phpVersions: DEFAULT_PHP_VERSIONS.map((v) => ({ ...v })),
                extensions: DEFAULT_EXTENSIONS.map((e) => ({ ...e })),
                iniContent: DEFAULT_INI_PRESET,
                iniStructured: {
                    memory_limit: '256M',
                    upload_max_filesize: '64M',
                    post_max_size: '64M',
                    max_execution_time: 120,
                    max_input_vars: 3000
                },
                apps: DEFAULT_APPS.map((a) => ({ ...a })),
                showAppModal: false,
                appForm: {
                    id: '',
                    name: '',
                    runtime: 'nodejs',
                    version: '20 LTS',
                    domain: '',
                    entry: 'server.js',
                    port: 3001,
                    workers: 1
                }
            };
        },
        computed: {
            installedVersions() {
                return this.phpVersions.filter((v) => v.installed);
            },
            scopedVhosts() {
                if (!this.tenantScope) return this.vhosts;
                return this.vhosts.filter((v) => !v.tenant_user || v.tenant_user === this.tenantScope);
            }
        },
        async mounted() {
            await this.refreshAll();
        },
        methods: {
            async refreshAll() {
                if (!window.ZMaxApiClient) return;
                this.loading = true;
                try {
                    const [vers, exts, ini, appsRes] = await Promise.all([
                        window.ZMaxApiClient.getPhpVersions(),
                        window.ZMaxApiClient.getPhpExtensions(this.selectedPhpVersion, this.selectedDomain),
                        window.ZMaxApiClient.getPhpIni(this.selectedPhpVersion, this.selectedDomain),
                        window.ZMaxApiClient.getRuntimeApps()
                    ]);
                    if (vers && vers.ok && Array.isArray(vers.versions) && vers.versions.length) {
                        this.phpVersions = vers.versions;
                    }
                    if (exts && exts.ok && Array.isArray(exts.extensions) && exts.extensions.length) {
                        this.extensions = exts.extensions;
                    }
                    if (ini && ini.ok && typeof ini.content === 'string') {
                        this.iniContent = ini.content;
                    }
                    if (appsRes && appsRes.ok && Array.isArray(appsRes.apps)) {
                        this.apps = appsRes.apps;
                    }
                } catch (_) {
                } finally {
                    this.loading = false;
                }
            },
            async loadVersionContext() {
                if (!window.ZMaxApiClient) return;
                try {
                    const [exts, ini] = await Promise.all([
                        window.ZMaxApiClient.getPhpExtensions(this.selectedPhpVersion, this.selectedDomain),
                        window.ZMaxApiClient.getPhpIni(this.selectedPhpVersion, this.selectedDomain)
                    ]);
                    if (exts && exts.ok && Array.isArray(exts.extensions) && exts.extensions.length) {
                        this.extensions = exts.extensions;
                    }
                    if (ini && ini.ok && typeof ini.content === 'string') {
                        this.iniContent = ini.content;
                    }
                } catch (_) {}
            },
            async installPhp(ver) {
                if (this.installingVersion) return;
                this.installingVersion = ver.version;
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.installPhpVersion(ver.version);
                    }
                    ver.installed = true;
                    ver.status = 'installed';
                    this.$emit('show-notice', `${ver.package_name} (PHP ${ver.version}) kurulumu tamamlandı.`);
                    this.$emit('config-changed', `PHP ${ver.version} işleyici havuzu eklendi.`);
                } catch (_) {
                    this.$emit('show-notice', `PHP ${ver.version} kurulum isteği sırasında hata oluştu.`);
                } finally {
                    this.installingVersion = '';
                }
            },
            setDefaultPhp(ver) {
                this.phpVersions.forEach((item) => {
                    if (item.installed) {
                        item.status = item.version === ver.version ? 'default' : 'installed';
                    }
                });
                this.selectedPhpVersion = ver.version;
                this.$emit('show-notice', `Varsayılan sunucu PHP sürümü ${ver.version} (${ver.package_name}) olarak ayarlandı.`);
                this.$emit('config-changed');
            },
            async toggleExtension(ext) {
                ext.enabled = !ext.enabled;
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.togglePhpExtension({
                            version: this.selectedPhpVersion,
                            domain: this.selectedDomain,
                            extension: ext.name,
                            enabled: ext.enabled
                        });
                    }
                    this.$emit('show-notice', `PHP ${this.selectedPhpVersion} — ${ext.name} ${ext.enabled ? 'etkinleştirildi' : 'devre dışı bırakıldı'}.`);
                    this.$emit('config-changed');
                } catch (_) {
                    this.$emit('show-notice', `${ext.name} uzantı ayarı yerel olarak güncellendi.`);
                }
            },
            applyStructuredToIni() {
                const lines = [
                    `memory_limit = ${this.iniStructured.memory_limit}`,
                    `upload_max_filesize = ${this.iniStructured.upload_max_filesize}`,
                    `post_max_size = ${this.iniStructured.post_max_size}`,
                    `max_execution_time = ${this.iniStructured.max_execution_time}`,
                    `max_input_vars = ${this.iniStructured.max_input_vars}`,
                    'opcache.enable = 1',
                    'expose_php = Off'
                ];
                this.iniContent = lines.join('\n');
                this.$emit('show-notice', 'Hızlı php.ini değerleri editöre aktarıldı.');
            },
            async saveIni() {
                this.saving = true;
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.savePhpIni({
                            version: this.selectedPhpVersion,
                            domain: this.selectedDomain,
                            content: this.iniContent
                        });
                    }
                    this.$emit('show-notice', `PHP ${this.selectedPhpVersion} php.ini yapılandırması kaydedildi.`);
                    this.$emit('config-changed', 'php.ini güncellendi (Graceful Reload önerilir).');
                } catch (_) {
                    this.$emit('show-notice', 'php.ini kaydedilirken hata oluştu.');
                } finally {
                    this.saving = false;
                }
            },
            openCreateAppModal() {
                this.appForm = {
                    id: 'app_' + Date.now().toString(36),
                    name: '',
                    runtime: 'nodejs',
                    version: '20 LTS',
                    domain: this.scopedVhosts[0] ? this.scopedVhosts[0].domain : '',
                    entry: 'dist/index.js',
                    port: 3001,
                    workers: 1
                };
                this.showAppModal = true;
            },
            async saveApp() {
                if (!this.appForm.name || !this.appForm.port) return;
                this.saving = true;
                const payload = { ...this.appForm, status: 'running', mem_mb: 64 };
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.saveRuntimeApp(payload);
                    }
                    this.apps.push(payload);
                    this.showAppModal = false;
                    this.$emit('show-notice', `${payload.name} (${payload.runtime}) uygulaması başlatıldı.`);
                    this.$emit('config-changed');
                } catch (_) {
                    this.$emit('show-notice', 'Uygulama kaydedilirken hata oluştu.');
                } finally {
                    this.saving = false;
                }
            },
            async controlApp(app, action) {
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.controlRuntimeApp(app.id, action);
                    }
                    if (action === 'stop') app.status = 'stopped';
                    else if (action === 'start' || action === 'restart') app.status = 'running';
                    this.$emit('show-notice', `${app.name}: ${action} komutu uygulandı.`);
                } catch (_) {}
            },
            async deleteApp(app) {
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.deleteRuntimeApp(app.id);
                    }
                    this.apps = this.apps.filter((x) => x.id !== app.id);
                    this.$emit('show-notice', `${app.name} uygulaması kaldırıldı.`);
                } catch (_) {}
            },
            runtimeBadgeClass(rt) {
                const r = String(rt || '').toLowerCase();
                if (r === 'nodejs') return 'status-active';
                if (r === 'python') return 'zmax-badge-info';
                if (r === 'go') return 'status-orange';
                return 'status-warning';
            }
        },
        template: `
            <div class="php-apps-view">
                <!-- Üst Sekme Başlığı -->
                <div class="panel-card mb-3">
                    <div class="panel-header mb-0 pb-0 border-0">
                        <div>
                            <h3 class="panel-title">
                                <svg class="icon panel-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                    <polyline points="16 18 22 12 16 6"></polyline>
                                    <polyline points="8 6 2 12 8 18"></polyline>
                                </svg>
                                <span>{{ t('php_apps_title') || 'PHP Selector (7.4–8.5) & Çoklu Dil Uygulama Yöneticisi' }}</span>
                            </h3>
                            <p class="panel-subtitle">{{ t('php_apps_desc') || 'LSPHP kurulumu, alan adı bazlı PHP uzantıları, php.ini ve Node.js / Python / Ruby / Go süreçleri.' }}</p>
                        </div>
                        <div class="nav-subtabs d-flex flex-wrap gap-1">
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'php_versions' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'php_versions'">
                                PHP Sürümleri ({{ installedVersions.length }}/{{ phpVersions.length }})
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'extensions' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'extensions'">
                                Uzantılar ({{ extensions.filter(e => e.enabled).length }})
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'php_ini' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'php_ini'">
                                php.ini Düzenleyici
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'app_manager' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'app_manager'">
                                Node / Python / Ruby / Go ({{ apps.length }})
                            </button>
                        </div>
                    </div>
                </div>

                <!-- 1. PHP SÜRÜMLERİ & LSPHP KURULUMU -->
                <div v-if="activeSubTab === 'php_versions'" class="panel-card">
                    <div class="panel-header">
                        <h4 class="panel-title"><span>LSPHP Sürüm Havuzu (7.4 – 8.5)</span></h4>
                        <button type="button" class="btn-zmax btn-ghost btn-sm-compact" :disabled="loading" @click="refreshAll">
                            {{ loading ? 'Taranıyor...' : 'Yenile' }}
                        </button>
                    </div>
                    <div class="table-responsive">
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>Sürüm</th>
                                    <th>Paket / SAPI</th>
                                    <th>LSAPI Portu</th>
                                    <th>Aktif Site</th>
                                    <th>Durum</th>
                                    <th class="text-end">İşlem</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-for="ver in phpVersions" :key="ver.version">
                                    <td><strong class="text-white-custom">PHP {{ ver.version }}</strong></td>
                                    <td><code>{{ ver.package_name }}</code></td>
                                    <td><code>127.0.0.1:{{ ver.port }}</code></td>
                                    <td>{{ ver.active_sites }}</td>
                                    <td>
                                        <span v-if="ver.status === 'default'" class="status-capsule status-active">Varsayılan</span>
                                        <span v-else-if="ver.installed" class="status-capsule status-orange">Kurulu</span>
                                        <span v-else class="status-capsule">Kurulabilir</span>
                                    </td>
                                    <td class="text-end">
                                        <div class="d-inline-flex gap-1">
                                            <button v-if="!ver.installed" type="button" class="btn-zmax btn-orange btn-sm-compact" :disabled="installingVersion === ver.version" @click="installPhp(ver)">
                                                {{ installingVersion === ver.version ? 'Kuruluyor...' : 'LSPHP Kur' }}
                                            </button>
                                            <button v-if="ver.installed && ver.status !== 'default'" type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="setDefaultPhp(ver)">
                                                Varsayılan Yap
                                            </button>
                                            <button v-if="ver.installed" type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="selectedPhpVersion = ver.version; activeSubTab = 'extensions'; loadVersionContext()">
                                                Uzantılar
                                            </button>
                                        </div>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- 2. PHP UZANTI ANAHTARLARI -->
                <div v-if="activeSubTab === 'extensions'" class="panel-card">
                    <div class="panel-header">
                        <div>
                            <h4 class="panel-title"><span>PHP {{ selectedPhpVersion }} Uzantı Yönetimi</span></h4>
                            <p class="panel-subtitle">Seçili PHP sürümü ve isteğe bağlı alan adı için modül anahtarları.</p>
                        </div>
                        <div class="d-flex flex-wrap gap-2">
                            <select v-model="selectedPhpVersion" @change="loadVersionContext" class="zmax-input zmax-input-sm">
                                <option v-for="v in installedVersions" :key="v.version" :value="v.version">PHP {{ v.version }}</option>
                            </select>
                            <select v-model="selectedDomain" @change="loadVersionContext" class="zmax-input zmax-input-sm">
                                <option value="">Global (Tüm Siteler)</option>
                                <option v-for="vh in scopedVhosts" :key="vh.domain" :value="vh.domain">{{ vh.domain }}</option>
                            </select>
                        </div>
                    </div>
                    <div class="zmax-toggle-grid">
                        <div v-for="ext in extensions" :key="ext.name" class="zmax-switch-tile">
                            <div>
                                <div class="fw-bold text-white-custom"><code>{{ ext.name }}</code></div>
                                <div class="small text-muted-custom">{{ ext.category }}</div>
                            </div>
                            <div class="form-check form-switch m-0">
                                <input class="form-check-input" type="checkbox" :checked="ext.enabled" @change="toggleExtension(ext)" :aria-label="ext.name">
                            </div>
                        </div>
                    </div>
                </div>

                <!-- 3. PHP.INI DÜZENLEYİCİ -->
                <div v-if="activeSubTab === 'php_ini'" class="panel-card">
                    <div class="panel-header">
                        <div>
                            <h4 class="panel-title"><span>PHP {{ selectedPhpVersion }} — php.ini Yapılandırması</span></h4>
                            <p class="panel-subtitle">Kiracı ve sürüm bazlı php.ini yönergelerini doğrudan düzenleyin.</p>
                        </div>
                        <div class="d-flex flex-wrap gap-2">
                            <select v-model="selectedPhpVersion" @change="loadVersionContext" class="zmax-input zmax-input-sm">
                                <option v-for="v in installedVersions" :key="v.version" :value="v.version">PHP {{ v.version }}</option>
                            </select>
                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="applyStructuredToIni">Hızlı Değerleri Uygula</button>
                        </div>
                    </div>

                    <div class="row g-2 mb-3">
                        <div class="col-6 col-md-3">
                            <label class="form-label small text-muted-custom">memory_limit</label>
                            <input type="text" v-model="iniStructured.memory_limit" class="zmax-input w-100">
                        </div>
                        <div class="col-6 col-md-3">
                            <label class="form-label small text-muted-custom">upload_max_filesize</label>
                            <input type="text" v-model="iniStructured.upload_max_filesize" class="zmax-input w-100">
                        </div>
                        <div class="col-6 col-md-3">
                            <label class="form-label small text-muted-custom">post_max_size</label>
                            <input type="text" v-model="iniStructured.post_max_size" class="zmax-input w-100">
                        </div>
                        <div class="col-6 col-md-3">
                            <label class="form-label small text-muted-custom">max_execution_time</label>
                            <input type="number" v-model.number="iniStructured.max_execution_time" class="zmax-input w-100">
                        </div>
                    </div>

                    <textarea v-model="iniContent" rows="10" class="zmax-input zmax-code-editor w-100 mb-3"></textarea>
                    <div class="d-flex justify-content-end gap-2">
                        <button type="button" class="btn-zmax btn-orange" :disabled="saving" @click="saveIni">
                            {{ saving ? 'Kaydediliyor...' : 'php.ini Kaydet' }}
                        </button>
                    </div>
                </div>

                <!-- 4. NODE / PYTHON / RUBY / GO APP MANAGER -->
                <div v-if="activeSubTab === 'app_manager'" class="panel-card">
                    <div class="panel-header">
                        <div>
                            <h4 class="panel-title"><span>Node.js / Python / Ruby / Go Uygulama Yöneticisi</span></h4>
                            <p class="panel-subtitle">Reverse proxy + systemd/cgroups v2 izole uygulama süreçleri.</p>
                        </div>
                        <button type="button" class="btn-zmax btn-orange btn-sm-compact" @click="openCreateAppModal">
                            + Yeni Uygulama Ekle
                        </button>
                    </div>

                    <div class="table-responsive">
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>Uygulama</th>
                                    <th>Çalışma Zamanı</th>
                                    <th>Domain</th>
                                    <th>Giriş / Port</th>
                                    <th>Bellek / İşçi</th>
                                    <th>Durum</th>
                                    <th class="text-end">Kontrol</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-if="!apps.length">
                                    <td colspan="7" class="text-center text-muted-custom py-4">Henüz kayıtlı uygulama bulunmuyor.</td>
                                </tr>
                                <tr v-for="app in apps" :key="app.id">
                                    <td><strong class="text-white-custom">{{ app.name }}</strong></td>
                                    <td><span class="status-capsule" :class="runtimeBadgeClass(app.runtime)">{{ app.runtime }} {{ app.version }}</span></td>
                                    <td>{{ app.domain || '-' }}</td>
                                    <td><code>{{ app.entry }}</code> · <code>:{{ app.port }}</code></td>
                                    <td>{{ app.mem_mb || 0 }} MB · {{ app.workers }} worker</td>
                                    <td>
                                        <span class="status-capsule" :class="app.status === 'running' ? 'status-active' : 'status-danger'">
                                            {{ app.status === 'running' ? 'Çalışıyor' : 'Durduruldu' }}
                                        </span>
                                    </td>
                                    <td class="text-end">
                                        <div class="d-inline-flex gap-1">
                                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="controlApp(app, 'restart')">Yeniden Başlat</button>
                                            <button v-if="app.status === 'running'" type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="controlApp(app, 'stop')">Durdur</button>
                                            <button v-else type="button" class="btn-zmax btn-green-zmax btn-sm-compact" @click="controlApp(app, 'start')">Başlat</button>
                                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact text-danger" @click="deleteApp(app)">✕</button>
                                        </div>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Uygulama Ekleme Modalı -->
                <div v-if="showAppModal" class="d-flex align-items-center justify-content-center p-3 zmax-modal-backdrop-scroll" @click.self="showAppModal = false">
                    <div class="panel-card w-100 mb-0 zmax-modal-card zmax-modal-md">
                        <div class="panel-header">
                            <h3 class="panel-title"><span>Yeni Uygulama Oluştur</span></h3>
                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="showAppModal = false">✕</button>
                        </div>
                        <form @submit.prevent="saveApp">
                            <div class="row g-2 mb-3">
                                <div class="col-6">
                                    <label class="form-label small text-muted-custom">Uygulama Adı</label>
                                    <input type="text" v-model="appForm.name" required class="zmax-input w-100" placeholder="api-service">
                                </div>
                                <div class="col-6">
                                    <label class="form-label small text-muted-custom">Çalışma Zamanı</label>
                                    <select v-model="appForm.runtime" class="zmax-input w-100">
                                        <option value="nodejs">Node.js (PM2 / Cluster)</option>
                                        <option value="python">Python (ASGI / Gunicorn)</option>
                                        <option value="ruby">Ruby (Puma / Rack)</option>
                                        <option value="go">Go (Binary Service)</option>
                                    </select>
                                </div>
                            </div>
                            <div class="row g-2 mb-3">
                                <div class="col-6">
                                    <label class="form-label small text-muted-custom">Sürüm</label>
                                    <input type="text" v-model="appForm.version" class="zmax-input w-100" placeholder="20 LTS / 3.12">
                                </div>
                                <div class="col-6">
                                    <label class="form-label small text-muted-custom">Bağlı Alan Adı</label>
                                    <input type="text" v-model="appForm.domain" class="zmax-input w-100" placeholder="app.example.com">
                                </div>
                            </div>
                            <div class="row g-2 mb-4">
                                <div class="col-6">
                                    <label class="form-label small text-muted-custom">Giriş Dosyası / Komut</label>
                                    <input type="text" v-model="appForm.entry" required class="zmax-input w-100" placeholder="dist/server.js">
                                </div>
                                <div class="col-3">
                                    <label class="form-label small text-muted-custom">Port</label>
                                    <input type="number" v-model.number="appForm.port" required min="1024" max="65535" class="zmax-input w-100">
                                </div>
                                <div class="col-3">
                                    <label class="form-label small text-muted-custom">İşçi</label>
                                    <input type="number" v-model.number="appForm.workers" min="1" max="32" class="zmax-input w-100">
                                </div>
                            </div>
                            <div class="d-flex justify-content-end gap-2 pt-2 border-top border-separator">
                                <button type="button" class="btn-zmax btn-ghost" @click="showAppModal = false">{{ t('btn_cancel') }}</button>
                                <button type="submit" class="btn-zmax btn-orange" :disabled="saving">{{ t('btn_save') }}</button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        `
    };
})(window);
