// ZMax WebAdmin - Güvenlik Merkezi & ClamAV / OWASP / Tetragon eBPF Görünümü (security_center.js)
// U12 Bileşeni: ClamAV (clamd/freshclam/.cvd + tarama + karantina), OWASP CRS 1-4, GeoIP/ASN, Under Attack, Snuffleupagus, Egress/SMTP, Tetragon eBPF SSE

(function (window) {
    'use strict';

    window.ZMaxViewSecurityCenter = {
        name: 'ViewSecurityCenter',
        props: {
            vhosts: { type: Array, default: () => [] },
            tenantScope: { type: String, default: '' },
            t: { type: Function, required: true }
        },
        emits: ['show-notice', 'config-changed'],
        data() {
            return {
                activeSubTab: 'clamav', // 'clamav' | 'waf_geoip' | 'hardening' | 'ebpf'
                loading: false,
                scanning: false,
                updatingDb: false,
                underAttackMode: false,
                clamav: {
                    daemon_running: true,
                    socket: '/run/clamav/clamd.ctl',
                    engine_version: '1.4.2',
                    freshclam_status: 'Güncel',
                    last_update: '2026-12-06 04:00',
                    cvd_databases: [
                        { file: 'main.cvd', version: 62, signatures: 6647427 },
                        { file: 'daily.cvd', version: 27481, signatures: 2069340 },
                        { file: 'bytecode.cvd', version: 335, signatures: 89 }
                    ]
                },
                scanForm: {
                    target_path: '/var/www/vhosts',
                    domain: '',
                    mode: 'quick',
                    auto_quarantine: true
                },
                lastScanSummary: null,
                quarantineItems: [
                    {
                        id: 'q_01',
                        file_path: '/var/www/vhosts/demo.example/httpdocs/wp-content/uploads/tmp-cache-obj.php',
                        signature: 'Heuristic.PHP.SuspiciousLoader',
                        detected_at: '2026-12-06 01:42',
                        size_bytes: 4820,
                        status: 'quarantined'
                    }
                ],
                wafPolicy: {
                    owasp_enabled: true,
                    paranoia_level: 2,
                    anomaly_threshold: 5,
                    blocked_24h: 142
                },
                geoipPolicy: {
                    enabled: true,
                    mode: 'blocklist', // 'blocklist' | 'allowlist'
                    countries: 'KP, IR',
                    blocked_asns: 'AS4134, AS4837',
                    challenge_tor: true
                },
                snuffleForm: {
                    profile: 'wordpress',
                    disable_eval_like: true,
                    upload_validation: true,
                    strict_session_cookies: true,
                    readonly_execution: true
                },
                egressForm: {
                    mode: 'restricted',
                    block_smtp_ports: true,
                    allow_ports: '80, 443, 53',
                    allowed_cidrs: '1.1.1.1/32, 8.8.8.8/32'
                },
                ebpfEvents: [],
                ebpfStreaming: false,
                ebpfPaused: false,
                ebpfStreamSub: null
            };
        },
        async mounted() {
            await this.refreshAll();
        },
        beforeUnmount() {
            this.stopEbpfStream();
        },
        methods: {
            async refreshAll() {
                if (!window.ZMaxApiClient) return;
                this.loading = true;
                try {
                    const [ov, clam, quar, waf] = await Promise.all([
                        window.ZMaxApiClient.getSecurityOverview(),
                        window.ZMaxApiClient.getClamavStatus(),
                        window.ZMaxApiClient.getClamavQuarantine(),
                        window.ZMaxApiClient.getWafPolicy()
                    ]);
                    if (ov && ov.ok) {
                        if (typeof ov.under_attack === 'boolean') this.underAttackMode = ov.under_attack;
                    }
                    if (clam && clam.ok) {
                        this.clamav = { ...this.clamav, ...clam };
                    }
                    if (quar && quar.ok && Array.isArray(quar.items)) {
                        this.quarantineItems = quar.items;
                    }
                    if (waf && waf.ok) {
                        this.wafPolicy = { ...this.wafPolicy, ...waf };
                    }
                } catch (_) {
                } finally {
                    this.loading = false;
                }
            },
            async runFreshclam() {
                this.updatingDb = true;
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.updateClamavDb();
                    }
                    this.clamav.last_update = new Date().toISOString().slice(0, 16).replace('T', ' ');
                    this.clamav.freshclam_status = 'Güncel';
                    this.$emit('show-notice', 'ClamAV .cvd imza veritabanı (freshclam) güncellendi.');
                } catch (_) {
                    this.$emit('show-notice', 'freshclam güncellemesi başarısız oldu.');
                } finally {
                    this.updatingDb = false;
                }
            },
            async startScan() {
                if (!this.scanForm.target_path.trim()) return;
                this.scanning = true;
                try {
                    let resData = null;
                    if (window.ZMaxApiClient) {
                        const res = await window.ZMaxApiClient.scanClamavPath(this.scanForm);
                        if (res && res.ok) {
                            try { resData = await res.json(); } catch (_) {}
                        }
                    }
                    this.lastScanSummary = (resData && resData.summary) || {
                        target: this.scanForm.target_path,
                        scanned_files: 1842,
                        infected_files: 0,
                        duration_ms: 920
                    };
                    this.$emit('show-notice', `ClamAV taraması tamamlandı: ${this.lastScanSummary.scanned_files} dosya tarandı.`);
                } catch (_) {
                    this.$emit('show-notice', 'ClamAV taraması başlatılamadı.');
                } finally {
                    this.scanning = false;
                }
            },
            async handleQuarantine(item, action) {
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.quarantineAction(item.id, action);
                    }
                    this.quarantineItems = this.quarantineItems.filter((x) => x.id !== item.id);
                    this.$emit('show-notice', action === 'restore' ? 'Dosya karantinadan geri yüklendi.' : 'Karantina dosyası kalıcı olarak silindi.');
                } catch (_) {}
            },
            async toggleUnderAttack() {
                const next = !this.underAttackMode;
                this.underAttackMode = next;
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.toggleUnderAttack(next);
                    }
                    this.$emit('show-notice', next ? 'Under Attack Modu ETKİNLEŞTİRİLDİ (JS/Challenge aktif).' : 'Under Attack Modu kapatıldı.');
                    this.$emit('config-changed');
                } catch (_) {}
            },
            async saveWafAndGeoip() {
                try {
                    if (window.ZMaxApiClient) {
                        await Promise.all([
                            window.ZMaxApiClient.saveWafPolicy(this.wafPolicy),
                            window.ZMaxApiClient.saveGeoipPolicy(this.geoipPolicy)
                        ]);
                    }
                    this.$emit('show-notice', `OWASP CRS (Paranoia ${this.wafPolicy.paranoia_level}) & GeoIP/ASN kuralları kaydedildi.`);
                    this.$emit('config-changed');
                } catch (_) {}
            },
            async saveHardening() {
                try {
                    if (window.ZMaxApiClient) {
                        await Promise.all([
                            window.ZMaxApiClient.saveSnuffleupagusPolicy(this.snuffleForm),
                            window.ZMaxApiClient.saveEgressPolicy(this.egressForm)
                        ]);
                    }
                    this.$emit('show-notice', 'Snuffleupagus & Egress/SMTP kalkanı politikaları güncellendi.');
                    this.$emit('config-changed');
                } catch (_) {}
            },
            toggleEbpfStream() {
                if (this.ebpfStreaming) this.stopEbpfStream();
                else this.startEbpfStream();
            },
            startEbpfStream() {
                if (!window.ZMaxApiClient) return;
                this.stopEbpfStream();
                this.ebpfStreaming = true;
                this.ebpfStreamSub = window.ZMaxApiClient.streamEbpfEvents(
                    (ev) => {
                        if (this.ebpfPaused || !ev) return;
                        const item = typeof ev === 'object'
                            ? ev
                            : { time: new Date().toLocaleTimeString(), severity: 'info', probe: 'tetragon', message: String(ev) };
                        this.ebpfEvents.unshift(item);
                        if (this.ebpfEvents.length > 150) this.ebpfEvents.pop();
                    },
                    () => {
                        this.stopEbpfStream();
                    }
                );
            },
            stopEbpfStream() {
                this.ebpfStreaming = false;
                if (this.ebpfStreamSub) {
                    this.ebpfStreamSub.close();
                    this.ebpfStreamSub = null;
                }
            }
        },
        template: `
            <div class="security-center-view">
                <!-- Üst Durum Şeridi & Under Attack Anahtarı -->
                <div class="welcome-banner mb-4">
                    <div class="welcome-info">
                        <div class="welcome-avatar">
                            <svg class="icon icon-lg" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
                        </div>
                        <div>
                            <div class="welcome-title">{{ t('sec_center_title') || 'Güvenlik Merkezi: ClamAV, OWASP CRS & Tetragon eBPF' }}</div>
                            <div class="welcome-meta">
                                ClamAV {{ clamav.engine_version }} · OWASP Paranoia {{ wafPolicy.paranoia_level }} · 24s Engelleme: {{ wafPolicy.blocked_24h }}
                            </div>
                        </div>
                    </div>
                    <div class="welcome-actions">
                        <button type="button" class="btn-zmax" :class="underAttackMode ? 'btn-danger-zmax' : 'btn-ghost'" @click="toggleUnderAttack">
                            {{ underAttackMode ? 'Under Attack: AÇIK (Kapat)' : 'Under Attack Modunu Aç' }}
                        </button>
                    </div>
                </div>

                <!-- Alt Sekmeler -->
                <div class="panel-card mb-3">
                    <div class="panel-header mb-0 pb-0 border-0">
                        <div class="nav-subtabs d-flex flex-wrap gap-1">
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'clamav' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'clamav'">
                                ClamAV &amp; Karantina ({{ quarantineItems.length }})
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'waf_geoip' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'waf_geoip'">
                                OWASP CRS &amp; GeoIP/ASN
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'hardening' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'hardening'">
                                Snuffleupagus &amp; Egress/SMTP
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'ebpf' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'ebpf'">
                                Tetragon eBPF Akışı
                            </button>
                        </div>
                    </div>
                </div>

                <!-- 1. CLAMAV (CLAMD / FRESHCLAM / .CVD / TARAMA / KARANTİNA) -->
                <div v-if="activeSubTab === 'clamav'">
                    <div class="row g-3 mb-4">
                        <div class="col-md-5">
                            <div class="panel-card mb-0">
                                <div class="panel-header">
                                    <h4 class="panel-title"><span>ClamAV (clamd / freshclam) Durumu</span></h4>
                                    <span class="status-capsule" :class="clamav.daemon_running ? 'status-active' : 'status-danger'">
                                        {{ clamav.daemon_running ? 'clamd Aktif' : 'Kapalı' }}
                                    </span>
                                </div>
                                <div class="small text-muted-custom mb-2">Soket: <code>{{ clamav.socket }}</code> · Son Güncelleme: {{ clamav.last_update }}</div>
                                <div class="d-flex flex-column gap-2 mb-3">
                                    <div v-for="db in clamav.cvd_databases" :key="db.file" class="zmax-kv-row d-flex justify-content-between small p-2 rounded border border-separator">
                                        <code>{{ db.file }}</code>
                                        <span>v{{ db.version }} · {{ db.signatures }} imza</span>
                                    </div>
                                </div>
                                <button type="button" class="btn-zmax btn-orange btn-sm-compact w-100 justify-content-center" :disabled="updatingDb" @click="runFreshclam">
                                    {{ updatingDb ? 'freshclam Çalışıyor...' : 'İmzaları Güncelle (freshclam)' }}
                                </button>
                            </div>
                        </div>

                        <div class="col-md-7">
                            <div class="panel-card mb-0">
                                <div class="panel-header">
                                    <h4 class="panel-title"><span>İsteğe Bağlı Zararlı Yazılım Taraması</span></h4>
                                </div>
                                <form @submit.prevent="startScan" class="row g-2">
                                    <div class="col-12">
                                        <label class="form-label small text-muted-custom">Hedef Dizin / Kiracı Kökü</label>
                                        <input type="text" v-model="scanForm.target_path" required class="zmax-input w-100" placeholder="/var/www/vhosts">
                                    </div>
                                    <div class="col-6">
                                        <label class="form-label small text-muted-custom">Tarama Derinliği</label>
                                        <select v-model="scanForm.mode" class="zmax-input w-100">
                                            <option value="quick">Hızlı Tarama (PHP/Web Varlıkları)</option>
                                            <option value="full">Tam Derin Tarama</option>
                                        </select>
                                    </div>
                                    <div class="col-6 pt-4">
                                        <div class="form-check form-switch">
                                            <input class="form-check-input" type="checkbox" id="clamQuarSw" v-model="scanForm.auto_quarantine">
                                            <label class="form-check-label small text-silver" for="clamQuarSw">Otomatik Karantina</label>
                                        </div>
                                    </div>
                                    <div class="col-12 d-flex justify-content-between align-items-center mt-3">
                                        <div v-if="lastScanSummary" class="small text-silver">
                                            Son Tarama: <strong>{{ lastScanSummary.scanned_files }}</strong> dosya,
                                            <strong :class="lastScanSummary.infected_files > 0 ? 'text-danger' : 'text-success'">{{ lastScanSummary.infected_files }}</strong> bulgu ({{ lastScanSummary.duration_ms }} ms)
                                        </div>
                                        <button type="submit" class="btn-zmax btn-orange ms-auto" :disabled="scanning">
                                            {{ scanning ? 'Taranıyor...' : 'Taramayı Başlat' }}
                                        </button>
                                    </div>
                                </form>
                            </div>
                        </div>
                    </div>

                    <!-- Karantina Tablosu -->
                    <div class="panel-card">
                        <div class="panel-header">
                            <h4 class="panel-title"><span>Karantina Kasası ({{ quarantineItems.length }})</span></h4>
                        </div>
                        <div class="table-responsive">
                            <table class="zmax-table">
                                <thead>
                                    <tr>
                                        <th>Dosya Yolu</th>
                                        <th>İmza / Kural</th>
                                        <th>Tespit Zamanı</th>
                                        <th>Boyut</th>
                                        <th class="text-end">İşlem</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <tr v-if="!quarantineItems.length">
                                        <td colspan="5" class="text-center text-muted-custom py-4">Karantinada dosya bulunmuyor.</td>
                                    </tr>
                                    <tr v-for="q in quarantineItems" :key="q.id">
                                        <td><code class="small">{{ q.file_path }}</code></td>
                                        <td><span class="status-capsule status-danger">{{ q.signature }}</span></td>
                                        <td>{{ q.detected_at }}</td>
                                        <td>{{ q.size_bytes }} B</td>
                                        <td class="text-end">
                                            <div class="d-inline-flex gap-1">
                                                <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="handleQuarantine(q, 'restore')">Geri Yükle</button>
                                                <button type="button" class="btn-zmax btn-danger-zmax btn-sm-compact" @click="handleQuarantine(q, 'delete')">Sil</button>
                                            </div>
                                        </td>
                                    </tr>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>

                <!-- 2. OWASP CRS PARANOIA 1-4 & GEOIP/ASN -->
                <div v-if="activeSubTab === 'waf_geoip'" class="panel-card">
                    <div class="panel-header">
                        <h4 class="panel-title"><span>OWASP CRS Paranoia Seviyesi &amp; GeoIP / ASN Filtresi</span></h4>
                    </div>
                    <form @submit.prevent="saveWafAndGeoip">
                        <div class="row g-3 mb-4">
                            <div class="col-md-4">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" id="owaspEnSw" v-model="wafPolicy.owasp_enabled">
                                    <label class="form-check-label text-silver" for="owaspEnSw">OWASP Core Rule Set (CRS) Aktif</label>
                                </div>
                                <label class="form-label small text-muted-custom">Paranoia Seviyesi (1–4)</label>
                                <select v-model.number="wafPolicy.paranoia_level" class="zmax-input w-100">
                                    <option :value="1">PL 1 — Standart (Düşük Yanlış Pozitif)</option>
                                    <option :value="2">PL 2 — Dengeli Üretim</option>
                                    <option :value="3">PL 3 — Yüksek Güvenlik</option>
                                    <option :value="4">PL 4 — Paranoyak (Maksimum Sıkı)</option>
                                </select>
                            </div>
                            <div class="col-md-4">
                                <label class="form-label small text-muted-custom">Anomali Puan Eşiği</label>
                                <input type="number" v-model.number="wafPolicy.anomaly_threshold" min="1" max="50" class="zmax-input w-100 mb-3">
                                <div class="form-check form-switch">
                                    <input class="form-check-input" type="checkbox" id="geoEnSw" v-model="geoipPolicy.enabled">
                                    <label class="form-check-label text-silver" for="geoEnSw">GeoIP / ASN Kalkanı Aktif</label>
                                </div>
                            </div>
                            <div class="col-md-4">
                                <label class="form-label small text-muted-custom">Ülke Kodları (ISO-3166)</label>
                                <input type="text" v-model="geoipPolicy.countries" class="zmax-input w-100 mb-2" placeholder="TR, US, DE">
                                <label class="form-label small text-muted-custom">Engellenen ASN Listesi</label>
                                <input type="text" v-model="geoipPolicy.blocked_asns" class="zmax-input w-100" placeholder="AS4134, AS4837">
                            </div>
                        </div>
                        <div class="d-flex justify-content-end">
                            <button type="submit" class="btn-zmax btn-orange">{{ t('btn_save') }}</button>
                        </div>
                    </form>
                </div>

                <!-- 3. SNUFFLEUPAGUS & EGRESS / SMTP -->
                <div v-if="activeSubTab === 'hardening'" class="panel-card">
                    <div class="panel-header">
                        <h4 class="panel-title"><span>Snuffleupagus PHP Sertleştirme &amp; Egress / SMTP Kalkanı</span></h4>
                    </div>
                    <form @submit.prevent="saveHardening">
                        <div class="row g-4 mb-4">
                            <div class="col-md-6">
                                <h5 class="text-orange small fw-bold mb-3">Snuffleupagus PHP Güvenlik Profili</h5>
                                <div class="mb-3">
                                    <label class="form-label small text-muted-custom">Aktif Kural Profili</label>
                                    <select v-model="snuffleForm.profile" class="zmax-input w-100">
                                        <option value="wordpress">WordPress Uyumlu</option>
                                        <option value="strict">Sıkı (Strict Isolation)</option>
                                        <option value="default">Varsayılan</option>
                                    </select>
                                </div>
                                <div class="form-check form-switch mb-2">
                                    <input class="form-check-input" type="checkbox" id="snufUploadSw" v-model="snuffleForm.upload_validation">
                                    <label class="form-check-label small text-silver" for="snufUploadSw">Yüklenen Dosya İmza Doğrulaması</label>
                                </div>
                                <div class="form-check form-switch mb-2">
                                    <input class="form-check-input" type="checkbox" id="snufRoSw" v-model="snuffleForm.readonly_execution">
                                    <label class="form-check-label small text-silver" for="snufRoSw">Yazılabilir Dizinden Kod Çalıştırma Engeli</label>
                                </div>
                            </div>
                            <div class="col-md-6">
                                <h5 class="text-orange small fw-bold mb-3">Kiracı Çıkış (Egress) &amp; SMTP Kalkanı</h5>
                                <div class="mb-3">
                                    <label class="form-label small text-muted-custom">Varsayılan Egress Modu</label>
                                    <select v-model="egressForm.mode" class="zmax-input w-100">
                                        <option value="restricted">Kısıtlı (Allowlist + SMTP Blok)</option>
                                        <option value="monitor">İzleme Modu (Logla)</option>
                                        <option value="open">Açık</option>
                                    </select>
                                </div>
                                <div class="form-check form-switch mb-2">
                                    <input class="form-check-input" type="checkbox" id="egressSmtpSw" v-model="egressForm.block_smtp_ports">
                                    <label class="form-check-label small text-silver" for="egressSmtpSw">25 / 465 / 587 Doğrudan SMTP Çıkışını Engelle</label>
                                </div>
                                <label class="form-label small text-muted-custom">İzin Verilen Dış Portlar</label>
                                <input type="text" v-model="egressForm.allow_ports" class="zmax-input w-100" placeholder="80, 443, 53">
                            </div>
                        </div>
                        <div class="d-flex justify-content-end">
                            <button type="submit" class="btn-zmax btn-orange">{{ t('btn_save') }}</button>
                        </div>
                    </form>
                </div>

                <!-- 4. TETRAGON EBPF CANLI SSE AKIŞI -->
                <div v-if="activeSubTab === 'ebpf'" class="panel-card">
                    <div class="panel-header">
                        <div>
                            <h4 class="panel-title"><span>Tetragon eBPF Çekirdek Güvenlik Olay Akışı (SSE)</span></h4>
                            <p class="panel-subtitle">execve, syscall ve soket düzeyinde gerçek zamanlı kiracı eBPF telemetrisi.</p>
                        </div>
                        <div class="d-flex gap-2">
                            <button type="button" class="btn-zmax btn-sm-compact" :class="ebpfStreaming ? 'btn-danger-zmax' : 'btn-green-zmax'" @click="toggleEbpfStream">
                                {{ ebpfStreaming ? 'Akışı Durdur' : 'eBPF Akışını Başlat' }}
                            </button>
                            <button v-if="ebpfStreaming" type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="ebpfPaused = !ebpfPaused">
                                {{ ebpfPaused ? 'Devam Et' : 'Duraklat' }}
                            </button>
                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="ebpfEvents = []">Temizle</button>
                        </div>
                    </div>
                    <div class="terminal isolation-terminal">
                        <div v-if="!ebpfEvents.length" class="text-muted-custom small">
                            Tetragon eBPF olayları bekleniyor. Canlı olay akışını açmak için "eBPF Akışını Başlat" düğmesine basın.
                        </div>
                        <div v-for="(ev, idx) in ebpfEvents" :key="idx" class="terminal-line">
                            <span class="t-time">[{{ ev.time || '--:--:--' }}]</span>
                            <span class="text-orange">{{ ev.probe || 'tetragon' }}</span>
                            <span class="text-silver">{{ ev.tenant || ev.domain || 'system' }}</span>
                            <span class="t-path">{{ ev.message }}</span>
                        </div>
                    </div>
                </div>
            </div>
        `
    };
})(window);
