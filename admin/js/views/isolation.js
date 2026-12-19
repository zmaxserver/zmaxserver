// ZMax WebAdmin - İzolasyon & LVE / CageFS / DB Governor Görünümü (isolation.js)
// U8 Bileşeni: Sistem & sysctl denetimi, hazır profil rozetleri, kiracı LVE/EP tablosu ve canlı SSE olay akışı

(function (window) {
    'use strict';

    const DEFAULT_PROFILES = [
        {
            id: 'starter',
            label: 'Starter',
            cpu_quota_percent: 50,
            mem_high_mb: 384,
            mem_max_mb: 512,
            io_read_mbps: 20,
            io_write_mbps: 10,
            iops_max: 1000,
            entry_processes: 10,
            nproc_max: 32,
            db_mode: 'shared_governed',
            db_max_connections: 15,
            egress_mode: 'restricted'
        },
        {
            id: 'standard',
            label: 'Standard',
            cpu_quota_percent: 100,
            mem_high_mb: 768,
            mem_max_mb: 1024,
            io_read_mbps: 50,
            io_write_mbps: 25,
            iops_max: 2000,
            entry_processes: 20,
            nproc_max: 64,
            db_mode: 'shared_governed',
            db_max_connections: 25,
            egress_mode: 'restricted'
        },
        {
            id: 'business',
            label: 'Business',
            cpu_quota_percent: 200,
            mem_high_mb: 1536,
            mem_max_mb: 2048,
            io_read_mbps: 100,
            io_write_mbps: 50,
            iops_max: 4000,
            entry_processes: 40,
            nproc_max: 128,
            db_mode: 'shared_governed',
            db_max_connections: 50,
            egress_mode: 'restricted'
        },
        {
            id: 'vip',
            label: 'VIP',
            cpu_quota_percent: 400,
            mem_high_mb: 3072,
            mem_max_mb: 4096,
            io_read_mbps: 250,
            io_write_mbps: 150,
            iops_max: 8000,
            entry_processes: 80,
            nproc_max: 256,
            db_mode: 'isolated_podman',
            db_max_connections: 100,
            egress_mode: 'monitor'
        }
    ];

    window.ZMaxViewIsolation = {
        name: 'ViewIsolation',
        props: {
            vhosts: {
                type: Array,
                default: () => []
            },
            stats: {
                type: Object,
                default: () => ({})
            },
            t: {
                type: Function,
                required: true
            }
        },
        emits: ['show-notice'],
        data() {
            return {
                loading: false,
                auditing: false,
                activeTableTab: 'tenants', // 'tenants' | 'lvetop' | 'dbtop'
                selectedProfileFilter: 'all',
                searchQuery: '',
                statusData: {
                    platform: 'linux',
                    backend: 'mock',
                    cgroups_v2: false,
                    isolatord: {
                        socket: '/run/zmax/isolator.sock',
                        reachable: false,
                        status: 'disconnected'
                    },
                    sandbox: {
                        enabled: false,
                        engine: 'nsjail'
                    },
                    counts: {
                        total_vhosts: 0,
                        isolated_vhosts: 0,
                        ep_508_faults: 0,
                        oom_faults: 0
                    },
                    profiles: DEFAULT_PROFILES
                },
                tenants: [],
                lvetopItems: [],
                dbtopGovernor: {
                    status: 'standby',
                    proxysql_connected: false,
                    windows: ['1s', '15s', '1m', '5m']
                },
                dbtopItems: [],
                sysctlAudit: null,
                selectedTenant: null,
                detailModalOpen: false,
                events: [],
                isStreaming: false,
                isPaused: false,
                streamSub: null,
                refreshTimer: null
            };
        },
        computed: {
            profilesList() {
                if (this.statusData && Array.isArray(this.statusData.profiles) && this.statusData.profiles.length) {
                    return this.statusData.profiles;
                }
                return DEFAULT_PROFILES;
            },
            filteredTenants() {
                const q = this.searchQuery.trim().toLowerCase();
                const prof = this.selectedProfileFilter;
                return this.tenants.filter((item) => {
                    if (prof !== 'all' && String(item.profile || '').toLowerCase() !== prof) {
                        return false;
                    }
                    if (!q) return true;
                    return (
                        String(item.domain || '').toLowerCase().includes(q) ||
                        String(item.tenant_user || '').toLowerCase().includes(q)
                    );
                });
            },
            filteredLveTop() {
                const q = this.searchQuery.trim().toLowerCase();
                const prof = this.selectedProfileFilter;
                return this.lvetopItems.filter((item) => {
                    if (prof !== 'all' && String(item.profile || '').toLowerCase() !== prof) {
                        return false;
                    }
                    if (!q) return true;
                    return (
                        String(item.domain || '').toLowerCase().includes(q) ||
                        String(item.tenant_user || '').toLowerCase().includes(q)
                    );
                });
            },
            filteredDbTop() {
                const q = this.searchQuery.trim().toLowerCase();
                const prof = this.selectedProfileFilter;
                return this.dbtopItems.filter((item) => {
                    if (prof !== 'all' && String(item.profile || '').toLowerCase() !== prof) {
                        return false;
                    }
                    if (!q) return true;
                    return (
                        String(item.domain || '').toLowerCase().includes(q) ||
                        String(item.tenant_user || '').toLowerCase().includes(q)
                    );
                });
            }
        },
        async mounted() {
            await this.refreshAll();
            this.refreshTimer = setInterval(() => {
                this.refreshLiveMetrics();
            }, 5000);
        },
        beforeUnmount() {
            if (this.refreshTimer) {
                clearInterval(this.refreshTimer);
                this.refreshTimer = null;
            }
            this.stopEventStream();
        },
        methods: {
            async refreshAll() {
                this.loading = true;
                try {
                    const [st, tn, lve, db] = await Promise.all([
                        window.ZMaxApiClient.getIsolationStatus(),
                        window.ZMaxApiClient.getIsolationTenants(),
                        window.ZMaxApiClient.getIsolationLveTop({ sort: 'ep', limit: 100 }),
                        window.ZMaxApiClient.getIsolationDbTop()
                    ]);
                    if (st && st.ok) {
                        this.statusData = {
                            ...this.statusData,
                            ...st,
                            isolatord: { ...this.statusData.isolatord, ...(st.isolatord || {}) },
                            sandbox: { ...this.statusData.sandbox, ...(st.sandbox || {}) },
                            counts: { ...this.statusData.counts, ...(st.counts || {}) }
                        };
                    }
                    if (tn && tn.ok && Array.isArray(tn.tenants)) {
                        this.tenants = tn.tenants;
                    }
                    if (lve && lve.ok && Array.isArray(lve.items)) {
                        this.lvetopItems = lve.items;
                    }
                    if (db && db.ok) {
                        if (db.governor) this.dbtopGovernor = db.governor;
                        if (Array.isArray(db.items)) this.dbtopItems = db.items;
                    }
                } catch (_) {
                } finally {
                    this.loading = false;
                }
            },
            async refreshLiveMetrics() {
                try {
                    const [lve, db] = await Promise.all([
                        window.ZMaxApiClient.getIsolationLveTop({ sort: 'ep', limit: 100 }),
                        window.ZMaxApiClient.getIsolationDbTop()
                    ]);
                    if (lve && lve.ok && Array.isArray(lve.items)) {
                        this.lvetopItems = lve.items;
                    }
                    if (db && db.ok && Array.isArray(db.items)) {
                        this.dbtopItems = db.items;
                    }
                } catch (_) {}
            },
            async runSysctlAudit() {
                if (this.auditing) return;
                this.auditing = true;
                try {
                    const res = await window.ZMaxApiClient.auditIsolationSysctl();
                    if (res && res.ok) {
                        this.sysctlAudit = res;
                        this.$emit(
                            'show-notice',
                            `Sysctl denetimi tamamlandı: ${res.passed_count}/${res.total_count} (%${res.score_percent})`
                        );
                    } else {
                        this.$emit('show-notice', 'Sysctl denetimi çalıştırılamadı.');
                    }
                } catch (_) {
                    this.$emit('show-notice', 'Sysctl denetimi sırasında bağlantı hatası oluştu.');
                } finally {
                    this.auditing = false;
                }
            },
            async openTenantDetail(domain) {
                if (!domain) return;
                try {
                    const res = await window.ZMaxApiClient.getIsolationTenant(domain);
                    if (res && res.ok && res.tenant) {
                        this.selectedTenant = res.tenant;
                        this.detailModalOpen = true;
                    } else {
                        this.$emit('show-notice', `${domain} kiracı detayı alınamadı.`);
                    }
                } catch (_) {
                    this.$emit('show-notice', `${domain} kiracı detayı alınamadı.`);
                }
            },
            closeTenantDetail() {
                this.detailModalOpen = false;
                this.selectedTenant = null;
            },
            toggleProfileFilter(profileId) {
                this.selectedProfileFilter = this.selectedProfileFilter === profileId ? 'all' : profileId;
            },
            toggleEventStream() {
                if (this.isStreaming) {
                    this.stopEventStream();
                } else {
                    this.startEventStream();
                }
            },
            startEventStream() {
                if (!window.ZMaxApiClient) return;
                this.stopEventStream();
                this.isStreaming = true;
                this.streamSub = window.ZMaxApiClient.streamIsolationEvents(
                    (ev) => {
                        if (this.isPaused || !ev) return;
                        const item = typeof ev === 'object'
                            ? ev
                            : { time: new Date().toLocaleTimeString(), kind: 'raw', severity: 'info', message: String(ev) };
                        this.events.unshift(item);
                        if (this.events.length > 200) {
                            this.events.pop();
                        }
                    },
                    () => {
                        this.stopEventStream();
                        this.$emit('show-notice', 'İzolasyon olay akışı bağlantısı kapandı.');
                    }
                );
            },
            stopEventStream() {
                this.isStreaming = false;
                if (this.streamSub) {
                    this.streamSub.close();
                    this.streamSub = null;
                }
            },
            clearEvents() {
                this.events = [];
            },
            profileBadgeClass(profile) {
                const p = String(profile || 'standard').toLowerCase();
                if (p === 'starter') return 'isolation-profile-starter';
                if (p === 'business') return 'isolation-profile-business';
                if (p === 'vip') return 'isolation-profile-vip';
                return 'isolation-profile-standard';
            },
            severityClass(sev) {
                const s = String(sev || 'info').toLowerCase();
                if (s === 'critical' || s === 'error') return 'isolation-sev-critical';
                if (s === 'high' || s === 'warning') return 'isolation-sev-warning';
                return 'isolation-sev-info';
            },
            progressClass(used, max) {
                if (!max || max <= 0) return 'zmax-progress';
                const ratio = used / max;
                if (ratio >= 0.85) return 'zmax-progress zmax-progress-danger';
                if (ratio >= 0.65) return 'zmax-progress zmax-progress-yellow';
                return 'zmax-progress zmax-progress-green';
            },
            formatMbps(bytesPerSec) {
                const val = Number(bytesPerSec || 0);
                return (val / (1024 * 1024)).toFixed(0);
            }
        },
        template: `
            <div class="isolation-view">
                <!-- Üst Özet Kartları -->
                <div class="row g-3 mb-4">
                    <div class="col-12 col-sm-6 col-xl-3">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                                </svg>
                            </div>
                            <div>
                                <div class="summary-label">{{ t('iso_daemon_status') || 'zmax-isolatord Soketi' }}</div>
                                <div class="summary-val">
                                    <span class="status-capsule" :class="statusData.isolatord.reachable ? 'status-active' : 'status-orange'">
                                        <span class="status-dot"></span>
                                        {{ statusData.isolatord.reachable ? 'Bağlı' : 'Beklemede' }}
                                    </span>
                                </div>
                            </div>
                        </div>
                    </div>
                    <div class="col-12 col-sm-6 col-xl-3">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                    <rect x="2" y="3" width="20" height="14" rx="2"></rect>
                                    <line x1="8" y1="21" x2="16" y2="21"></line>
                                    <line x1="12" y1="17" x2="12" y2="21"></line>
                                </svg>
                            </div>
                            <div>
                                <div class="summary-label">{{ t('iso_isolated_vhosts') || 'İzole Kiracı / Toplam' }}</div>
                                <div class="summary-val">{{ statusData.counts.isolated_vhosts }} / {{ statusData.counts.total_vhosts }}</div>
                            </div>
                        </div>
                    </div>
                    <div class="col-12 col-sm-6 col-xl-3">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                    <circle cx="12" cy="12" r="10"></circle>
                                    <line x1="12" y1="8" x2="12" y2="12"></line>
                                    <line x1="12" y1="16" x2="12.01" y2="16"></line>
                                </svg>
                            </div>
                            <div>
                                <div class="summary-label">{{ t('iso_ep_508_faults') || 'EP 508 Limit Aşımı' }}</div>
                                <div class="summary-val">{{ statusData.counts.ep_508_faults }}</div>
                            </div>
                        </div>
                    </div>
                    <div class="col-12 col-sm-6 col-xl-3">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                    <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>
                                </svg>
                            </div>
                            <div>
                                <div class="summary-label">{{ t('iso_backend_mode') || 'Çekirdek & Arka Uç' }}</div>
                                <div class="summary-val text-uppercase">{{ statusData.platform }} / {{ statusData.backend }}</div>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Hazır Paket Profilleri (Rozetler & Filtre) -->
                <div class="panel-card mb-4">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title">
                                <svg class="icon panel-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                    <polygon points="12 2 2 7 12 12 22 7 12 2"></polygon>
                                    <polyline points="2 17 12 22 22 17"></polyline>
                                    <polyline points="2 12 12 17 22 12"></polyline>
                                </svg>
                                <span>{{ t('iso_profiles_title') || 'Hazır LVE & Kaynak İzolasyon Profilleri' }}</span>
                            </h3>
                            <p class="panel-subtitle">Kiracı tablosunu filtrelemek için bir profile tıklayın.</p>
                        </div>
                        <button v-if="selectedProfileFilter !== 'all'" type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="selectedProfileFilter = 'all'">
                            Tüm Profilleri Göster
                        </button>
                    </div>
                    <div class="row g-3">
                        <div v-for="prof in profilesList" :key="prof.id" class="col-12 col-sm-6 col-xl-3">
                            <button
                                type="button"
                                class="isolation-profile-card"
                                :class="{ active: selectedProfileFilter === prof.id }"
                                @click="toggleProfileFilter(prof.id)"
                            >
                                <div class="d-flex justify-content-between align-items-center mb-2">
                                    <span class="isolation-profile-badge" :class="profileBadgeClass(prof.id)">{{ prof.label }}</span>
                                    <span class="small text-muted-custom">EP {{ prof.entry_processes }}</span>
                                </div>
                                <div class="small text-white-custom fw-bold mb-1">
                                    CPU %{{ prof.cpu_quota_percent }} · RAM {{ prof.mem_high_mb }}/{{ prof.mem_max_mb }} MB
                                </div>
                                <div class="small text-muted-custom">
                                    I/O {{ prof.io_read_mbps }}/{{ prof.io_write_mbps }} MB/s · Tasks {{ prof.nproc_max }} · DB {{ prof.db_max_connections }}
                                </div>
                            </button>
                        </div>
                    </div>
                </div>

                <!-- Sistem & Sysctl Çekirdek Güvenlik Denetimi -->
                <div class="panel-card mb-4">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title">
                                <svg class="icon panel-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                                    <polyline points="9 12 11 14 15 10"></polyline>
                                </svg>
                                <span>{{ t('iso_sysctl_title') || 'Sistem & Çekirdek (sysctl) Güvenlik Denetimi' }}</span>
                            </h3>
                            <p class="panel-subtitle">
                                Soket: <code>{{ statusData.isolatord.socket }}</code> · Sandbox Motoru: <code>{{ statusData.sandbox.engine }}</code>
                                <span v-if="sysctlAudit"> · Skor: <strong class="text-orange">%{{ sysctlAudit.score_percent }}</strong> ({{ sysctlAudit.passed_count }}/{{ sysctlAudit.total_count }})</span>
                            </p>
                        </div>
                        <button type="button" class="btn-zmax btn-orange btn-sm-compact" :disabled="auditing" @click="runSysctlAudit">
                            {{ auditing ? 'Denetleniyor...' : 'Sysctl Denetimi Çalıştır' }}
                        </button>
                    </div>

                    <div v-if="sysctlAudit && Array.isArray(sysctlAudit.checks)" class="table-responsive">
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>Parametre</th>
                                    <th>Beklenen</th>
                                    <th>Mevcut</th>
                                    <th>Önem</th>
                                    <th>Durum</th>
                                    <th>Açıklama</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-for="chk in sysctlAudit.checks" :key="chk.key">
                                    <td><code>{{ chk.key }}</code></td>
                                    <td>{{ chk.expected }}</td>
                                    <td><code>{{ chk.actual !== null && chk.actual !== undefined ? chk.actual : '-' }}</code></td>
                                    <td><span :class="severityClass(chk.severity)">{{ chk.severity }}</span></td>
                                    <td>
                                        <span class="status-capsule" :class="chk.ok ? 'status-active' : (chk.status === 'unsupported_os' ? 'status-orange' : 'status-danger')">
                                            {{ chk.ok ? 'Geçti' : (chk.status === 'unsupported_os' ? 'Platform Dışı' : 'Eksik') }}
                                        </span>
                                    </td>
                                    <td class="text-muted-custom small">{{ chk.description }}</td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-else class="text-muted-custom small">
                        Çekirdek symlink/hardlink, eBPF ve ağ sertleştirme parametrelerini doğrulamak için <strong>Sysctl Denetimi Çalıştır</strong> düğmesine basın.
                    </div>
                </div>

                <!-- Kiracı LVE / EP & DB Governor Tablosu -->
                <div class="panel-card mb-4">
                    <div class="panel-header">
                        <div class="d-flex flex-wrap align-items-center gap-2">
                            <button
                                type="button"
                                class="btn-zmax btn-sm-compact"
                                :class="activeTableTab === 'tenants' ? 'btn-orange' : 'btn-ghost'"
                                @click="activeTableTab = 'tenants'"
                            >
                                Kiracı Limit Profilleri ({{ filteredTenants.length }})
                            </button>
                            <button
                                type="button"
                                class="btn-zmax btn-sm-compact"
                                :class="activeTableTab === 'lvetop' ? 'btn-orange' : 'btn-ghost'"
                                @click="activeTableTab = 'lvetop'"
                            >
                                Canlı lvetop ({{ filteredLveTop.length }})
                            </button>
                            <button
                                type="button"
                                class="btn-zmax btn-sm-compact"
                                :class="activeTableTab === 'dbtop' ? 'btn-orange' : 'btn-ghost'"
                                @click="activeTableTab = 'dbtop'"
                            >
                                DB Governor ({{ filteredDbTop.length }})
                            </button>
                        </div>
                        <div class="d-flex flex-wrap align-items-center gap-2">
                            <input
                                type="text"
                                v-model="searchQuery"
                                class="zmax-input zmax-input-sm"
                                placeholder="Domain veya kiracı ara..."
                            >
                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" :disabled="loading" @click="refreshAll">
                                {{ loading ? 'Yükleniyor...' : 'Yenile' }}
                            </button>
                        </div>
                    </div>

                    <!-- 1. Kiracılar Sekmesi -->
                    <div v-if="activeTableTab === 'tenants'" class="table-responsive">
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>Alan Adı</th>
                                    <th>Kiracı</th>
                                    <th>Profil</th>
                                    <th>CPU / RAM</th>
                                    <th>EP (508)</th>
                                    <th>CageFS / Snuffleupagus</th>
                                    <th>DB / Egress</th>
                                    <th class="text-end">Detay</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-if="!filteredTenants.length">
                                    <td colspan="8" class="text-center text-muted-custom py-4">Eşleşen kiracı kaydı bulunamadı.</td>
                                </tr>
                                <tr v-for="ten in filteredTenants" :key="ten.domain">
                                    <td><strong class="text-white-custom">{{ ten.domain }}</strong></td>
                                    <td><code>{{ ten.tenant_user }}</code></td>
                                    <td>
                                        <span class="isolation-profile-badge" :class="profileBadgeClass(ten.profile)">
                                            {{ ten.profile }}
                                        </span>
                                    </td>
                                    <td>%{{ ten.limits.cpu_quota_percent }} · {{ ten.limits.mem_high_mb }}/{{ ten.limits.mem_max_mb }} MB</td>
                                    <td>{{ ten.usage.active_ep }} / {{ ten.limits.entry_processes }} ({{ ten.usage.ep_faults_508 }})</td>
                                    <td>
                                        <span class="status-capsule status-orange">{{ ten.cage_mode }}</span>
                                    </td>
                                    <td class="small">
                                        {{ ten.db.mode }} ({{ ten.db.max_connections }}) · {{ ten.egress.mode }}
                                    </td>
                                    <td class="text-end">
                                        <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="openTenantDetail(ten.domain)">
                                            İncele
                                        </button>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>

                    <!-- 2. Canlı lvetop Sekmesi -->
                    <div v-if="activeTableTab === 'lvetop'" class="table-responsive">
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>Alan Adı</th>
                                    <th>Kiracı</th>
                                    <th>Profil</th>
                                    <th>CPU</th>
                                    <th>Bellek</th>
                                    <th>EP Kullanımı</th>
                                    <th>508 Hataları</th>
                                    <th>Süreç (Tasks)</th>
                                    <th>Durum</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-if="!filteredLveTop.length">
                                    <td colspan="9" class="text-center text-muted-custom py-4">Canlı lvetop kaydı bulunamadı.</td>
                                </tr>
                                <tr v-for="row in filteredLveTop" :key="row.domain">
                                    <td><strong class="text-white-custom">{{ row.domain }}</strong></td>
                                    <td><code>{{ row.tenant_user }}</code></td>
                                    <td><span class="isolation-profile-badge" :class="profileBadgeClass(row.profile)">{{ row.profile }}</span></td>
                                    <td>%{{ row.cpu_percent }} / %{{ row.cpu_quota_percent }}</td>
                                    <td class="livestats-load-col">
                                        <div class="small mb-1">{{ row.mem_used_mb }} / {{ row.mem_max_mb }} MB</div>
                                        <progress :class="progressClass(row.mem_used_mb, row.mem_max_mb)" :value="row.mem_used_mb" :max="row.mem_max_mb || 1"></progress>
                                    </td>
                                    <td class="livestats-load-col">
                                        <div class="small mb-1">{{ row.active_ep }} / {{ row.entry_processes }}</div>
                                        <progress :class="progressClass(row.active_ep, row.entry_processes)" :value="row.active_ep" :max="row.entry_processes || 1"></progress>
                                    </td>
                                    <td><span :class="row.ep_faults_508 > 0 ? 'text-danger fw-bold' : 'text-muted-custom'">{{ row.ep_faults_508 }}</span></td>
                                    <td>{{ row.tasks_current }} / {{ row.nproc_max }}</td>
                                    <td>
                                        <span class="status-capsule" :class="row.status === 'throttled' ? 'status-danger' : (row.status === 'warning' ? 'status-orange' : 'status-active')">
                                            {{ row.status }}
                                        </span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>

                    <!-- 3. DB Governor Sekmesi -->
                    <div v-if="activeTableTab === 'dbtop'" class="table-responsive">
                        <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
                            <span class="small text-muted-custom">
                                DB Governor Durumu: <strong class="text-orange">{{ dbtopGovernor.status }}</strong> ·
                                Pencereler: <code>{{ (dbtopGovernor.windows || []).join(', ') }}</code>
                            </span>
                        </div>
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>Alan Adı</th>
                                    <th>Kiracı</th>
                                    <th>DB Modu</th>
                                    <th>Bağlantı</th>
                                    <th>1sn CPU (ms)</th>
                                    <th>1dk CPU (ms)</th>
                                    <th>Yavaş Sorgu</th>
                                    <th>Durum</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-if="!filteredDbTop.length">
                                    <td colspan="8" class="text-center text-muted-custom py-4">DB Governor kaydı bulunamadı.</td>
                                </tr>
                                <tr v-for="db in filteredDbTop" :key="db.domain">
                                    <td><strong class="text-white-custom">{{ db.domain }}</strong></td>
                                    <td><code>{{ db.tenant_user }}</code></td>
                                    <td><span class="status-capsule status-orange">{{ db.db_mode }}</span></td>
                                    <td>{{ db.active_connections }} / {{ db.max_connections }}</td>
                                    <td>{{ db.cpu_1s_ms }} / {{ db.window_1s_cpu_ms }}</td>
                                    <td>{{ db.cpu_1m_ms }} / {{ db.window_1m_cpu_ms }}</td>
                                    <td>{{ db.slow_queries }}</td>
                                    <td>
                                        <span class="status-capsule" :class="db.throttled ? 'status-danger' : 'status-active'">
                                            {{ db.throttled ? 'Kısıtlandı' : 'Normal' }}
                                        </span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Canlı İzolasyon Olay Akışı Paneli (SSE Ticket) -->
                <div class="panel-card">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title">
                                <svg class="icon panel-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                    <polyline points="4 17 10 11 4 5"></polyline>
                                    <line x1="12" y1="19" x2="20" y2="19"></line>
                                </svg>
                                <span>{{ t('iso_events_title') || 'Canlı İzolasyon Olay Akışı (SSE Bilet Korumalı)' }}</span>
                            </h3>
                            <p class="panel-subtitle">Tek kullanımlık 30 sn SSE bileti ile EP 508, OOM, DB Governor ve sysctl olayları.</p>
                        </div>
                        <div class="d-flex flex-wrap align-items-center gap-2">
                            <button type="button" class="btn-zmax btn-sm-compact" :class="isStreaming ? 'btn-danger-zmax' : 'btn-green-zmax'" @click="toggleEventStream">
                                {{ isStreaming ? 'Akışı Durdur' : 'Canlı Akışı Başlat' }}
                            </button>
                            <button v-if="isStreaming" type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="isPaused = !isPaused">
                                {{ isPaused ? 'Devam Et' : 'Duraklat' }}
                            </button>
                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="clearEvents">
                                Temizle
                            </button>
                        </div>
                    </div>

                    <div class="terminal isolation-terminal">
                        <div v-if="!events.length" class="text-muted-custom small">
                            Canlı olay akışı bekleniyor. Akışı başlatmak için "Canlı Akışı Başlat" düğmesini kullanın.
                        </div>
                        <div v-for="(ev, idx) in events" :key="idx" class="terminal-line">
                            <span class="t-time">[{{ ev.time || '--:--:--' }}]</span>
                            <span :class="severityClass(ev.severity)">{{ String(ev.severity || 'info').toUpperCase() }}</span>
                            <span class="text-orange">{{ ev.kind || 'event' }}</span>
                            <span v-if="ev.domain || ev.tenant" class="text-silver">{{ ev.domain || ev.tenant }}</span>
                            <span class="t-path">{{ ev.message }}</span>
                        </div>
                    </div>
                </div>

                <!-- Kiracı Detay Modalı -->
                <div v-if="detailModalOpen && selectedTenant" class="d-flex align-items-center justify-content-center p-3 zmax-modal-backdrop" @click.self="closeTenantDetail">
                    <div class="panel-card w-100 mb-0 zmax-modal-card zmax-modal-lg">
                        <div class="panel-header">
                            <div>
                                <h3 class="panel-title">
                                    <span>Kiracı İzolasyon Profili: {{ selectedTenant.domain }}</span>
                                </h3>
                                <p class="panel-subtitle">Kullanıcı: <code>{{ selectedTenant.tenant_user }}</code> · Kök: <code>{{ selectedTenant.document_root }}</code></p>
                            </div>
                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="closeTenantDetail">✕</button>
                        </div>

                        <div class="row g-3 mb-3">
                            <div class="col-md-4">
                                <div class="isolation-kv-chip">
                                    <div class="small text-muted-custom">Profil & Durum</div>
                                    <div class="fw-bold text-white-custom mt-1">{{ selectedTenant.profile }} ({{ selectedTenant.enabled ? 'Etkin' : 'Pasif' }})</div>
                                </div>
                            </div>
                            <div class="col-md-4">
                                <div class="isolation-kv-chip">
                                    <div class="small text-muted-custom">CPU / RAM / IOPS</div>
                                    <div class="fw-bold text-white-custom mt-1">%{{ selectedTenant.limits.cpu_quota_percent }} · {{ selectedTenant.limits.mem_max_mb }} MB · {{ selectedTenant.limits.iops_max }}</div>
                                </div>
                            </div>
                            <div class="col-md-4">
                                <div class="isolation-kv-chip">
                                    <div class="small text-muted-custom">Disk I/O (R / W)</div>
                                    <div class="fw-bold text-white-custom mt-1">{{ formatMbps(selectedTenant.limits.io_read_bps) }} / {{ formatMbps(selectedTenant.limits.io_write_bps) }} MB/s</div>
                                </div>
                            </div>
                            <div class="col-md-4">
                                <div class="isolation-kv-chip">
                                    <div class="small text-muted-custom">CageFS & Snuffleupagus</div>
                                    <div class="fw-bold text-white-custom mt-1">{{ selectedTenant.cage_mode }} / {{ selectedTenant.snuffleupagus_mode }}</div>
                                </div>
                            </div>
                            <div class="col-md-4">
                                <div class="isolation-kv-chip">
                                    <div class="small text-muted-custom">DB Governor</div>
                                    <div class="fw-bold text-white-custom mt-1">{{ selectedTenant.db.mode }} (Maks {{ selectedTenant.db.max_connections }} bağ.)</div>
                                </div>
                            </div>
                            <div class="col-md-4">
                                <div class="isolation-kv-chip">
                                    <div class="small text-muted-custom">Egress & SMTP Kalkanı</div>
                                    <div class="fw-bold text-white-custom mt-1">{{ selectedTenant.egress.mode }} (SMTP Engel: {{ selectedTenant.egress.block_smtp_ports ? 'Açık' : 'Kapalı' }})</div>
                                </div>
                            </div>
                        </div>

                        <div class="isolation-kv-chip mb-3">
                            <div class="small text-muted-custom mb-1">CLI Beyaz Listesi & İzole Redis</div>
                            <div class="small text-silver">
                                CLI: <code>{{ (selectedTenant.cli_allowlist && selectedTenant.cli_allowlist.length) ? selectedTenant.cli_allowlist.join(', ') : 'Varsayılan kısıtlı' }}</code> ·
                                Redis Soketi: <code>{{ selectedTenant.redis_isolated_socket || 'Paylaşımlı / Tanımsız' }}</code>
                            </div>
                        </div>

                        <div class="d-flex justify-content-end pt-2 border-top border-separator">
                            <button type="button" class="btn-zmax btn-ghost" @click="closeTenantDetail">Kapat</button>
                        </div>
                    </div>
                </div>
            </div>
        `
    };
})(window);
