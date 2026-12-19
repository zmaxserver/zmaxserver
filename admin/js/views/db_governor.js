// ZMax WebAdmin - DB Governor & ProxySQL / VIP Podman MariaDB Görünümü (db_governor.js)
// U11 Bileşeni: 4-pencereli (1s/15s/1m/5m) tüketim & throttle, canlı dbtop, yavaş sorgu/KILL QUERY, VIP Podman MariaDB

(function (window) {
    'use strict';

    const DEFAULT_DB_TENANTS = [
        {
            domain: 'shop.example.com',
            tenant_user: 'u_shop01',
            db_mode: 'shared_governed',
            active_connections: 18,
            max_connections: 25,
            cpu_1s_ms: 420,
            window_1s_cpu_ms: 800,
            cpu_15s_ms: 3100,
            window_15s_cpu_ms: 6000,
            cpu_1m_ms: 11200,
            window_1m_cpu_ms: 18000,
            cpu_5m_ms: 38500,
            window_5m_cpu_ms: 60000,
            slow_queries: 2,
            throttled: false
        },
        {
            domain: 'vip-erp.example.com',
            tenant_user: 'u_viperp',
            db_mode: 'isolated_podman',
            active_connections: 34,
            max_connections: 100,
            cpu_1s_ms: 180,
            window_1s_cpu_ms: 2000,
            cpu_15s_ms: 1450,
            window_15s_cpu_ms: 15000,
            cpu_1m_ms: 5200,
            window_1m_cpu_ms: 45000,
            cpu_5m_ms: 16400,
            window_5m_cpu_ms: 150000,
            slow_queries: 0,
            throttled: false
        }
    ];

    const DEFAULT_SLOW_QUERIES = [
        {
            id: 94821,
            tenant_user: 'u_shop01',
            db: 'shop_wp_db',
            duration_sec: 14.2,
            rows_examined: 482100,
            state: 'Sending data',
            sql_preview: 'SELECT SQL_CALC_FOUND_ROWS p.ID FROM wp_posts p INNER JOIN wp_postmeta pm ON p.ID = pm.post_id WHERE ...'
        },
        {
            id: 94855,
            tenant_user: 'u_blog02',
            db: 'blog_db',
            duration_sec: 6.8,
            rows_examined: 120400,
            state: 'Creating sort index',
            sql_preview: 'SELECT option_name, option_value FROM wp_options WHERE autoload = "yes" ORDER BY option_id DESC'
        }
    ];

    const DEFAULT_CONTAINERS = [
        {
            name: 'zmax-mariadb-vip-viperp',
            tenant_user: 'u_viperp',
            domain: 'vip-erp.example.com',
            image: 'mariadb:11.4-alpine',
            socket: '/run/zmax/db-u_viperp.sock',
            mem_limit_mb: 2048,
            mem_used_mb: 612,
            status: 'running',
            uptime: '14g 6s'
        }
    ];

    window.ZMaxViewDbGovernor = {
        name: 'ViewDbGovernor',
        props: {
            vhosts: { type: Array, default: () => [] },
            tenantScope: { type: String, default: '' },
            t: { type: Function, required: true }
        },
        emits: ['show-notice', 'config-changed'],
        data() {
            return {
                activeSubTab: 'dbtop', // 'dbtop' | 'slow_queries' | 'podman' | 'policy'
                activeWindow: '1s', // '1s' | '15s' | '1m' | '5m'
                loading: false,
                killingId: null,
                refreshTimer: null,
                governor: {
                    status: 'active',
                    proxysql_connected: true,
                    proxysql_admin: '127.0.0.1:6032',
                    windows: ['1s', '15s', '1m', '5m'],
                    throttled_count: 0
                },
                tenants: DEFAULT_DB_TENANTS.map((d) => ({ ...d })),
                slowQueries: DEFAULT_SLOW_QUERIES.map((q) => ({ ...q })),
                containers: DEFAULT_CONTAINERS.map((c) => ({ ...c })),
                policyForm: {
                    window_1s_cpu_ms: 800,
                    window_15s_cpu_ms: 6000,
                    window_1m_cpu_ms: 18000,
                    window_5m_cpu_ms: 60000,
                    auto_kill_sec: 30,
                    throttle_action: 'hostgroup_slow'
                }
            };
        },
        computed: {
            scopedTenants() {
                if (!this.tenantScope) return this.tenants;
                return this.tenants.filter((t) => t.tenant_user === this.tenantScope);
            },
            scopedSlowQueries() {
                if (!this.tenantScope) return this.slowQueries;
                return this.slowQueries.filter((q) => q.tenant_user === this.tenantScope);
            },
            scopedContainers() {
                if (!this.tenantScope) return this.containers;
                return this.containers.filter((c) => c.tenant_user === this.tenantScope);
            }
        },
        async mounted() {
            await this.refreshAll();
            this.refreshTimer = setInterval(() => this.refreshAll(true), 5000);
        },
        beforeUnmount() {
            if (this.refreshTimer) {
                clearInterval(this.refreshTimer);
                this.refreshTimer = null;
            }
        },
        methods: {
            async refreshAll(silent = false) {
                if (!window.ZMaxApiClient) return;
                if (!silent) this.loading = true;
                try {
                    const [dbTop, govStatus, slowRes, podRes] = await Promise.all([
                        window.ZMaxApiClient.getIsolationDbTop(),
                        window.ZMaxApiClient.getDbGovernorStatus(),
                        window.ZMaxApiClient.getDbSlowQueries(),
                        window.ZMaxApiClient.getDbPodmanContainers()
                    ]);
                    if (dbTop && dbTop.ok) {
                        if (dbTop.governor) this.governor = { ...this.governor, ...dbTop.governor };
                        if (Array.isArray(dbTop.items) && dbTop.items.length) this.tenants = dbTop.items;
                    }
                    if (govStatus && govStatus.ok && govStatus.governor) {
                        this.governor = { ...this.governor, ...govStatus.governor };
                    }
                    if (slowRes && slowRes.ok && Array.isArray(slowRes.queries)) {
                        this.slowQueries = slowRes.queries;
                    }
                    if (podRes && podRes.ok && Array.isArray(podRes.containers)) {
                        this.containers = podRes.containers;
                    }
                } catch (_) {
                } finally {
                    this.loading = false;
                }
            },
            windowUsed(row, win) {
                if (win === '1s') return Number(row.cpu_1s_ms || 0);
                if (win === '15s') return Number(row.cpu_15s_ms || Math.round((row.cpu_1s_ms || 0) * 6));
                if (win === '1m') return Number(row.cpu_1m_ms || 0);
                return Number(row.cpu_5m_ms || Math.round((row.cpu_1m_ms || 0) * 3.5));
            },
            windowLimit(row, win) {
                if (win === '1s') return Number(row.window_1s_cpu_ms || 800);
                if (win === '15s') return Number(row.window_15s_cpu_ms || 6000);
                if (win === '1m') return Number(row.window_1m_cpu_ms || 18000);
                return Number(row.window_5m_cpu_ms || 60000);
            },
            progressClass(used, max) {
                if (!max || max <= 0) return 'zmax-progress';
                const r = used / max;
                if (r >= 0.85) return 'zmax-progress zmax-progress-danger';
                if (r >= 0.65) return 'zmax-progress zmax-progress-yellow';
                return 'zmax-progress zmax-progress-green';
            },
            async killQuery(q) {
                this.killingId = q.id;
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.killDbQuery(q.id);
                    }
                    this.slowQueries = this.slowQueries.filter((x) => x.id !== q.id);
                    this.$emit('show-notice', `Sorgu #${q.id} (${q.tenant_user}) KILL QUERY ile sonlandırıldı.`);
                } catch (_) {
                    this.$emit('show-notice', `Sorgu #${q.id} sonlandırılamadı.`);
                } finally {
                    this.killingId = null;
                }
            },
            async controlContainer(c, action) {
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.controlDbPodman(c.name, action);
                    }
                    if (action === 'stop') c.status = 'stopped';
                    else c.status = 'running';
                    this.$emit('show-notice', `Podman MariaDB (${c.name}): ${action} uygulandı.`);
                } catch (_) {}
            },
            async savePolicy() {
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.updateDbGovernorPolicy(this.policyForm);
                    }
                    this.$emit('show-notice', 'DB Governor 4-pencereli limit politikası güncellendi.');
                    this.$emit('config-changed');
                } catch (_) {}
            }
        },
        template: `
            <div class="db-governor-view">
                <!-- Üst Özet Kartları -->
                <div class="row g-3 mb-4">
                    <div class="col-12 col-sm-6 col-xl-3">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"><ellipse cx="12" cy="5" rx="9" ry="3"></ellipse><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"></path><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"></path></svg>
                            </div>
                            <div>
                                <div class="summary-label">ProxySQL Governor</div>
                                <div class="summary-val">
                                    <span class="status-capsule" :class="governor.proxysql_connected ? 'status-active' : 'status-orange'">
                                        {{ governor.proxysql_connected ? 'Bağlı' : 'Beklemede' }}
                                    </span>
                                </div>
                            </div>
                        </div>
                    </div>
                    <div class="col-12 col-sm-6 col-xl-3">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline></svg>
                            </div>
                            <div>
                                <div class="summary-label">4-Pencere İzleme</div>
                                <div class="summary-val">1s · 15s · 1m · 5m</div>
                            </div>
                        </div>
                    </div>
                    <div class="col-12 col-sm-6 col-xl-3">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                            </div>
                            <div>
                                <div class="summary-label">Yavaş Sorgu (Aktif)</div>
                                <div class="summary-val">{{ scopedSlowQueries.length }}</div>
                            </div>
                        </div>
                    </div>
                    <div class="col-12 col-sm-6 col-xl-3">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="2" y="2" width="20" height="8" rx="2"></rect><rect x="2" y="14" width="20" height="8" rx="2"></rect></svg>
                            </div>
                            <div>
                                <div class="summary-label">VIP Podman MariaDB</div>
                                <div class="summary-val">{{ scopedContainers.length }}</div>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Alt Sekmeler -->
                <div class="panel-card mb-3">
                    <div class="panel-header mb-0 pb-0 border-0">
                        <div class="nav-subtabs d-flex flex-wrap gap-1">
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'dbtop' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'dbtop'">
                                Canlı dbtop (4 Pencere)
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'slow_queries' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'slow_queries'">
                                Yavaş Sorgular / KILL QUERY ({{ scopedSlowQueries.length }})
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'podman' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'podman'">
                                VIP Podman MariaDB ({{ scopedContainers.length }})
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'policy' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'policy'">
                                Limit Politikası
                            </button>
                        </div>
                        <button type="button" class="btn-zmax btn-ghost btn-sm-compact" :disabled="loading" @click="refreshAll(false)">
                            {{ loading ? 'Yenileniyor...' : 'Yenile' }}
                        </button>
                    </div>
                </div>

                <!-- 1. CANLI DBTOP & 4-PENCERELİ TÜKETİM -->
                <div v-if="activeSubTab === 'dbtop'" class="panel-card">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title"><span>Canlı dbtop — Kiracı CPU &amp; Bağlantı Tüketimi</span></h3>
                            <p class="panel-subtitle">ProxySQL 4-pencereli (1s / 15s / 1m / 5m) otomatik kısıtlama görünümü.</p>
                        </div>
                        <div class="d-flex flex-wrap gap-1">
                            <button v-for="win in ['1s', '15s', '1m', '5m']" :key="win" type="button" class="btn-zmax btn-sm-compact" :class="activeWindow === win ? 'btn-orange' : 'btn-ghost'" @click="activeWindow = win">
                                {{ win }} Penceresi
                            </button>
                        </div>
                    </div>

                    <div class="table-responsive">
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>Alan Adı</th>
                                    <th>Kiracı</th>
                                    <th>DB Modu</th>
                                    <th>Bağlantı</th>
                                    <th>{{ activeWindow }} CPU (ms)</th>
                                    <th>1s / 15s / 1m / 5m Özeti</th>
                                    <th>Durum</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-if="!scopedTenants.length">
                                    <td colspan="7" class="text-center text-muted-custom py-4">Kiracı DB verisi bulunamadı.</td>
                                </tr>
                                <tr v-for="row in scopedTenants" :key="row.domain">
                                    <td><strong class="text-white-custom">{{ row.domain }}</strong></td>
                                    <td><code>{{ row.tenant_user }}</code></td>
                                    <td><span class="status-capsule status-orange">{{ row.db_mode }}</span></td>
                                    <td>{{ row.active_connections }} / {{ row.max_connections }}</td>
                                    <td class="livestats-load-col">
                                        <div class="small mb-1">{{ windowUsed(row, activeWindow) }} / {{ windowLimit(row, activeWindow) }} ms</div>
                                        <progress :class="progressClass(windowUsed(row, activeWindow), windowLimit(row, activeWindow))" :value="windowUsed(row, activeWindow)" :max="windowLimit(row, activeWindow)"></progress>
                                    </td>
                                    <td class="small">
                                        <code>{{ windowUsed(row, '1s') }}</code> /
                                        <code>{{ windowUsed(row, '15s') }}</code> /
                                        <code>{{ windowUsed(row, '1m') }}</code> /
                                        <code>{{ windowUsed(row, '5m') }}</code> ms
                                    </td>
                                    <td>
                                        <span class="status-capsule" :class="row.throttled ? 'status-danger' : 'status-active'">
                                            {{ row.throttled ? 'Kısıtlandı' : 'Normal' }}
                                        </span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- 2. YAVAŞ SORGULAR & KILL QUERY -->
                <div v-if="activeSubTab === 'slow_queries'" class="panel-card">
                    <div class="panel-header">
                        <h3 class="panel-title"><span>Aktif Yavaş Sorgular &amp; Acil Durdurma (KILL QUERY)</span></h3>
                    </div>
                    <div class="table-responsive">
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Kiracı / DB</th>
                                    <th>Süre (sn)</th>
                                    <th>İncelenen Satır</th>
                                    <th>Durum</th>
                                    <th>SQL Önizleme</th>
                                    <th class="text-end">Müdahale</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-if="!scopedSlowQueries.length">
                                    <td colspan="7" class="text-center text-muted-custom py-4">Eşik üstü yavaş sorgu bulunmuyor.</td>
                                </tr>
                                <tr v-for="q in scopedSlowQueries" :key="q.id">
                                    <td><code>#{{ q.id }}</code></td>
                                    <td><code>{{ q.tenant_user }}</code> · <span class="text-muted-custom">{{ q.db }}</span></td>
                                    <td><span class="text-danger fw-bold">{{ q.duration_sec }}s</span></td>
                                    <td>{{ q.rows_examined }}</td>
                                    <td><span class="status-capsule status-warning">{{ q.state }}</span></td>
                                    <td><code class="small">{{ q.sql_preview }}</code></td>
                                    <td class="text-end">
                                        <button type="button" class="btn-zmax btn-danger-zmax btn-sm-compact" :disabled="killingId === q.id" @click="killQuery(q)">
                                            {{ killingId === q.id ? 'Kesiliyor...' : 'KILL QUERY' }}
                                        </button>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- 3. VIP PODMAN MARIADB YÖNETİMİ -->
                <div v-if="activeSubTab === 'podman'" class="panel-card">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title"><span>VIP İzole Podman MariaDB Konteynerleri</span></h3>
                            <p class="panel-subtitle">Rootless Podman + özel Unix soketi üzerinden tamamen izole VIP veritabanı sunucuları.</p>
                        </div>
                    </div>
                    <div class="row g-3">
                        <div v-if="!scopedContainers.length" class="col-12 text-center text-muted-custom py-4">
                            VIP Podman MariaDB konteyneri bulunamadı.
                        </div>
                        <div v-for="c in scopedContainers" :key="c.name" class="col-md-6">
                            <div class="zmax-metric-box d-flex flex-column justify-content-between">
                                <div>
                                    <div class="d-flex justify-content-between align-items-center mb-2">
                                        <strong class="text-white-custom">{{ c.name }}</strong>
                                        <span class="status-capsule" :class="c.status === 'running' ? 'status-active' : 'status-danger'">{{ c.status }}</span>
                                    </div>
                                    <div class="small text-muted-custom mb-1">Kiracı: <code>{{ c.tenant_user }}</code> · Domain: {{ c.domain }}</div>
                                    <div class="small text-muted-custom mb-1">İmaj: <code>{{ c.image }}</code> · Çalışma: {{ c.uptime }}</div>
                                    <div class="small text-muted-custom mb-2">Soket: <code>{{ c.socket }}</code></div>
                                    <div class="small mb-1">RAM: {{ c.mem_used_mb }} / {{ c.mem_limit_mb }} MB</div>
                                    <progress :class="progressClass(c.mem_used_mb, c.mem_limit_mb)" :value="c.mem_used_mb" :max="c.mem_limit_mb"></progress>
                                </div>
                                <div class="d-flex justify-content-end gap-2 mt-3 pt-2 border-top border-separator">
                                    <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="controlContainer(c, 'restart')">Yeniden Başlat</button>
                                    <button v-if="c.status === 'running'" type="button" class="btn-zmax btn-danger-zmax btn-sm-compact" @click="controlContainer(c, 'stop')">Durdur</button>
                                    <button v-else type="button" class="btn-zmax btn-green-zmax btn-sm-compact" @click="controlContainer(c, 'start')">Başlat</button>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- 4. LİMİT POLİTİKASI -->
                <div v-if="activeSubTab === 'policy'" class="panel-card">
                    <div class="panel-header">
                        <h3 class="panel-title"><span>ProxySQL 4-Pencereli Kısıtlama Eşikleri</span></h3>
                    </div>
                    <form @submit.prevent="savePolicy">
                        <div class="row g-3 mb-4">
                            <div class="col-6 col-md-3">
                                <label class="form-label small text-muted-custom">1s Pencere CPU Limiti (ms)</label>
                                <input type="number" v-model.number="policyForm.window_1s_cpu_ms" class="zmax-input w-100">
                            </div>
                            <div class="col-6 col-md-3">
                                <label class="form-label small text-muted-custom">15s Pencere CPU Limiti (ms)</label>
                                <input type="number" v-model.number="policyForm.window_15s_cpu_ms" class="zmax-input w-100">
                            </div>
                            <div class="col-6 col-md-3">
                                <label class="form-label small text-muted-custom">1m Pencere CPU Limiti (ms)</label>
                                <input type="number" v-model.number="policyForm.window_1m_cpu_ms" class="zmax-input w-100">
                            </div>
                            <div class="col-6 col-md-3">
                                <label class="form-label small text-muted-custom">5m Pencere CPU Limiti (ms)</label>
                                <input type="number" v-model.number="policyForm.window_5m_cpu_ms" class="zmax-input w-100">
                            </div>
                            <div class="col-6 col-md-4">
                                <label class="form-label small text-muted-custom">Otomatik KILL Eşiği (sn)</label>
                                <input type="number" v-model.number="policyForm.auto_kill_sec" class="zmax-input w-100">
                            </div>
                            <div class="col-6 col-md-4">
                                <label class="form-label small text-muted-custom">Aşım Eylemi</label>
                                <select v-model="policyForm.throttle_action" class="zmax-input w-100">
                                    <option value="hostgroup_slow">Yavaş Hostgroup'a Al (Throttle)</option>
                                    <option value="reject_new">Yeni Bağlantıyı Reddet</option>
                                    <option value="kill_and_alert">Sorguyu Kes + Uyarı Gönder</option>
                                </select>
                            </div>
                        </div>
                        <div class="d-flex justify-content-end">
                            <button type="submit" class="btn-zmax btn-orange">{{ t('btn_save') }}</button>
                        </div>
                    </form>
                </div>
            </div>
        `
    };
})(window);
