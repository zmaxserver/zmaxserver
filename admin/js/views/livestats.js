// ZMax WebAdmin - Gerçek Zamanlı İstatistikler & İzleme (livestats.js)
// OLS Denkliği: Real-Time Stats, Worker Pools, Listener-to-VHost Mapping, lvetop & dbtop

(function (window) {
    'use strict';

    const DEFAULT_POOLS = [
        { name: 'lsphp83', total: 35, in_use: 4, idle: 31, max_reached: 12 },
        { name: 'lsphp82', total: 30, in_use: 2, idle: 28, max_reached: 8 }
    ];

    window.ZMaxViewLiveStats = {
        name: 'ViewLiveStats',
        props: {
            stats: {
                type: Object,
                required: true
            },
            vhosts: {
                type: Array,
                required: true
            },
            t: {
                type: Function,
                required: true
            }
        },
        data() {
            return {
                refreshInterval: null,
                loading: false,
                lveSort: 'ep',
                metrics: {
                    req_rate: 0,
                    traffic_in_mbps: 0,
                    traffic_out_mbps: 0,
                    ssl_handshakes_sec: 0,
                    active_conns: 0,
                    idle_conns: 0,
                    uptime_seconds: 0,
                    total_requests: 0,
                    cache_hits: 0,
                    cache_misses: 0
                },
                pools: DEFAULT_POOLS.map((p) => ({ ...p })),
                mappings: [
                    { listener: 'Default HTTP (80)', ip_port: '0.0.0.0:80', protocol: 'HTTP/1.1, HTTP/2', vhosts: ['*'] },
                    { listener: 'Default HTTPS (443)', ip_port: '0.0.0.0:443', protocol: 'HTTP/2, HTTP/3 (QUIC)', vhosts: ['* (SNI)'] }
                ],
                lvetopItems: [],
                dbtopItems: []
            };
        },
        async mounted() {
            await this.fetchLiveStats();
            this.refreshInterval = setInterval(this.fetchLiveStats, 3000);
        },
        beforeUnmount() {
            if (this.refreshInterval) clearInterval(this.refreshInterval);
        },
        methods: {
            async fetchLiveStats() {
                if (!window.ZMaxApiClient) return;
                try {
                    const [data, lveRes, dbRes] = await Promise.all([
                        window.ZMaxApiClient.fetchJson('api/v1/livestats'),
                        window.ZMaxApiClient.getIsolationLveTop({ sort: this.lveSort, limit: 20 }),
                        window.ZMaxApiClient.getIsolationDbTop()
                    ]);
                    if (data && data.ok) {
                        if (data.metrics) {
                            this.metrics = { ...this.metrics, ...data.metrics };
                        }
                        if (Array.isArray(data.pools) && data.pools.length >= 2) {
                            this.pools = data.pools;
                        }
                        if (Array.isArray(data.mappings) && data.mappings.length) {
                            this.mappings = data.mappings;
                        }
                    } else if (this.stats) {
                        if (typeof this.stats.current_rps === 'number') {
                            this.metrics.req_rate = this.stats.current_rps;
                        }
                    }
                    if (lveRes && lveRes.ok && Array.isArray(lveRes.items)) {
                        this.lvetopItems = lveRes.items;
                    }
                    if (dbRes && dbRes.ok && Array.isArray(dbRes.items)) {
                        this.dbtopItems = dbRes.items;
                    }
                } catch (_) {}
            },
            lveStatusClass(status) {
                if (status === 'throttled') return 'status-danger';
                if (status === 'warning') return 'status-warning';
                return 'status-active';
            }
        },
        template: `
            <div class="livestats-view">
                <!-- Üst Metrik Kartları -->
                <div class="row g-3 mb-4">
                    <div class="col-sm-6 col-xl-3">
                        <div class="panel-card mb-0">
                            <span class="text-muted-custom small text-uppercase">{{ t('lbl_req_rate') || 'İstek Hızı' }}</span>
                            <div class="d-flex align-items-baseline gap-2 mt-1">
                                <span class="text-orange livestats-metric-val">{{ metrics.req_rate }}</span>
                                <span class="text-muted-custom small">req/s</span>
                            </div>
                            <div class="small text-success mt-1">Canlı İstek Akışı</div>
                        </div>
                    </div>
                    <div class="col-sm-6 col-xl-3">
                        <div class="panel-card mb-0">
                            <span class="text-muted-custom small text-uppercase">{{ t('lbl_active_conns') || 'Aktif Bağlantılar' }}</span>
                            <div class="d-flex align-items-baseline gap-2 mt-1">
                                <span class="text-white livestats-metric-val">{{ metrics.active_conns }}</span>
                                <span class="text-muted-custom small">/ 10,000</span>
                            </div>
                            <div class="small text-muted-custom mt-1">Boşta: {{ metrics.idle_conns }}</div>
                        </div>
                    </div>
                    <div class="col-sm-6 col-xl-3">
                        <div class="panel-card mb-0">
                            <span class="text-muted-custom small text-uppercase">{{ t('lbl_traffic_out') || 'Ağ Trafiği (Çıkış)' }}</span>
                            <div class="d-flex align-items-baseline gap-2 mt-1">
                                <span class="text-info livestats-metric-val">{{ metrics.traffic_out_mbps }}</span>
                                <span class="text-muted-custom small">Mbps</span>
                            </div>
                            <div class="small text-muted-custom mt-1">Giriş: {{ metrics.traffic_in_mbps }} Mbps</div>
                        </div>
                    </div>
                    <div class="col-sm-6 col-xl-3">
                        <div class="panel-card mb-0">
                            <span class="text-muted-custom small text-uppercase">{{ t('lbl_ssl_handshakes') || 'SSL El Sıkışmaları' }}</span>
                            <div class="d-flex align-items-baseline gap-2 mt-1">
                                <span class="text-success livestats-metric-val">{{ metrics.ssl_handshakes_sec }}</span>
                                <span class="text-muted-custom small">hshake/s</span>
                            </div>
                            <div class="small text-silver mt-1">TLS 1.3 + QUIC</div>
                        </div>
                    </div>
                </div>

                <!-- Backend Havuz Durumları -->
                <div class="panel-card mb-4">
                    <div class="panel-header">
                        <h3 class="panel-title">
                            <svg class="icon panel-icon text-orange" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                <circle cx="12" cy="12" r="10"></circle>
                                <polyline points="12 6 12 12 16 14"></polyline>
                            </svg>
                            <span>{{ t('pool_status_title') || 'Harici PHP / LSAPI İşçi Havuzları Doluluk Oranı' }}</span>
                        </h3>
                    </div>
                    <div class="table-responsive">
                        <table class="table-zmax w-100">
                            <thead>
                                <tr>
                                    <th>{{ t('col_pool_name') || 'Havuz Adı' }}</th>
                                    <th>{{ t('col_total_capacity') || 'Toplam Kapasite' }}</th>
                                    <th>{{ t('col_in_use') || 'Kullanımda' }}</th>
                                    <th>{{ t('col_idle') || 'Boşta' }}</th>
                                    <th>{{ t('col_peak') || 'Zirve Kullanım' }}</th>
                                    <th>{{ t('col_load_bar') || 'Doluluk' }}</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-for="p in pools" :key="p.name">
                                    <td><strong class="text-orange">{{ p.name }}</strong></td>
                                    <td>{{ p.total }} işçi</td>
                                    <td><span class="text-warning font-weight-bold">{{ p.in_use }}</span></td>
                                    <td><span class="text-success">{{ p.idle }}</span></td>
                                    <td>{{ p.max_reached }}</td>
                                    <td class="livestats-load-col">
                                        <progress class="zmax-progress" :value="p.in_use || 0" :max="p.total > 0 ? p.total : 1"></progress>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Canlı lvetop & dbtop Metrikleri -->
                <div class="row g-3 mb-4">
                    <div class="col-12 col-xl-6">
                        <div class="panel-card mb-0">
                            <div class="panel-header">
                                <h3 class="panel-title"><span>{{ t('lvetop_title') || 'Canlı Kiracı Kaynak İzleme (lvetop)' }}</span></h3>
                                <select v-model="lveSort" @change="fetchLiveStats" class="zmax-input zmax-input-sm">
                                    <option value="ep">EP Sıralı</option>
                                    <option value="cpu">CPU Sıralı</option>
                                    <option value="mem">RAM Sıralı</option>
                                </select>
                            </div>
                            <div class="table-responsive">
                                <table class="table-zmax w-100">
                                    <thead>
                                        <tr>
                                            <th>Domain / Kiracı</th>
                                            <th>CPU %</th>
                                            <th>RAM (MB)</th>
                                            <th>EP</th>
                                            <th>508</th>
                                            <th>Durum</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <tr v-if="!lvetopItems.length">
                                            <td colspan="6" class="text-center text-muted-custom py-3">Kiracı örneği bekleniyor.</td>
                                        </tr>
                                        <tr v-for="item in lvetopItems" :key="item.domain">
                                            <td>
                                                <strong class="text-white-custom">{{ item.domain }}</strong>
                                                <div class="small text-muted-custom"><code>{{ item.tenant_user }}</code></div>
                                            </td>
                                            <td>{{ item.cpu_percent }}% / {{ item.cpu_quota_percent }}%</td>
                                            <td>{{ item.mem_used_mb }} / {{ item.mem_max_mb }}</td>
                                            <td>{{ item.active_ep }} / {{ item.entry_processes }}</td>
                                            <td>{{ item.ep_faults_508 }}</td>
                                            <td><span class="status-capsule" :class="lveStatusClass(item.status)">{{ item.status }}</span></td>
                                        </tr>
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    </div>

                    <div class="col-12 col-xl-6">
                        <div class="panel-card mb-0">
                            <div class="panel-header">
                                <h3 class="panel-title"><span>{{ t('dbtop_title') || 'Canlı DB Governor İzleme (dbtop)' }}</span></h3>
                                <span class="zmax-window-pill">1s · 15s · 1m · 5m</span>
                            </div>
                            <div class="table-responsive">
                                <table class="table-zmax w-100">
                                    <thead>
                                        <tr>
                                            <th>Domain</th>
                                            <th>Mod</th>
                                            <th>Bağlantı</th>
                                            <th>1s / 1m CPU (ms)</th>
                                            <th>Durum</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <tr v-if="!dbtopItems.length">
                                            <td colspan="5" class="text-center text-muted-custom py-3">DB Governor verisi bekleniyor.</td>
                                        </tr>
                                        <tr v-for="row in dbtopItems" :key="row.domain">
                                            <td><strong class="text-white-custom">{{ row.domain }}</strong></td>
                                            <td><span class="status-capsule status-orange">{{ row.db_mode }}</span></td>
                                            <td>{{ row.active_connections }} / {{ row.max_connections }}</td>
                                            <td><code>{{ row.cpu_1s_ms }}</code> / <code>{{ row.cpu_1m_ms }}</code></td>
                                            <td>
                                                <span class="status-capsule" :class="row.throttled ? 'status-danger' : 'status-active'">
                                                    {{ row.throttled ? 'Kısıtlı' : 'Normal' }}
                                                </span>
                                            </td>
                                        </tr>
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Listener - VHost Eşleme Matrisi -->
                <div class="panel-card">
                    <div class="panel-header">
                        <h3 class="panel-title">
                            <svg class="icon panel-icon text-orange" viewBox="0 0 24 24" fill="none" stroke="currentColor">
                                <polygon points="12 2 2 7 12 12 22 7 12 2"></polygon>
                                <polyline points="2 17 12 22 22 17"></polyline>
                                <polyline points="2 12 12 17 22 12"></polyline>
                            </svg>
                            <span>{{ t('mapping_matrix_title') || 'Dinleyici ➔ Sanal Konak Yönlendirme Matrisi (VHost Map)' }}</span>
                        </h3>
                    </div>
                    <div class="table-responsive">
                        <table class="table-zmax w-100">
                            <thead>
                                <tr>
                                    <th>Dinleyici (Port)</th>
                                    <th>IP</th>
                                    <th>Protokol</th>
                                    <th>Hizmet Verilen VHostlar</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-for="m in mappings" :key="m.listener">
                                    <td><strong class="text-orange">{{ m.listener }}</strong></td>
                                    <td><code>{{ m.ip_port }}</code></td>
                                    <td>{{ m.protocol || 'HTTP/1.1' }}</td>
                                    <td>
                                        <div class="d-flex flex-wrap gap-1">
                                            <span v-for="vh in m.vhosts" :key="vh" class="badge bg-dark border border-secondary text-silver">
                                                {{ vh }}
                                            </span>
                                            <template v-if="m.listener && m.listener.includes('443') && vhosts.length">
                                                <span v-for="v in vhosts" :key="v.domain" class="badge bg-dark border border-secondary text-silver">
                                                    {{ v.domain }} (SNI)
                                                </span>
                                            </template>
                                        </div>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

            </div>
        `
    };
})(window);
