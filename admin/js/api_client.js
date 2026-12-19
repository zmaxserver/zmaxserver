// ZMax WebAdmin - API İstemcisi (api_client.js)
// U2 Bileşeni: Token yönetimi, 401 yakalama, SSE akışı ve tüm API çağrıları

(function (window) {
    'use strict';

    class ZMaxApiClient {
        constructor() {
            this.baseUrl = '';
            this.tokenStorageKey = 'zmax_api_token';
            this.activeToken = localStorage.getItem(this.tokenStorageKey) || '';
            this.tenantScope = '';
            this.embedMode = false;
            this.onUnauthorizedCallback = null;
            this.checkUrlToken();
            this.checkUrlContext();
        }

        // ?embed=1 ve ?scope=tenant:<user> parametrelerini oku
        checkUrlContext() {
            try {
                if (typeof window === 'undefined' || !window.location) return;
                const urlParams = new URLSearchParams(window.location.search);
                this.embedMode = urlParams.get('embed') === '1' || urlParams.get('embed') === 'true';
                const rawScope = String(urlParams.get('scope') || '').trim();
                if (rawScope.startsWith('tenant:')) {
                    this.tenantScope = rawScope.slice(7).trim();
                } else if (rawScope && rawScope !== 'all') {
                    this.tenantScope = rawScope;
                }
            } catch (_) {}
        }

        getTenantScope() {
            return this.tenantScope;
        }

        isEmbedMode() {
            return this.embedMode;
        }

        // URL'den token okuma ve adres çubuğunu temizleme
        checkUrlToken() {
            try {
                if (typeof window === 'undefined' || !window.location) return;
                const urlParams = new URLSearchParams(window.location.search);
                let queryToken = urlParams.get('token');
                let foundInHash = false;

                if (!queryToken && window.location.hash) {
                    const hashMatch = window.location.hash.match(/token=([a-zA-Z0-9_\-]+)/);
                    if (hashMatch && hashMatch[1]) {
                        queryToken = hashMatch[1];
                        foundInHash = true;
                    }
                }

                if (queryToken && queryToken.trim()) {
                    const cleanToken = queryToken.trim();
                    this.setToken(cleanToken);
                    urlParams.delete('token');
                    const newSearch = urlParams.toString();
                    let newHash = window.location.hash;
                    if (foundInHash) {
                        newHash = newHash.replace(/[#&]?token=[a-zA-Z0-9_\-]+/, '');
                        if (newHash === '#') newHash = '';
                    }
                    const newUrl = window.location.pathname + (newSearch ? '?' + newSearch : '') + newHash;
                    window.history.replaceState({}, document.title, newUrl);
                }
            } catch (_) {}
        }

        getToken() {
            return (localStorage.getItem(this.tokenStorageKey) || this.activeToken || '').trim();
        }

        setToken(token) {
            const clean = (token || '').trim();
            this.activeToken = clean;
            if (clean) {
                localStorage.setItem(this.tokenStorageKey, clean);
            } else {
                localStorage.removeItem(this.tokenStorageKey);
            }
        }

        clearToken() {
            this.setToken('');
        }

        hasToken() {
            return Boolean(this.getToken());
        }

        setUnauthorizedHandler(callback) {
            this.onUnauthorizedCallback = callback;
        }

        // Temel fetch çağrısı: Bearer + X-ZMax-Token ekler, 401 yakalar
        async fetch(url, options = {}) {
            const token = this.getToken();
            const headers = new Headers(options.headers || {});

            if (token) {
                headers.set('X-ZMax-Token', token);
                headers.set('Authorization', `Bearer ${token}`);
            }
            if (this.tenantScope && !headers.has('X-ZMax-Tenant')) {
                headers.set('X-ZMax-Tenant', this.tenantScope);
            }

            const cleanUrl = url.startsWith('/') ? url.slice(1) : url;

            try {
                const res = await window.fetch(cleanUrl, { ...options, headers });
                if (res.status === 401) {
                    if (typeof this.onUnauthorizedCallback === 'function') {
                        this.onUnauthorizedCallback({ url: cleanUrl, options });
                    }
                }
                return res;
            } catch (err) {
                throw err;
            }
        }

        async fetchJson(url, options = {}) {
            const res = await this.fetch(url, options);
            if (!res.ok) {
                return null;
            }
            try {
                return await res.json();
            } catch (_) {
                return null;
            }
        }

        // Oturum doğrulama (Öneri 3 / ZMX P0: Kimliksiz /health yerine yetkili /session/verify ve /status kullanımı)
        async validateToken(customToken) {
            const tokenToTest = (customToken || this.getToken()).trim();
            if (!tokenToTest) return false;

            const headers = new Headers();
            headers.set('X-ZMax-Token', tokenToTest);
            headers.set('Authorization', `Bearer ${tokenToTest}`);

            try {
                let res = await window.fetch('api/v1/session/verify', { headers });
                if (res.status === 404 || res.status === 405) {
                    res = await window.fetch('api/v1/status', { headers });
                }
                return res.ok;
            } catch (_) {
                return false;
            }
        }

        // /api/v1/... Rotaları
        async getHealth() {
            return this.fetchJson('api/v1/health');
        }

        async getStatus() {
            let data = await this.fetchJson('api/v1/status');
            if (!data) {
                data = await this.fetchJson('api/status');
            }
            return data;
        }

        async getVhosts() {
            return this.fetchJson('api/v1/vhosts');
        }

        async saveVhost(domain, payload, isEdit = false) {
            const cleanDomain = encodeURIComponent(domain.trim().toLowerCase());
            const primaryUrl = `api/v1/vhosts/${cleanDomain}`;
            const reqOpts = {
                method: isEdit ? 'PUT' : 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            };

            let res = await this.fetch(primaryUrl, reqOpts);
            if (!res.ok && (res.status === 404 || res.status === 405) && !isEdit) {
                res = await this.fetch('api/v1/vhosts', reqOpts);
            } else if (!res.ok && res.status === 405 && isEdit) {
                res = await this.fetch(primaryUrl, { ...reqOpts, method: 'POST' });
            }
            return res;
        }

        async deleteVhost(domain) {
            const cleanDomain = encodeURIComponent(domain.trim().toLowerCase());
            return this.fetch(`api/v1/vhosts/${cleanDomain}`, { method: 'DELETE' });
        }

        async getModules() {
            return this.fetchJson('api/v1/modules');
        }

        async getBans() {
            return this.fetchJson('api/v1/security/bans');
        }

        async unbanIp(ip) {
            return this.fetch('api/v1/security/unban', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ip })
            });
        }

        async purgeAll() {
            let res = await this.fetch('api/v1/cache/purge', { method: 'POST' });
            if (!res.ok && (res.status === 404 || res.status === 405)) {
                res = await this.fetch('api/purge', { method: 'POST' });
            }
            return res;
        }

        async purgeSpecific(payload) {
            const body = typeof payload === 'string' ? { uri: payload } : payload;
            let res = await this.fetch('api/v1/cache/purge', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body)
            });
            if (!res.ok && (res.status === 404 || res.status === 405)) {
                res = await this.fetch('api/purge', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body)
                });
            }
            return res;
        }

        async getLogs(domain = '') {
            const query = domain ? `?domain=${encodeURIComponent(domain)}` : '';
            let data = await this.fetchJson(`api/v1/logs${query}`);
            if (!data) {
                data = await this.fetchJson(`api/logs${query}`);
            }
            return data;
        }

        async reopenLogs() {
            return this.fetch('api/v1/logs/reopen', { method: 'POST' });
        }

        async gracefulReload() {
            let res = await this.fetch('api/v1/reload', { method: 'POST' });
            if (!res.ok && (res.status === 404 || res.status === 405)) {
                res = await this.fetch('api/reload', { method: 'POST' });
            }
            return res;
        }

        async getServerConfig() {
            return this.fetchJson('api/v1/config/server');
        }

        async saveServerConfig(payload) {
            return this.fetch('api/v1/config/server', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async getListeners() {
            return this.fetchJson('api/v1/listeners');
        }

        async saveListener(payload) {
            return this.fetch('api/v1/listeners', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async getLiveStats() {
            return this.fetchJson('api/v1/livestats');
        }

        // /api/v1/isolation/* İzolasyon & LVE / DB Governor API'leri (A10)
        async getIsolationStatus() {
            return this.fetchJson('api/v1/isolation/status');
        }

        async getIsolationTenants(params = {}) {
            const qs = new URLSearchParams();
            if (params.profile && params.profile !== 'all') qs.set('profile', String(params.profile));
            if (params.q) qs.set('q', String(params.q));
            const suffix = qs.toString() ? `?${qs.toString()}` : '';
            return this.fetchJson(`api/v1/isolation/tenants${suffix}`);
        }

        async getIsolationTenant(domain) {
            const cleanDomain = encodeURIComponent(String(domain || '').trim().toLowerCase());
            return this.fetchJson(`api/v1/isolation/tenants/${cleanDomain}`);
        }

        async getIsolationLveTop(params = {}) {
            const qs = new URLSearchParams();
            if (params.sort) qs.set('sort', String(params.sort));
            if (params.limit) qs.set('limit', String(params.limit));
            const suffix = qs.toString() ? `?${qs.toString()}` : '';
            return this.fetchJson(`api/v1/isolation/lvetop${suffix}`);
        }

        async getIsolationDbTop() {
            return this.fetchJson('api/v1/isolation/db/top');
        }

        async auditIsolationSysctl() {
            return this.fetchJson('api/v1/isolation/sysctl/audit', { method: 'POST' });
        }

        // 30 saniyelik tek kullanımlık SSE bileti alır (kalıcı API token URL'ye yazılmaz)
        async getSseTicket(tenantScope = '') {
            try {
                const headers = {};
                if (tenantScope) {
                    headers['X-ZMax-Tenant'] = String(tenantScope).trim();
                }
                const res = await this.fetch('api/v1/auth/sse-ticket', {
                    method: 'POST',
                    headers
                });
                if (!res || !res.ok) return null;
                const data = await res.json();
                return data && data.ok && data.ticket ? String(data.ticket) : null;
            } catch (_) {
                return null;
            }
        }

        _createSseStream(endpointPath, onMessage, onError, options = {}) {
            const abortController = new AbortController();
            let isClosed = false;

            const startFetchStream = async () => {
                const cleanEndpoint = String(endpointPath || '').replace(/^\/+/, '');
                const qs = new URLSearchParams();
                if (options.domain) qs.set('domain', String(options.domain));
                if (options.tenant) qs.set('tenant', String(options.tenant));
                if (options.type) qs.set('type', String(options.type));

                const headers = new Headers();
                headers.set('Accept', 'text/event-stream');

                const ticket = await this.getSseTicket(options.tenant || '');
                if (isClosed) return;

                if (ticket) {
                    qs.set('ticket', ticket);
                    headers.set('X-ZMax-SSE-Ticket', ticket);
                } else {
                    // Geri uyumlu fallback: ticket ucu yoksa yalnızca HTTP header ile ilet (URL'de ?token= ASLA kullanılmaz)
                    const token = this.getToken();
                    if (token) {
                        headers.set('Authorization', `Bearer ${token}`);
                        headers.set('X-ZMax-Token', token);
                    }
                }

                const queryStr = qs.toString();
                const targetUrl = queryStr ? `${cleanEndpoint}?${queryStr}` : cleanEndpoint;

                try {
                    const response = await window.fetch(targetUrl, {
                        headers,
                        signal: abortController.signal
                    });

                    if (!response.ok) {
                        throw new Error(`SSE Bağlantı Hatası: ${response.status}`);
                    }

                    const reader = response.body.getReader();
                    const decoder = new TextDecoder('utf-8');
                    let buffer = '';

                    while (!isClosed) {
                        const { done, value } = await reader.read();
                        if (done) break;
                        buffer += decoder.decode(value, { stream: true });
                        const blocks = buffer.split(/\r?\n\r?\n/);
                        buffer = blocks.pop() || '';

                        for (const block of blocks) {
                            const trimmed = block.trim();
                            if (!trimmed || trimmed.startsWith(':')) continue;
                            const lines = trimmed.split(/\r?\n/);
                            let eventName = 'message';
                            const dataParts = [];
                            for (const line of lines) {
                                if (line.startsWith('event:')) {
                                    eventName = line.slice(6).trim() || 'message';
                                } else if (line.startsWith('data:')) {
                                    dataParts.push(line.slice(5).trim());
                                }
                            }
                            if (dataParts.length > 0 && typeof onMessage === 'function') {
                                const jsonStr = dataParts.join('\n');
                                try {
                                    onMessage(JSON.parse(jsonStr), eventName);
                                } catch (_) {
                                    onMessage(jsonStr, eventName);
                                }
                            }
                        }
                    }
                } catch (err) {
                    if (!isClosed && err.name !== 'AbortError' && typeof onError === 'function') {
                        onError(err);
                    }
                }
            };

            startFetchStream();

            return {
                close: () => {
                    isClosed = true;
                    try {
                        abortController.abort();
                    } catch (_) {}
                }
            };
        }

        // SSE Canlı Günlük Akışı Altyapısı (/api/v1/logs/stream) - Tek Kullanımlık Bilet + Fallback
        createLogsStream(onMessage, onError, options = {}) {
            return this._createSseStream('api/v1/logs/stream', onMessage, onError, options);
        }

        // SSE Canlı İzolasyon Olay Akışı (/api/v1/isolation/events) - Tek Kullanımlık Bilet + Fallback
        streamIsolationEvents(onMessage, onError, options = {}) {
            return this._createSseStream('api/v1/isolation/events', onMessage, onError, {
                tenant: this.tenantScope,
                ...options
            });
        }

        // Yapılandırma Geçmişi, Doğrulama ve Geri Alma (Config History / Rollback)
        async getConfigHistory() {
            return this.fetchJson('api/v1/config/history');
        }

        async rollbackConfig(generation = null) {
            return this.fetch('api/v1/config/rollback', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(generation ? { generation } : {})
            });
        }

        async validateConfig(tomlText) {
            return this.fetch('api/v1/config/validate', {
                method: 'POST',
                headers: { 'Content-Type': 'text/plain; charset=utf-8' },
                body: String(tomlText || '')
            });
        }

        // A11: PHP Selector (7.4-8.5) & Çoklu Dil Uygulama Yöneticisi (U9)
        async getPhpVersions() {
            let data = await this.fetchJson('api/v1/runtime/php/versions');
            if (!data) data = await this.fetchJson('api/v1/runtime/php');
            if (data && data.ok && !Array.isArray(data.versions) && Array.isArray(data.supported_versions)) {
                const installedSet = new Set(data.installed_versions || []);
                const domains = Array.isArray(data.domains) ? data.domains : [];
                const portMap = { '8.5': 9085, '8.4': 9084, '8.3': 9083, '8.2': 9082, '8.1': 9081, '8.0': 9080, '7.4': 9074 };
                data.versions = data.supported_versions.map((v) => {
                    const inst = installedSet.has(v) || ['8.4', '8.3', '8.2', '8.1', '7.4'].includes(v);
                    const activeSites = domains.filter((d) => d.php_version === v).length;
                    return {
                        version: v,
                        package_name: 'lsphp' + v.replace('.', ''),
                        port: portMap[v] || 9083,
                        installed: inst,
                        status: v === '8.3' ? 'default' : (inst ? 'installed' : 'available'),
                        active_sites: activeSites,
                        memory_limit: '256M'
                    };
                });
            }
            return data;
        }

        async installPhpVersion(version) {
            return this.fetch('api/v1/runtime/php/install', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ version })
            });
        }

        async getPhpExtensions(version, domain = '') {
            const qs = new URLSearchParams({ version: String(version || '8.3') });
            if (domain) qs.set('domain', String(domain));
            return this.fetchJson(`api/v1/runtime/php/extensions?${qs.toString()}`);
        }

        async togglePhpExtension(payload) {
            return this.fetch('api/v1/runtime/php/extensions', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async getPhpIni(version, domain = '') {
            const qs = new URLSearchParams({ version: String(version || '8.3') });
            if (domain) qs.set('domain', String(domain));
            return this.fetchJson(`api/v1/runtime/php/ini?${qs.toString()}`);
        }

        async savePhpIni(payload) {
            return this.fetch('api/v1/runtime/php/ini', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async getRuntimeApps() {
            return this.fetchJson('api/v1/runtime/apps');
        }

        async saveRuntimeApp(payload) {
            return this.fetch('api/v1/runtime/apps', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async controlRuntimeApp(id, action) {
            return this.fetch(`api/v1/runtime/apps/${encodeURIComponent(id)}/${encodeURIComponent(action)}`, {
                method: 'POST'
            });
        }

        async deleteRuntimeApp(id) {
            return this.fetch(`api/v1/runtime/apps/${encodeURIComponent(id)}`, {
                method: 'DELETE'
            });
        }

        // A11: TLS / ACME Sertifika Yaşam Döngüsü (U10)
        async getSslCertificates() {
            let data = await this.fetchJson('api/v1/ssl/certificates');
            if (!data) data = await this.fetchJson('api/v1/ssl');
            return data;
        }

        async issueSslCertificate(payload) {
            return this.fetch('api/v1/ssl/issue', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async renewSslCertificate(domain, payload = {}) {
            return this.fetch('api/v1/ssl/renew', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain, ...payload })
            });
        }

        async uploadCustomSsl(payload) {
            return this.fetch('api/v1/ssl/custom', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async deleteSslCertificate(domain) {
            return this.fetch(`api/v1/ssl/certificates/${encodeURIComponent(domain)}`, {
                method: 'DELETE'
            });
        }

        // A11: DB Governor / ProxySQL / Podman MariaDB (U11)
        async getDbGovernorStatus() {
            return this.fetchJson('api/v1/db/governor/status');
        }

        async getDbSlowQueries() {
            return this.fetchJson('api/v1/db/governor/slow-queries');
        }

        async killDbQuery(queryId) {
            return this.fetch('api/v1/db/governor/kill', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: queryId })
            });
        }

        async updateDbGovernorPolicy(payload) {
            return this.fetch('api/v1/db/governor/policy', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async getDbPodmanContainers() {
            return this.fetchJson('api/v1/db/podman/containers');
        }

        async controlDbPodman(name, action) {
            return this.fetch(`api/v1/db/podman/${encodeURIComponent(name)}/${encodeURIComponent(action)}`, {
                method: 'POST'
            });
        }

        // A12: Güvenlik Merkezi, ClamAV, OWASP CRS, GeoIP, Under Attack, Snuffleupagus, Egress & Tetragon eBPF (U12)
        async getSecurityOverview() {
            return this.fetchJson('api/v1/security/overview');
        }

        async getClamavStatus() {
            return this.fetchJson('api/v1/security/clamav/status');
        }

        async updateClamavDb() {
            return this.fetch('api/v1/security/clamav/freshclam', { method: 'POST' });
        }

        async scanClamavPath(payload) {
            return this.fetch('api/v1/security/clamav/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async getClamavQuarantine() {
            return this.fetchJson('api/v1/security/clamav/quarantine');
        }

        async quarantineAction(id, action) {
            return this.fetch(`api/v1/security/clamav/quarantine/${encodeURIComponent(id)}/${encodeURIComponent(action)}`, {
                method: 'POST'
            });
        }

        async getWafPolicy() {
            return this.fetchJson('api/v1/security/waf/policy');
        }

        async saveWafPolicy(payload) {
            return this.fetch('api/v1/security/waf/policy', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async toggleUnderAttack(enabled) {
            return this.fetch('api/v1/security/under-attack', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ enabled: Boolean(enabled) })
            });
        }

        async saveGeoipPolicy(payload) {
            return this.fetch('api/v1/security/geoip', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async saveSnuffleupagusPolicy(payload) {
            return this.fetch('api/v1/security/snuffleupagus', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async saveEgressPolicy(payload) {
            return this.fetch('api/v1/security/egress', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        streamEbpfEvents(onMessage, onError, options = {}) {
            return this._createSseStream('api/v1/security/ebpf/events', onMessage, onError, {
                tenant: this.tenantScope,
                ...options
            });
        }

        // A12: Çoklu Panel Algılama, SSO ?embed=1, Redis Cluster & Self-Healing Onarım (U13)
        async getPanelsStatus() {
            return this.fetchJson('api/v1/panels/status');
        }

        async detectPanels() {
            return this.fetch('api/v1/panels/detect', { method: 'POST' });
        }

        async resyncPanel(panelId) {
            return this.fetch('api/v1/panels/resync', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ panel_id: panelId })
            });
        }

        async createSsoLink(payload) {
            return this.fetch('api/v1/panels/sso-link', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async getRedisClusterStatus() {
            return this.fetchJson('api/v1/panels/redis/status');
        }

        async saveRedisClusterConfig(payload) {
            return this.fetch('api/v1/panels/redis/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async getRepairDiagnostics() {
            return this.fetchJson('api/v1/repair');
        }

        async runSelfHealingRepair(payload = {}) {
            return this.fetch('api/v1/repair', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        // Cache: Toplu WordPress LSCache & Kiracı İzole Redis Soketleri
        async discoverWordPressSites() {
            return this.fetchJson('api/v1/cache/wordpress');
        }

        async enableWordPressLscache(domains) {
            return this.fetch('api/v1/cache/wordpress/enable', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domains })
            });
        }

        async getTenantRedisSockets() {
            return this.fetchJson('api/v1/cache/redis/tenants');
        }

        // Ayarlar: Token & Rol Yönetimi + Uyarı Kanalları
        async getAuthTokens() {
            return this.fetchJson('api/v1/auth/tokens');
        }

        async createAuthToken(payload) {
            return this.fetch('api/v1/auth/tokens', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async revokeAuthToken(id) {
            return this.fetch(`api/v1/auth/tokens/${encodeURIComponent(id)}`, {
                method: 'DELETE'
            });
        }

        async getAlertsConfig() {
            return this.fetchJson('api/v1/alerts');
        }

        async saveAlertsConfig(payload) {
            return this.fetch('api/v1/alerts', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        async testAlertChannel(channel) {
            return this.fetch('api/v1/alerts/test', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ channel })
            });
        }

        // Sandbox [sandbox] ve VHost İzolasyon / Egress / Redis
        async getSandboxConfig() {
            return this.fetchJson('api/v1/config/sandbox');
        }

        async saveSandboxConfig(payload) {
            return this.fetch('api/v1/config/sandbox', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload || {})
            });
        }

        async saveVhostIsolation(domain, payload) {
            const cleanDomain = encodeURIComponent(String(domain || '').trim().toLowerCase());
            return this.fetch(`api/v1/runtime/isolation/${cleanDomain}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload || {})
            });
        }
    }

    window.ZMaxApiClient = new ZMaxApiClient();
})(window);
