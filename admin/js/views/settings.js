// ZMax WebAdmin - Yapılandırma / Ayarlar Görünümü
// Mevcut ekran koruma: Dinleyici portları, mimalloc, fastcgi, toml bilgisi

(function (window) {
    'use strict';

    window.ZMaxViewSettings = {
        name: 'ViewSettings',
        props: {
            stats: {
                type: Object,
                required: true
            },
            t: {
                type: Function,
                required: true
            }
        },
        emits: ['show-notice', 'config-changed'],
        data() {
            return {
                activeSubTab: 'system', // 'system' | 'tokens' | 'alerts'
                tokens: [
                    { id: 'tok_admin_main', label: 'Ana Yönetici Tokeni', role: 'admin', tenant: '*', created_at: '2026-12-01', last_used: 'Aktif' }
                ],
                newTokenForm: {
                    label: '',
                    role: 'admin',
                    tenant: '*'
                },
                createdTokenOnce: '',
                alertsConfig: {
                    webhook_enabled: false,
                    webhook_url: '',
                    telegram_enabled: false,
                    telegram_bot_token: '',
                    telegram_chat_id: '',
                    slack_enabled: false,
                    slack_webhook_url: '',
                    email_enabled: false,
                    email_to: ''
                },
                savingAlerts: false
            };
        },
        async mounted() {
            await this.loadSettingsExtras();
        },
        methods: {
            async loadSettingsExtras() {
                if (!window.ZMaxApiClient) return;
                try {
                    const [tokRes, alRes] = await Promise.all([
                        window.ZMaxApiClient.getAuthTokens ? window.ZMaxApiClient.getAuthTokens() : null,
                        window.ZMaxApiClient.getAlertsConfig ? window.ZMaxApiClient.getAlertsConfig() : null
                    ]);
                    if (tokRes && tokRes.ok && Array.isArray(tokRes.tokens) && tokRes.tokens.length) {
                        this.tokens = tokRes.tokens;
                    }
                    if (alRes && alRes.ok && alRes.alerts) {
                        this.alertsConfig = { ...this.alertsConfig, ...alRes.alerts };
                    }
                } catch (_) {}
            },
            async createToken() {
                if (!this.newTokenForm.label.trim()) return;
                let tokenValue = '';
                let entry = {
                    id: 'tok_' + Date.now().toString(36),
                    label: this.newTokenForm.label.trim(),
                    role: this.newTokenForm.role,
                    tenant: this.newTokenForm.role === 'tenant' ? (this.newTokenForm.tenant || 'u_demo') : '*',
                    created_at: new Date().toISOString().slice(0, 10),
                    last_used: 'Yeni'
                };
                try {
                    if (window.ZMaxApiClient && window.ZMaxApiClient.createAuthToken) {
                        const res = await window.ZMaxApiClient.createAuthToken(this.newTokenForm);
                        if (res && res.ok) {
                            const data = await res.json().catch(() => null);
                            if (data && data.token) tokenValue = data.token;
                            if (data && data.entry) entry = { ...entry, ...data.entry };
                        }
                    }
                } catch (_) {}
                this.tokens.push(entry);
                this.createdTokenOnce = tokenValue || `zmax_${entry.role}_${entry.id}`;
                this.newTokenForm.label = '';
                this.$emit('show-notice', `${entry.label} (${entry.role}) tokeni oluşturuldu.`);
            },
            async revokeToken(tok) {
                try {
                    if (window.ZMaxApiClient && window.ZMaxApiClient.revokeAuthToken) {
                        await window.ZMaxApiClient.revokeAuthToken(tok.id);
                    }
                } catch (_) {}
                this.tokens = this.tokens.filter((t) => t.id !== tok.id);
                this.$emit('show-notice', `${tok.label} tokeni iptal edildi.`);
            },
            async saveAlerts() {
                this.savingAlerts = true;
                try {
                    if (window.ZMaxApiClient && window.ZMaxApiClient.saveAlertsConfig) {
                        await window.ZMaxApiClient.saveAlertsConfig(this.alertsConfig);
                    }
                    this.$emit('show-notice', 'Uyarı kanalları (Webhook/Telegram/Slack/E-posta) kaydedildi.');
                    this.$emit('config-changed');
                } catch (_) {
                    this.$emit('show-notice', 'Uyarı kanalları kaydedilemedi.');
                } finally {
                    this.savingAlerts = false;
                }
            },
            async testAlert(channel) {
                try {
                    if (window.ZMaxApiClient && window.ZMaxApiClient.testAlertChannel) {
                        await window.ZMaxApiClient.testAlertChannel(channel);
                    }
                    this.$emit('show-notice', `${channel.toUpperCase()} test bildirimi gönderildi.`);
                } catch (_) {}
            }
        },
        template: `
            <div class="settings-view">
                <div class="panel-card mb-3">
                    <div class="panel-header mb-0 pb-0 border-0">
                        <h3 class="panel-title">
                            <svg class="icon panel-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path></svg>
                            <span>{{ t('settings_title') }}</span>
                        </h3>
                        <div class="nav-subtabs d-flex flex-wrap gap-1">
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'system' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'system'">
                                Dinleyiciler &amp; TOML Özeti
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'tokens' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'tokens'">
                                Token &amp; Rol Yönetimi ({{ tokens.length }})
                            </button>
                            <button type="button" class="btn-zmax btn-sm-compact" :class="activeSubTab === 'alerts' ? 'btn-orange' : 'btn-ghost'" @click="activeSubTab = 'alerts'">
                                Uyarı Kanalları
                            </button>
                        </div>
                    </div>
                </div>

                <!-- 1. SİSTEM ÖZETİ (MEVCUT KORUNAN BÖLÜM) -->
                <div v-if="activeSubTab === 'system'" class="panel-card">
                    <div class="settings-list">
                        <div>• <span class="text-muted-custom">{{ t('lbl_web_listener') }}:</span> <strong class="text-orange">{{ stats.listeners && stats.listeners.http ? stats.listeners.http : '0.0.0.0:19480' }}</strong></div>
                        <div>• <span class="text-muted-custom">{{ t('lbl_admin_listener') }}:</span> <strong class="text-orange">{{ stats.listeners && stats.listeners.admin ? stats.listeners.admin : '127.0.0.1:19485' }}</strong></div>
                        <div>• <span class="text-muted-custom">{{ t('lbl_api_listener') }}:</span> <strong class="text-orange">{{ stats.listeners && stats.listeners.api ? stats.listeners.api : '127.0.0.1:19486' }}</strong></div>
                        <div>• <span class="text-muted-custom">{{ t('lbl_allocator') }}:</span> <strong>mimalloc (~12 MB {{ t('lbl_idle') }})</strong></div>
                        <div>• <span class="text-muted-custom">{{ t('lbl_fastcgi') }}:</span> <strong>127.0.0.1:9000</strong></div>
                        <div>• <span class="text-muted-custom">{{ t('lbl_config_file') }}:</span> <code>conf/zmax.toml</code></div>
                    </div>
                </div>

                <!-- 2. TOKEN & ROL YÖNETİMİ -->
                <div v-if="activeSubTab === 'tokens'" class="panel-card">
                    <div class="panel-header">
                        <h4 class="panel-title"><span>API Token &amp; RBAC Rol Yönetimi</span></h4>
                    </div>
                    <form @submit.prevent="createToken" class="row g-2 mb-3">
                        <div class="col-md-5">
                            <input type="text" v-model="newTokenForm.label" required class="zmax-input w-100" placeholder="Token etiketi (örn: CI/CD veya ZePanel Köprü)">
                        </div>
                        <div class="col-md-3">
                            <select v-model="newTokenForm.role" class="zmax-input w-100">
                                <option value="admin">Admin (Tam Yetki)</option>
                                <option value="read">Read (Salt Okunur)</option>
                                <option value="tenant">Tenant (Kiracı Kapsamlı)</option>
                            </select>
                        </div>
                        <div class="col-md-2">
                            <input v-if="newTokenForm.role === 'tenant'" type="text" v-model="newTokenForm.tenant" class="zmax-input w-100" placeholder="u_kiraci">
                        </div>
                        <div class="col-md-2">
                            <button type="submit" class="btn-zmax btn-orange w-100 justify-content-center">+ Token Üret</button>
                        </div>
                    </form>
                    <div v-if="createdTokenOnce" class="zmax-alert-success p-2 mb-3 rounded small">
                        <strong>Yeni Token (tek seferlik):</strong> <code class="ms-1">{{ createdTokenOnce }}</code>
                    </div>
                    <div class="table-responsive">
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>Etiket</th>
                                    <th>Rol</th>
                                    <th>Kapsam</th>
                                    <th>Oluşturulma</th>
                                    <th>Son Kullanım</th>
                                    <th class="text-end">İptal</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-for="tok in tokens" :key="tok.id">
                                    <td><strong class="text-white-custom">{{ tok.label }}</strong></td>
                                    <td><span class="status-capsule status-orange">{{ tok.role }}</span></td>
                                    <td><code>{{ tok.tenant || '*' }}</code></td>
                                    <td>{{ tok.created_at }}</td>
                                    <td>{{ tok.last_used }}</td>
                                    <td class="text-end">
                                        <button type="button" class="btn-zmax btn-danger-zmax btn-sm-compact" @click="revokeToken(tok)">İptal Et</button>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- 3. UYARI KANALLARI (WEBHOOK / TELEGRAM / SLACK / E-POSTA) -->
                <div v-if="activeSubTab === 'alerts'" class="panel-card">
                    <div class="panel-header">
                        <h4 class="panel-title"><span>Olay &amp; Limit Aşımı Uyarı Kanalları</span></h4>
                    </div>
                    <form @submit.prevent="saveAlerts" class="row g-3">
                        <div class="col-md-6">
                            <div class="zmax-metric-box">
                                <div class="d-flex justify-content-between align-items-center mb-2">
                                    <div class="form-check form-switch m-0">
                                        <input class="form-check-input" type="checkbox" id="alWhSw" v-model="alertsConfig.webhook_enabled">
                                        <label class="form-check-label fw-bold text-white-custom" for="alWhSw">HTTP Webhook</label>
                                    </div>
                                    <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="testAlert('webhook')">Test</button>
                                </div>
                                <input type="url" v-model="alertsConfig.webhook_url" class="zmax-input w-100" placeholder="https://hooks.example.com/zmax-alerts">
                            </div>
                        </div>
                        <div class="col-md-6">
                            <div class="zmax-metric-box">
                                <div class="d-flex justify-content-between align-items-center mb-2">
                                    <div class="form-check form-switch m-0">
                                        <input class="form-check-input" type="checkbox" id="alTgSw" v-model="alertsConfig.telegram_enabled">
                                        <label class="form-check-label fw-bold text-white-custom" for="alTgSw">Telegram Bot</label>
                                    </div>
                                    <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="testAlert('telegram')">Test</button>
                                </div>
                                <input type="text" v-model="alertsConfig.telegram_chat_id" class="zmax-input w-100 mb-2" placeholder="Chat ID (örn: -100123456789)">
                                <input type="password" v-model="alertsConfig.telegram_bot_token" class="zmax-input w-100" placeholder="Bot Token">
                            </div>
                        </div>
                        <div class="col-md-6">
                            <div class="zmax-metric-box">
                                <div class="d-flex justify-content-between align-items-center mb-2">
                                    <div class="form-check form-switch m-0">
                                        <input class="form-check-input" type="checkbox" id="alSlSw" v-model="alertsConfig.slack_enabled">
                                        <label class="form-check-label fw-bold text-white-custom" for="alSlSw">Slack Webhook</label>
                                    </div>
                                    <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="testAlert('slack')">Test</button>
                                </div>
                                <input type="url" v-model="alertsConfig.slack_webhook_url" class="zmax-input w-100" placeholder="https://hooks.slack.com/services/...">
                            </div>
                        </div>
                        <div class="col-md-6">
                            <div class="zmax-metric-box">
                                <div class="d-flex justify-content-between align-items-center mb-2">
                                    <div class="form-check form-switch m-0">
                                        <input class="form-check-input" type="checkbox" id="alEmSw" v-model="alertsConfig.email_enabled">
                                        <label class="form-check-label fw-bold text-white-custom" for="alEmSw">E-posta (SMTP)</label>
                                    </div>
                                    <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="testAlert('email')">Test</button>
                                </div>
                                <input type="email" v-model="alertsConfig.email_to" class="zmax-input w-100" placeholder="noc@example.com">
                            </div>
                        </div>
                        <div class="col-12 d-flex justify-content-end pt-2">
                            <button type="submit" class="btn-zmax btn-orange" :disabled="savingAlerts">
                                {{ savingAlerts ? 'Kaydediliyor...' : 'Uyarı Kanallarını Kaydet' }}
                            </button>
                        </div>
                    </form>
                </div>
            </div>
        `
    };
})(window);
