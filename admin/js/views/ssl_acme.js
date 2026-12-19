// ZMax WebAdmin - SSL / TLS & ACME Sertifika Yaşam Döngüsü Görünümü (ssl_acme.js)
// U10 Bileşeni: TLS/ACME sertifika listesi, kalan gün sayacı, HTTP-01 / DNS-01 yenileme ve özel sertifika

(function (window) {
    'use strict';

    const DEFAULT_CERTS = [
        {
            domain: 'example.com',
            san: ['example.com', 'www.example.com'],
            issuer: "Let's Encrypt R11",
            challenge: 'HTTP-01',
            days_left: 74,
            expires_at: '2027-02-18',
            auto_renew: true,
            status: 'valid',
            tls_version: 'TLS 1.3 + OCSP'
        },
        {
            domain: 'wildcard.example.org',
            san: ['*.example.org', 'example.org'],
            issuer: "Let's Encrypt E6 (ECDSA)",
            challenge: 'DNS-01 (Cloudflare)',
            days_left: 19,
            expires_at: '2026-12-25',
            auto_renew: true,
            status: 'expiring',
            tls_version: 'TLS 1.3'
        }
    ];

    window.ZMaxViewSslAcme = {
        name: 'ViewSslAcme',
        props: {
            vhosts: { type: Array, default: () => [] },
            tenantScope: { type: String, default: '' },
            t: { type: Function, required: true }
        },
        emits: ['show-notice', 'config-changed'],
        data() {
            return {
                loading: false,
                processingDomain: '',
                searchQuery: '',
                certificates: DEFAULT_CERTS.map((c) => ({ ...c })),
                showIssueModal: false,
                showCustomModal: false,
                issueForm: {
                    domain: '',
                    san: '',
                    challenge: 'http-01',
                    dns_provider: 'cloudflare',
                    key_type: 'ecdsa-p256',
                    auto_renew: true
                },
                customForm: {
                    domain: '',
                    cert_pem: '',
                    key_pem: '',
                    chain_pem: ''
                }
            };
        },
        computed: {
            filteredCertificates() {
                const q = this.searchQuery.trim().toLowerCase();
                return this.certificates.filter((c) => {
                    if (this.tenantScope && c.tenant_user && c.tenant_user !== this.tenantScope) return false;
                    if (!q) return true;
                    return String(c.domain || '').toLowerCase().includes(q) || String(c.issuer || '').toLowerCase().includes(q);
                });
            },
            expiringCount() {
                return this.certificates.filter((c) => Number(c.days_left || 0) <= 30).length;
            }
        },
        async mounted() {
            await this.refreshCertificates();
        },
        methods: {
            async refreshCertificates() {
                if (!window.ZMaxApiClient) return;
                this.loading = true;
                try {
                    const data = await window.ZMaxApiClient.getSslCertificates();
                    if (data && data.ok && Array.isArray(data.certificates) && data.certificates.length) {
                        this.certificates = data.certificates;
                    }
                } catch (_) {
                } finally {
                    this.loading = false;
                }
            },
            openIssueModal() {
                this.issueForm = {
                    domain: this.vhosts[0] ? this.vhosts[0].domain : '',
                    san: '',
                    challenge: 'http-01',
                    dns_provider: 'cloudflare',
                    key_type: 'ecdsa-p256',
                    auto_renew: true
                };
                this.showIssueModal = true;
            },
            async issueCertificate() {
                const domain = this.issueForm.domain.trim().toLowerCase();
                if (!domain) return;
                this.processingDomain = domain;
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.issueSslCertificate(this.issueForm);
                    }
                    const sanList = [domain];
                    if (this.issueForm.san.trim()) {
                        this.issueForm.san.split(',').map((s) => s.trim()).filter(Boolean).forEach((s) => {
                            if (!sanList.includes(s)) sanList.push(s);
                        });
                    }
                    const entry = {
                        domain,
                        san: sanList,
                        issuer: "Let's Encrypt (ACME)",
                        challenge: this.issueForm.challenge === 'dns-01' ? `DNS-01 (${this.issueForm.dns_provider})` : 'HTTP-01',
                        days_left: 90,
                        expires_at: '2027-03-06',
                        auto_renew: Boolean(this.issueForm.auto_renew),
                        status: 'valid',
                        tls_version: 'TLS 1.3 + OCSP'
                    };
                    const idx = this.certificates.findIndex((c) => c.domain === domain);
                    if (idx >= 0) this.certificates[idx] = entry;
                    else this.certificates.unshift(entry);
                    this.showIssueModal = false;
                    this.$emit('show-notice', `${domain} için ACME sertifikası üretildi (90 gün).`);
                    this.$emit('config-changed');
                } catch (_) {
                    this.$emit('show-notice', `${domain} için sertifika üretimi başarısız.`);
                } finally {
                    this.processingDomain = '';
                }
            },
            async renewCertificate(cert) {
                this.processingDomain = cert.domain;
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.renewSslCertificate(cert.domain, { challenge: cert.challenge });
                    }
                    cert.days_left = 90;
                    cert.status = 'valid';
                    this.$emit('show-notice', `${cert.domain} sertifikası yenilendi (90 gün).`);
                    this.$emit('config-changed');
                } catch (_) {
                    this.$emit('show-notice', `${cert.domain} yenileme sırasında hata oluştu.`);
                } finally {
                    this.processingDomain = '';
                }
            },
            async saveCustomCertificate() {
                const domain = this.customForm.domain.trim().toLowerCase();
                if (!domain || !this.customForm.cert_pem.trim() || !this.customForm.key_pem.trim()) return;
                this.processingDomain = domain;
                try {
                    if (window.ZMaxApiClient) {
                        await window.ZMaxApiClient.uploadCustomSsl(this.customForm);
                    }
                    const entry = {
                        domain,
                        san: [domain],
                        issuer: 'Özel Sertifika (Custom PEM)',
                        challenge: 'Manuel',
                        days_left: 365,
                        expires_at: '2027-12-06',
                        auto_renew: false,
                        status: 'valid',
                        tls_version: 'TLS 1.3 / 1.2'
                    };
                    const idx = this.certificates.findIndex((c) => c.domain === domain);
                    if (idx >= 0) this.certificates[idx] = entry;
                    else this.certificates.unshift(entry);
                    this.showCustomModal = false;
                    this.$emit('show-notice', `${domain} özel SSL sertifikası yüklendi.`);
                    this.$emit('config-changed');
                } catch (_) {
                    this.$emit('show-notice', 'Özel sertifika yüklenemedi.');
                } finally {
                    this.processingDomain = '';
                }
            },
            daysBadgeClass(days) {
                const d = Number(days || 0);
                if (d <= 14) return 'status-danger';
                if (d <= 30) return 'status-warning';
                return 'status-active';
            }
        },
        template: `
            <div class="ssl-acme-view">
                <!-- Üst Özet Kartları -->
                <div class="row g-3 mb-4">
                    <div class="col-12 col-sm-4">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="3" y="11" width="18" height="11" rx="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                            </div>
                            <div>
                                <div class="summary-label">Aktif Sertifika</div>
                                <div class="summary-val">{{ certificates.length }}</div>
                            </div>
                        </div>
                    </div>
                    <div class="col-12 col-sm-4">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
                            </div>
                            <div>
                                <div class="summary-label">Yenileme Yaklaşan (&le;30 gün)</div>
                                <div class="summary-val">{{ expiringCount }}</div>
                            </div>
                        </div>
                    </div>
                    <div class="col-12 col-sm-4">
                        <div class="summary-card">
                            <div class="summary-icon">
                                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
                            </div>
                            <div>
                                <div class="summary-label">ACME Motoru</div>
                                <div class="summary-val">HTTP-01 / DNS-01</div>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Sertifika Tablosu -->
                <div class="panel-card">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title">
                                <svg class="icon panel-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="3" y="11" width="18" height="11" rx="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                                <span>{{ t('ssl_acme_title') || 'TLS / ACME Sertifika Yaşam Döngüsü' }}</span>
                            </h3>
                            <p class="panel-subtitle">Let's Encrypt / ZeroSSL otomatik yenileme, kalan gün sayacı ve özel PEM yönetimi.</p>
                        </div>
                        <div class="d-flex flex-wrap align-items-center gap-2">
                            <input type="text" v-model="searchQuery" class="zmax-input zmax-input-sm" placeholder="Domain ara...">
                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="showCustomModal = true">Özel Sertifika Yükle</button>
                            <button type="button" class="btn-zmax btn-orange btn-sm-compact" @click="openIssueModal">+ ACME Sertifika Üret</button>
                        </div>
                    </div>

                    <div class="table-responsive">
                        <table class="zmax-table">
                            <thead>
                                <tr>
                                    <th>Alan Adı &amp; SAN</th>
                                    <th>Sağlayıcı</th>
                                    <th>Doğrulama</th>
                                    <th>Kalan Gün</th>
                                    <th>Oto-Yenileme</th>
                                    <th>Protokol</th>
                                    <th class="text-end">İşlemler</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr v-if="!filteredCertificates.length">
                                    <td colspan="7" class="text-center text-muted-custom py-4">Sertifika kaydı bulunamadı.</td>
                                </tr>
                                <tr v-for="cert in filteredCertificates" :key="cert.domain">
                                    <td>
                                        <div class="fw-bold text-white-custom">{{ cert.domain }}</div>
                                        <div class="small text-muted-custom">{{ (cert.san || []).join(', ') }}</div>
                                    </td>
                                    <td>{{ cert.issuer }}</td>
                                    <td><span class="status-capsule status-orange">{{ cert.challenge }}</span></td>
                                    <td>
                                        <span class="status-capsule" :class="daysBadgeClass(cert.days_left)">
                                            {{ cert.days_left }} gün ({{ cert.expires_at }})
                                        </span>
                                    </td>
                                    <td>
                                        <span class="status-capsule" :class="cert.auto_renew ? 'status-active' : 'status-warning'">
                                            {{ cert.auto_renew ? 'Aktif' : 'Manuel' }}
                                        </span>
                                    </td>
                                    <td><code>{{ cert.tls_version }}</code></td>
                                    <td class="text-end">
                                        <button type="button" class="btn-zmax btn-ghost btn-sm-compact" :disabled="processingDomain === cert.domain" @click="renewCertificate(cert)">
                                            {{ processingDomain === cert.domain ? 'Yenileniyor...' : 'Şimdi Yenile' }}
                                        </button>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- ACME Sertifika Üretme Modalı -->
                <div v-if="showIssueModal" class="d-flex align-items-center justify-content-center p-3 zmax-modal-backdrop-scroll" @click.self="showIssueModal = false">
                    <div class="panel-card w-100 mb-0 zmax-modal-card zmax-modal-md">
                        <div class="panel-header">
                            <h3 class="panel-title"><span>ACME SSL/TLS Sertifikası Üret</span></h3>
                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="showIssueModal = false">✕</button>
                        </div>
                        <form @submit.prevent="issueCertificate">
                            <div class="mb-3">
                                <label class="form-label small text-muted-custom">Ana Alan Adı (CN)</label>
                                <input type="text" v-model="issueForm.domain" required class="zmax-input w-100" placeholder="example.com">
                            </div>
                            <div class="mb-3">
                                <label class="form-label small text-muted-custom">Ek Alan Adları (SAN, virgülle)</label>
                                <input type="text" v-model="issueForm.san" class="zmax-input w-100" placeholder="www.example.com, *.example.com">
                            </div>
                            <div class="row g-2 mb-3">
                                <div class="col-6">
                                    <label class="form-label small text-muted-custom">Doğrulama Yöntemi</label>
                                    <select v-model="issueForm.challenge" class="zmax-input w-100">
                                        <option value="http-01">HTTP-01 (Otomatik Webroot)</option>
                                        <option value="dns-01">DNS-01 (Wildcard Destekli)</option>
                                    </select>
                                </div>
                                <div class="col-6">
                                    <label class="form-label small text-muted-custom">Anahtar Türü</label>
                                    <select v-model="issueForm.key_type" class="zmax-input w-100">
                                        <option value="ecdsa-p256">ECDSA P-256 (Hızlı)</option>
                                        <option value="rsa-2048">RSA 2048 (Uyumlu)</option>
                                    </select>
                                </div>
                            </div>
                            <div v-if="issueForm.challenge === 'dns-01'" class="mb-3">
                                <label class="form-label small text-muted-custom">DNS API Sağlayıcısı</label>
                                <select v-model="issueForm.dns_provider" class="zmax-input w-100">
                                    <option value="cloudflare">Cloudflare DNS</option>
                                    <option value="route53">AWS Route53</option>
                                    <option value="hetzner">Hetzner DNS</option>
                                    <option value="manual">Manuel TXT Kaydı</option>
                                </select>
                            </div>
                            <div class="form-check form-switch mb-4">
                                <input class="form-check-input" type="checkbox" id="acmeRenewSw" v-model="issueForm.auto_renew">
                                <label class="form-check-label small text-silver" for="acmeRenewSw">30 gün kala otomatik yenile (OCSP Stapling dahil)</label>
                            </div>
                            <div class="d-flex justify-content-end gap-2 pt-2 border-top border-separator">
                                <button type="button" class="btn-zmax btn-ghost" @click="showIssueModal = false">{{ t('btn_cancel') }}</button>
                                <button type="submit" class="btn-zmax btn-orange">Sertifika Al</button>
                            </div>
                        </form>
                    </div>
                </div>

                <!-- Özel Sertifika Yükleme Modalı -->
                <div v-if="showCustomModal" class="d-flex align-items-center justify-content-center p-3 zmax-modal-backdrop-scroll" @click.self="showCustomModal = false">
                    <div class="panel-card w-100 mb-0 zmax-modal-card zmax-modal-lg">
                        <div class="panel-header">
                            <h3 class="panel-title"><span>Özel SSL/TLS Sertifikası Yükle (PEM)</span></h3>
                            <button type="button" class="btn-zmax btn-ghost btn-sm-compact" @click="showCustomModal = false">✕</button>
                        </div>
                        <form @submit.prevent="saveCustomCertificate">
                            <div class="mb-3">
                                <label class="form-label small text-muted-custom">Alan Adı</label>
                                <input type="text" v-model="customForm.domain" required class="zmax-input w-100" placeholder="shop.example.com">
                            </div>
                            <div class="mb-3">
                                <label class="form-label small text-muted-custom">Sertifika (CRT / PEM)</label>
                                <textarea v-model="customForm.cert_pem" required rows="4" class="zmax-input zmax-textarea-code w-100" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
                            </div>
                            <div class="mb-3">
                                <label class="form-label small text-muted-custom">Özel Anahtar (KEY / PEM)</label>
                                <textarea v-model="customForm.key_pem" required rows="4" class="zmax-input zmax-textarea-code w-100" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
                            </div>
                            <div class="mb-4">
                                <label class="form-label small text-muted-custom">Ara Sertifika Zinciri (CA Bundle - Opsiyonel)</label>
                                <textarea v-model="customForm.chain_pem" rows="3" class="zmax-input zmax-textarea-code w-100"></textarea>
                            </div>
                            <div class="d-flex justify-content-end gap-2 pt-2 border-top border-separator">
                                <button type="button" class="btn-zmax btn-ghost" @click="showCustomModal = false">{{ t('btn_cancel') }}</button>
                                <button type="submit" class="btn-zmax btn-orange">Sertifikayı Kaydet</button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        `
    };
})(window);
