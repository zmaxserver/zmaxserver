/**
 * ZMAX Server - aaPanel Adaptörü İstemci Etkileşimi
 * Sıfır inline onclick/style; delegasyon + ZmaxSsoEmbed kullanır.
 */
(function () {
    'use strict';

    function setStatus(message, isError) {
        var box = document.getElementById('zmaxAaStatus');
        if (!box) {
            return;
        }
        box.classList.remove('d-none', 'alert-info', 'alert-danger');
        box.classList.add(isError ? 'alert-danger' : 'alert-info');
        box.textContent = message;
    }

    function initTabs() {
        var tabs = document.querySelectorAll('[data-aa-tab]');
        for (var i = 0; i < tabs.length; i++) {
            tabs[i].addEventListener('click', function () {
                var target = this.getAttribute('data-aa-tab');
                for (var j = 0; j < tabs.length; j++) {
                    tabs[j].classList.remove('active');
                }
                this.classList.add('active');

                var panels = document.querySelectorAll('[data-aa-panel]');
                for (var k = 0; k < panels.length; k++) {
                    panels[k].classList.add('d-none');
                }
                var activePanel = document.getElementById(target);
                if (activePanel) {
                    activePanel.classList.remove('d-none');
                }
            });
        }
    }

    function resolveScope() {
        try {
            var params = new URLSearchParams(window.location.search);
            var scope = params.get('scope');
            if (scope && /^tenant:[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/.test(scope)) {
                return scope;
            }
        } catch (e) {}
        return 'admin';
    }

    function initEmbed() {
        var host = document.getElementById('zmax-aa-embed-host');
        if (!host || !window.ZmaxSsoEmbed) {
            return;
        }
        var scope = resolveScope();
        var scopeLabel = document.getElementById('aaScopeLabel');
        if (scopeLabel) {
            scopeLabel.textContent = scope;
        }

        var baseUrl = host.getAttribute('data-base-url') || '';
        if (!baseUrl) {
            return;
        }

        var params = new URLSearchParams(window.location.search);
        window.ZmaxSsoEmbed.mount(host, {
            baseUrl: baseUrl,
            panel: 'aapanel',
            scope: scope,
            view: host.getAttribute('data-view') || 'isolation',
            token: params.get('sso_token') || ''
        });
    }

    function callPlugin(actionName, payload) {
        var endpoint = '/plugin?action=a&name=zmax_isolation&s=' + encodeURIComponent(actionName);
        var body = new URLSearchParams(payload || {});
        return fetch(endpoint, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                'X-Requested-With': 'XMLHttpRequest'
            },
            body: body.toString()
        }).then(function (r) { return r.json(); });
    }

    function bindActions() {
        document.addEventListener('click', function (ev) {
            var btn = ev.target.closest('[data-aa-action]');
            if (!btn) {
                return;
            }
            var action = btn.getAttribute('data-aa-action');
            var domainEl = document.getElementById('aaDomainInput');
            var userEl = document.getElementById('aaUserInput');
            var profileEl = document.getElementById('aaProfileSelect');
            var domain = domainEl ? domainEl.value.trim() : '';
            var tenantUser = userEl ? userEl.value.trim() : 'www';
            var profile = profileEl ? profileEl.value : 'standard';

            if (action === 'refresh') {
                btn.disabled = true;
                callPlugin('get_status', {})
                    .then(function () { setStatus('Durum bilgileri güncellendi.', false); })
                    .catch(function () { setStatus('aaPanel eklenti uç noktasına ulaşılamadı.', true); })
                    .finally(function () { btn.disabled = false; });
            } else if (action === 'apply') {
                btn.disabled = true;
                callPlugin('apply_tenant', { domain: domain, tenant_user: tenantUser, profile: profile })
                    .then(function (res) {
                        var ok = Boolean(res && res.ok);
                        setStatus(ok ? 'Kiracı izolasyonu uygulandı.' : ((res && res.error && res.error.message) || 'İşlem başarısız.'), !ok);
                    })
                    .catch(function () { setStatus('aaPanel eklenti uç noktasına ulaşılamadı.', true); })
                    .finally(function () { btn.disabled = false; });
            } else if (action === 'scan') {
                btn.disabled = true;
                callPlugin('scan_clamav', { path: '/www/wwwroot/' + domain })
                    .then(function (res) {
                        var ok = Boolean(res && res.ok);
                        setStatus(ok ? 'ClamAV taraması tamamlandı.' : ((res && res.error && res.error.message) || 'Tarama başarısız.'), !ok);
                    })
                    .catch(function () { setStatus('aaPanel eklenti uç noktasına ulaşılamadı.', true); })
                    .finally(function () { btn.disabled = false; });
            }
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        initTabs();
        bindActions();
        initEmbed();
    });
}());
