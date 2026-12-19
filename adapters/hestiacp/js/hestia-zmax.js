/**
 * ZMAX Server - HestiaCP Adaptörü İstemci Etkileşimi
 * Sıfır inline onclick/style; delegasyon + ZmaxSsoEmbed kullanır.
 */
(function () {
    'use strict';

    function setStatus(message, isError) {
        var box = document.getElementById('zmaxHcStatus');
        if (!box) {
            return;
        }
        box.classList.remove('d-none', 'alert-info', 'alert-danger', 'alert-success');
        box.classList.add(isError ? 'alert-danger' : 'alert-info');
        box.textContent = message;
    }

    function initTabs() {
        var buttons = document.querySelectorAll('[data-hc-tab]');
        for (var i = 0; i < buttons.length; i++) {
            buttons[i].addEventListener('click', function () {
                var target = this.getAttribute('data-hc-tab');
                for (var j = 0; j < buttons.length; j++) {
                    buttons[j].classList.remove('active');
                }
                this.classList.add('active');

                var panels = document.querySelectorAll('[data-hc-panel]');
                for (var k = 0; k < panels.length; k++) {
                    panels[k].classList.add('d-none');
                }
                var panel = document.getElementById(target);
                if (panel) {
                    panel.classList.remove('d-none');
                }
            });
        }
    }

    function initEmbed() {
        var host = document.getElementById('zmax-hestia-embed-host');
        if (!host || !window.ZmaxSsoEmbed) {
            return;
        }
        var baseUrl = host.getAttribute('data-base-url') || '';
        if (!baseUrl) {
            return;
        }
        window.ZmaxSsoEmbed.mount(host, {
            baseUrl: baseUrl,
            panel: 'hestiacp',
            scope: host.getAttribute('data-scope') || 'admin',
            view: host.getAttribute('data-view') || 'isolation',
            token: host.getAttribute('data-sso-token') || ''
        });
    }

    function sendPost(actionName, btn) {
        var userEl = document.getElementById('hcUserInput');
        var domainEl = document.getElementById('hcDomainInput');
        var profileEl = document.getElementById('hcProfileSelect');

        var body = new URLSearchParams();
        body.set('action', actionName);
        if (userEl) {
            body.set('tenant_user', userEl.value.trim());
        }
        if (domainEl) {
            body.set('domain', domainEl.value.trim());
        }
        if (profileEl) {
            body.set('profile', profileEl.value);
        }

        btn.disabled = true;
        fetch(window.location.href, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                'X-Requested-With': 'XMLHttpRequest'
            },
            body: body.toString()
        })
            .then(function (r) { return r.json(); })
            .then(function (res) {
                var ok = Boolean(res && res.ok);
                var msg = (res && res.message) || (res && res.error && res.error.message) || (ok ? 'İşlem tamamlandı.' : 'Hata oluştu.');
                setStatus(msg, !ok);
            })
            .catch(function () {
                setStatus('Sunucuya bağlanılamadı.', true);
            })
            .finally(function () {
                btn.disabled = false;
            });
    }

    function bindActions() {
        document.addEventListener('click', function (ev) {
            var btn = ev.target.closest('[data-hc-action]');
            if (!btn) {
                return;
            }
            var act = btn.getAttribute('data-hc-action');
            if (act === 'apply') {
                sendPost('apply_tenant', btn);
            } else if (act === 'scan') {
                sendPost('scan_clamav', btn);
            }
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        initTabs();
        bindActions();
        initEmbed();
    });
}());
