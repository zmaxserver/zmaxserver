/**
 * ZMAX Server - cPanel / WHM Adaptörü İstemci Etkileşimi
 * Sıfır inline onclick/style; delegasyon + ZmaxSsoEmbed kullanır.
 */
(function () {
    'use strict';

    function showStatus(text, isError) {
        var el = document.getElementById('zmaxCpStatus');
        if (!el) {
            return;
        }
        el.classList.remove('d-none', 'alert-info', 'alert-danger', 'alert-success');
        el.classList.add(isError ? 'alert-danger' : 'alert-info');
        el.textContent = text;
    }

    function initTabs() {
        var tabButtons = document.querySelectorAll('[data-cp-tab]');
        for (var i = 0; i < tabButtons.length; i++) {
            tabButtons[i].addEventListener('click', function () {
                var target = this.getAttribute('data-cp-tab');
                for (var j = 0; j < tabButtons.length; j++) {
                    tabButtons[j].classList.remove('active');
                }
                this.classList.add('active');

                var panels = document.querySelectorAll('[data-cp-panel]');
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

    function initEmbed() {
        var host = document.getElementById('zmax-cpanel-embed-host');
        if (!host || !window.ZmaxSsoEmbed) {
            return;
        }
        var baseUrl = host.getAttribute('data-base-url') || '';
        if (!baseUrl) {
            return;
        }
        window.ZmaxSsoEmbed.mount(host, {
            baseUrl: baseUrl,
            panel: 'cpanel',
            scope: host.getAttribute('data-scope') || 'admin',
            view: host.getAttribute('data-view') || 'isolation',
            token: host.getAttribute('data-sso-token') || ''
        });
    }

    function postAction(payload, btn) {
        if (btn) {
            btn.disabled = true;
        }
        var body = new URLSearchParams(payload);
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
                var msg = (res && res.message) || (res && res.error && res.error.message) || (ok ? 'İşlem tamamlandı.' : 'İşlem başarısız.');
                showStatus(msg, !ok);
            })
            .catch(function () {
                showStatus('Sunucu ile iletişim kurulamadı.', true);
            })
            .finally(function () {
                if (btn) {
                    btn.disabled = false;
                }
            });
    }

    function bindActions() {
        document.addEventListener('click', function (ev) {
            var btn = ev.target.closest('[data-cp-action]');
            if (!btn) {
                return;
            }
            var action = btn.getAttribute('data-cp-action');
            if (action === 'apply-tenant') {
                postAction({
                    action: 'apply_tenant',
                    tenant_user: btn.getAttribute('data-user') || '',
                    domain: btn.getAttribute('data-domain') || '',
                    profile: btn.getAttribute('data-profile') || 'standard'
                }, btn);
            } else if (action === 'clamav-scan') {
                postAction({
                    action: 'clamav_scan',
                    path: btn.getAttribute('data-path') || ''
                }, btn);
            } else if (action === 'clamav-update') {
                postAction({ action: 'clamav_update' }, btn);
            } else if (action === 'repair-run') {
                postAction({ action: 'repair_run' }, btn);
            } else if (action === 'my-scan') {
                postAction({ action: 'my_scan' }, btn);
            } else if (action === 'refresh-my-stats') {
                postAction({ action: 'my_stats' }, btn);
            }
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        initTabs();
        bindActions();
        initEmbed();
    });
}());
