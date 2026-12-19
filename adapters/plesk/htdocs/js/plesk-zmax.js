/**
 * ZMAX Server - Plesk Adaptörü İstemci Etkileşimi
 * Sıfır inline onclick/style; olay delegasyonu ve ZmaxSsoEmbed kullanır.
 */
(function () {
    'use strict';

    var embedController = null;

    function initTabs() {
        var navLinks = document.querySelectorAll('[data-zmax-tab]');
        for (var i = 0; i < navLinks.length; i++) {
            navLinks[i].addEventListener('click', function (ev) {
                ev.preventDefault();
                var targetId = this.getAttribute('data-zmax-tab');
                activateTab(this, targetId);
            });
        }
    }

    function activateTab(activeLink, targetId) {
        var links = document.querySelectorAll('[data-zmax-tab]');
        for (var i = 0; i < links.length; i++) {
            links[i].classList.remove('active');
            links[i].setAttribute('aria-selected', 'false');
        }
        var panels = document.querySelectorAll('[data-zmax-panel]');
        for (var j = 0; j < panels.length; j++) {
            panels[j].classList.add('zmax-panel-hidden');
        }
        if (activeLink) {
            activeLink.classList.add('active');
            activeLink.setAttribute('aria-selected', 'true');
        }
        var panel = document.getElementById(targetId);
        if (panel) {
            panel.classList.remove('zmax-panel-hidden');
        }
    }

    function initEmbedHost() {
        var host = document.getElementById('zmax-plesk-embed-host');
        if (!host || !window.ZmaxSsoEmbed) {
            return;
        }
        var baseUrl = host.getAttribute('data-base-url') || '';
        var scope = host.getAttribute('data-scope') || 'admin';
        var token = host.getAttribute('data-sso-token') || '';
        var view = host.getAttribute('data-view') || 'isolation';

        if (!baseUrl) {
            return;
        }

        embedController = window.ZmaxSsoEmbed.mount(host, {
            baseUrl: baseUrl,
            panel: 'plesk',
            scope: scope,
            view: view,
            token: token
        });
    }

    function bindActions() {
        document.addEventListener('click', function (ev) {
            var btn = ev.target.closest('[data-zmax-action]');
            if (!btn) {
                return;
            }
            var action = btn.getAttribute('data-zmax-action');
            if (action === 'scan-clamav') {
                triggerClamAvScan(btn);
            } else if (action === 'sync-embed-theme' && embedController) {
                var nextTheme = btn.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
                embedController.syncTheme(nextTheme);
            }
        });
    }

    function triggerClamAvScan(btn) {
        var domain = btn.getAttribute('data-domain') || '';
        var endpoint = btn.getAttribute('data-endpoint') || '/modules/plesk-zmax/index.php/security/scan';
        var statusEl = document.getElementById('zmax-plesk-status');

        btn.disabled = true;
        if (statusEl) {
            statusEl.textContent = domain + ' için ClamAV taraması başlatılıyor...';
        }

        var body = new URLSearchParams();
        body.set('domain', domain);

        fetch(endpoint, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                'X-Requested-With': 'XMLHttpRequest'
            },
            body: body.toString()
        })
            .then(function (r) { return r.json(); })
            .then(function (data) {
                if (statusEl) {
                    statusEl.textContent = data && data.success
                        ? 'ClamAV taraması tamamlandı.'
                        : ((data && data.message) || 'Tarama sırasında hata oluştu.');
                }
            })
            .catch(function () {
                if (statusEl) {
                    statusEl.textContent = 'Sunucu ile iletişim kurulamadı.';
                }
            })
            .finally(function () {
                btn.disabled = false;
            });
    }

    document.addEventListener('DOMContentLoaded', function () {
        initTabs();
        bindActions();
        initEmbedHost();
    });
}());
