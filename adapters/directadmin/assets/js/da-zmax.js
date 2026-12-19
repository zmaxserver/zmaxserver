/**
 * ZMAX Server - DirectAdmin Yönetici ve Kullanıcı İstemci Etkileşimi
 * Sıfır inline onclick/style; delegasyon + ZmaxSsoEmbed kullanır.
 */
(function () {
    'use strict';

    function setStatus(msg) {
        var box = document.getElementById('zmaxDaStatus');
        if (!box) {
            return;
        }
        box.classList.remove('d-none');
        box.textContent = msg;
    }

    function initTabs() {
        var tabs = document.querySelectorAll('[data-da-tab]');
        for (var i = 0; i < tabs.length; i++) {
            tabs[i].addEventListener('click', function () {
                var target = this.getAttribute('data-da-tab');
                for (var j = 0; j < tabs.length; j++) {
                    tabs[j].classList.remove('active');
                }
                this.classList.add('active');

                var panels = document.querySelectorAll('[data-da-panel]');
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

    function resolveQueryScope(defaultScope) {
        try {
            var params = new URLSearchParams(window.location.search);
            var scope = params.get('scope');
            if (scope && /^tenant:[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/.test(scope)) {
                return scope;
            }
            var user = params.get('user');
            if (user && /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/.test(user)) {
                return 'tenant:' + user;
            }
        } catch (e) {}
        return defaultScope;
    }

    function initEmbed() {
        var host = document.getElementById('zmax-da-embed-host');
        if (!host || !window.ZmaxSsoEmbed) {
            return;
        }
        var role = document.body ? document.body.getAttribute('data-da-role') : 'admin';
        var baseUrl = host.getAttribute('data-base-url') || '';
        var scope = role === 'admin'
            ? 'admin'
            : resolveQueryScope(host.getAttribute('data-scope') || 'tenant:dauser');

        var badge = document.getElementById('daScopeBadge');
        if (badge) {
            badge.textContent = scope;
        }

        if (!baseUrl) {
            return;
        }

        var params = new URLSearchParams(window.location.search);
        window.ZmaxSsoEmbed.mount(host, {
            baseUrl: baseUrl,
            panel: 'directadmin',
            scope: scope,
            view: host.getAttribute('data-view') || 'isolation',
            token: params.get('sso_token') || ''
        });
    }

    function bindActions() {
        document.addEventListener('click', function (ev) {
            var btn = ev.target.closest('[data-da-action]');
            if (!btn) {
                return;
            }
            var act = btn.getAttribute('data-da-action');
            if (act === 'detect') {
                setStatus('DirectAdmin adaptör keşfi için scripts/rpc_bridge.sh detect hazırdır.');
            } else if (act === 'repair') {
                setStatus('Sistem onarımı için scripts/rpc_bridge.sh repair çalıştırılabilir.');
            } else if (act === 'stats') {
                setStatus('Kullanıcı istatistikleri /run/zmax/isolator.sock üzerinden yenileniyor...');
            }
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        initTabs();
        bindActions();
        initEmbed();
    });
}());
