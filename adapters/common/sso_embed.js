/**
 * ZMAX Server — Evrensel Çoklu Panel SSO & Iframe Gömme (Embed) Köprüsü
 *
 * Tüm kontrol panelleri (Plesk, cPanel/WHM, DirectAdmin, HestiaCP, aaPanel)
 * için hem Host (ZmaxSsoEmbed.mount / ZmaxEmbed.mountIframe) hem Child
 * (ZmaxEmbed.initChild) modlarında ?embed=1&scope=tenant:<user> ve
 * postMessage yükseklik/tema senkronizasyonunu sağlar.
 */
(function (root, factory) {
    'use strict';
    var api = factory(root);
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    }
    root.ZmaxSsoEmbed = api;
    root.ZmaxEmbed = api;
}(typeof self !== 'undefined' ? self : this, function (global) {
    'use strict';

    var MESSAGE_SOURCE = 'zmax-panel-embed';
    var VALID_PANELS = ['plesk', 'cpanel', 'directadmin', 'hestiacp', 'aapanel', 'cyberpanel', 'zpanel', 'standalone'];
    var VALID_TENANT_RE = /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/;
    var FORBIDDEN_USERS = {
        root: true, daemon: true, bin: true, sys: true,
        sync: true, shutdown: true, halt: true, nobody: true
    };
    var MIN_HEIGHT = 240;
    var MAX_HEIGHT = 8000;

    function normalizeOrigin(urlStr) {
        try {
            var base = (typeof window !== 'undefined' && window.location) ? window.location.origin : 'https://127.0.0.1:7089';
            return new URL(urlStr, base).origin;
        } catch (_e) {
            return '';
        }
    }

    function sanitizeScope(scope, tenantUser) {
        if (scope && typeof scope === 'string' && scope.indexOf('tenant:') === 0) {
            var c1 = scope.slice(7).trim();
            if (VALID_TENANT_RE.test(c1) && !FORBIDDEN_USERS[c1.toLowerCase()] && c1.indexOf('..') === -1) {
                return 'tenant:' + c1;
            }
        }
        if (tenantUser && typeof tenantUser === 'string') {
            var c2 = tenantUser.trim();
            if (VALID_TENANT_RE.test(c2) && !FORBIDDEN_USERS[c2.toLowerCase()] && c2.indexOf('..') === -1) {
                return 'tenant:' + c2;
            }
        }
        return 'admin';
    }

    function detectHostTheme() {
        if (typeof document === 'undefined') {
            return 'light';
        }
        var htmlEl = document.documentElement;
        var bodyEl = document.body;
        var bsTheme = htmlEl ? htmlEl.getAttribute('data-bs-theme') : '';
        if (bsTheme === 'dark') {
            return 'dark';
        }
        if (bodyEl && (bodyEl.classList.contains('dark') || bodyEl.classList.contains('theme-dark') || bodyEl.classList.contains('dark-mode'))) {
            return 'dark';
        }
        if (typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
            return 'dark';
        }
        return 'light';
    }

    function applyTheme(theme) {
        if (typeof document === 'undefined' || !document.documentElement) {
            return;
        }
        var resolved = (theme === 'dark' || theme === 'light') ? theme : detectHostTheme();
        document.documentElement.setAttribute('data-bs-theme', resolved);
        document.documentElement.setAttribute('data-zmax-theme', resolved);
        if (document.body) {
            document.body.classList.toggle('zmax-theme-dark', resolved === 'dark');
            document.body.classList.toggle('zmax-theme-light', resolved === 'light');
        }
    }

    function parseEmbedContext(search) {
        var query = typeof search === 'string'
            ? search
            : (global.location ? global.location.search : '');
        var params = new URLSearchParams(query);
        var embedFlag = params.get('embed');
        var isInIframe = false;
        try {
            isInIframe = global.self !== global.top;
        } catch (_err) {
            isInIframe = true;
        }

        var scope = sanitizeScope(params.get('scope') || '', '');
        var tenantUser = scope.indexOf('tenant:') === 0 ? scope.slice(7) : null;
        var rawTheme = (params.get('theme') || '').trim().toLowerCase();
        var theme = (rawTheme === 'dark' || rawTheme === 'light') ? rawTheme : 'auto';
        var embedded = embedFlag === '1' || embedFlag === 'true' || isInIframe;

        return {
            embedded: embedded,
            mode: tenantUser ? 'tenant' : 'admin',
            scope: scope,
            tenantUser: tenantUser,
            theme: theme
        };
    }

    function buildEmbedUrl(baseUrl, options) {
        options = options || {};
        var cleanBase = String(baseUrl || '').replace(/\/+$/, '');
        if (!cleanBase) {
            throw new Error('ZmaxSsoEmbed: baseUrl zorunludur.');
        }
        var panel = VALID_PANELS.indexOf(options.panel) !== -1 ? options.panel : 'standalone';
        var scope = sanitizeScope(options.scope, options.tenantUser);
        var theme = options.theme === 'dark' ? 'dark' : (options.theme === 'light' ? 'light' : detectHostTheme());

        var params = new URLSearchParams();
        params.set('embed', '1');
        params.set('panel', panel);
        params.set('scope', scope);
        params.set('theme', theme);
        if (options.view && /^[a-zA-Z0-9_-]{1,32}$/.test(options.view)) {
            params.set('view', options.view);
        }
        if (options.token) {
            params.set('sso_token', String(options.token));
        }
        var separator = cleanBase.indexOf('?') !== -1 ? '&' : '?';
        return cleanBase + separator + params.toString();
    }

    function measureDocumentHeight() {
        if (typeof document === 'undefined') {
            return MIN_HEIGHT;
        }
        var body = document.body;
        var docEl = document.documentElement;
        var bodyHeight = body ? Math.max(body.scrollHeight, body.offsetHeight) : 0;
        var docHeight = docEl ? Math.max(docEl.scrollHeight, docEl.offsetHeight) : 0;
        return Math.max(bodyHeight, docHeight, MIN_HEIGHT);
    }

    function postToParent(type, payload, targetOrigin) {
        if (!global.parent || global.parent === global) {
            return;
        }
        try {
            global.parent.postMessage({
                source: MESSAGE_SOURCE,
                type: type,
                payload: payload || {},
                height: payload && typeof payload.height === 'number' ? payload.height : undefined
            }, targetOrigin || '*');
        } catch (_err) {
            // Çapraz kaynak kısıtlamalarında sessizce geç
        }
    }

    function initChild(options) {
        var opts = options || {};
        var ctx = parseEmbedContext();
        var targetOrigin = opts.targetOrigin || '*';
        var lastHeight = 0;

        if (typeof document !== 'undefined' && document.documentElement) {
            document.documentElement.setAttribute('data-zmax-mode', ctx.mode);
            document.documentElement.setAttribute('data-zmax-embedded', ctx.embedded ? '1' : '0');
            if (ctx.tenantUser) {
                document.documentElement.setAttribute('data-zmax-tenant', ctx.tenantUser);
            }
            if (document.body) {
                document.body.classList.toggle('zmax-embedded', ctx.embedded);
                document.body.classList.toggle('zmax-tenant-view', ctx.mode === 'tenant');
                document.body.classList.toggle('zmax-admin-view', ctx.mode === 'admin');
            }
        }

        applyTheme(ctx.theme);

        function notifyResize(force) {
            var h = measureDocumentHeight();
            if (force || Math.abs(h - lastHeight) > 2) {
                lastHeight = h;
                postToParent('zmax:resize', {
                    height: h,
                    scope: ctx.scope,
                    mode: ctx.mode,
                    panel: opts.panelType || 'generic'
                }, targetOrigin);
            }
        }

        var resizeObserver = null;
        if (typeof global.ResizeObserver === 'function' && typeof document !== 'undefined' && document.body) {
            resizeObserver = new global.ResizeObserver(function () { notifyResize(false); });
            resizeObserver.observe(document.body);
        }

        var mutationObserver = null;
        if (typeof global.MutationObserver === 'function' && typeof document !== 'undefined' && document.body) {
            mutationObserver = new global.MutationObserver(function () { notifyResize(false); });
            mutationObserver.observe(document.body, { childList: true, subtree: true });
        }

        function handleMessage(event) {
            if (opts.allowedOrigin && event.origin !== opts.allowedOrigin) {
                return;
            }
            var data = event.data;
            if (!data || typeof data !== 'object') {
                return;
            }
            if (data.source !== MESSAGE_SOURCE && data.source !== 'zmax-panel-adapter') {
                return;
            }
            var nextTheme = (data.payload && data.payload.theme) || data.theme;
            if (data.type === 'zmax:theme' && nextTheme) {
                applyTheme(String(nextTheme));
                if (typeof opts.onThemeChange === 'function') {
                    opts.onThemeChange(String(nextTheme));
                }
                notifyResize(true);
            } else if (data.type === 'zmax:init' && nextTheme) {
                applyTheme(String(nextTheme));
                notifyResize(true);
            } else if (data.type === 'zmax:ping') {
                notifyResize(true);
            } else if (data.type === 'zmax:scope' && data.payload && typeof opts.onScopeChange === 'function') {
                opts.onScopeChange(data.payload);
            }
        }

        global.addEventListener('message', handleMessage);
        global.addEventListener('resize', function () { notifyResize(false); });

        var readyPayload = { scope: ctx.scope, mode: ctx.mode, panel: opts.panelType || 'generic' };
        if (typeof document !== 'undefined' && document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', function () {
                postToParent('zmax:ready', readyPayload, targetOrigin);
                notifyResize(true);
            });
        } else {
            postToParent('zmax:ready', readyPayload, targetOrigin);
            notifyResize(true);
        }

        return {
            context: ctx,
            notifyResize: function () { notifyResize(true); },
            destroy: function () {
                global.removeEventListener('message', handleMessage);
                if (resizeObserver) resizeObserver.disconnect();
                if (mutationObserver) mutationObserver.disconnect();
            }
        };
    }

    function createController(iframeEl, options) {
        options = options || {};
        var targetOrigin = normalizeOrigin(options.baseUrl || iframeEl.getAttribute('src') || '');
        var onReady = typeof options.onReady === 'function' ? options.onReady : null;
        var onResize = typeof options.onResize === 'function' ? options.onResize : null;
        var onError = typeof options.onError === 'function' ? options.onError : null;
        var currentTheme = options.theme || detectHostTheme();
        var currentScope = sanitizeScope(options.scope, options.tenantUser);

        function postToFrame(type, payload) {
            if (!iframeEl || !iframeEl.contentWindow) {
                return false;
            }
            iframeEl.contentWindow.postMessage({
                source: MESSAGE_SOURCE,
                type: type,
                payload: payload || {},
                panel: options.panel || 'standalone',
                scope: currentScope,
                theme: currentTheme
            }, targetOrigin || '*');
            return true;
        }

        function handleMessage(event) {
            if (!iframeEl || event.source !== iframeEl.contentWindow) {
                return;
            }
            if (options.expectedOrigin && event.origin !== options.expectedOrigin) {
                return;
            }
            var data = event.data;
            if (!data || typeof data !== 'object') {
                return;
            }
            var h = (data.payload && typeof data.payload.height === 'number')
                ? data.payload.height
                : (typeof data.height === 'number' ? data.height : null);

            if (data.type === 'zmax:resize' && h !== null) {
                var bounded = Math.max(MIN_HEIGHT, Math.min(MAX_HEIGHT, Math.round(h)));
                iframeEl.setAttribute('height', String(bounded));
                if (onResize) onResize(bounded);
            } else if (data.type === 'zmax:ready') {
                postToFrame('zmax:init', { theme: currentTheme, scope: currentScope });
                if (onReady) onReady(data);
            } else if (data.type === 'zmax:theme-request') {
                currentTheme = detectHostTheme();
                postToFrame('zmax:theme', { theme: currentTheme });
            } else if (data.type === 'zmax:error' && onError) {
                onError(data);
            }
        }

        global.addEventListener('message', handleMessage);

        return {
            iframe: iframeEl,
            syncTheme: function (theme) {
                currentTheme = theme === 'dark' ? 'dark' : 'light';
                return postToFrame('zmax:theme', { theme: currentTheme });
            },
            setTheme: function (theme) {
                return this.syncTheme(theme);
            },
            setView: function (viewName) {
                if (!/^[a-zA-Z0-9_-]{1,32}$/.test(String(viewName || ''))) {
                    return false;
                }
                return postToFrame('zmax:navigate', { view: viewName });
            },
            destroy: function () {
                global.removeEventListener('message', handleMessage);
            }
        };
    }

    function mount(target, options) {
        options = options || {};
        var container = typeof target === 'string' ? document.querySelector(target) : target;
        if (!container) {
            throw new Error('ZmaxSsoEmbed: hedef kapsayıcı bulunamadı.');
        }
        var url = buildEmbedUrl(options.baseUrl, options);
        var iframe = document.createElement('iframe');
        iframe.className = 'zmax-embed-frame w-100 border-0 rounded-3';
        iframe.setAttribute('src', url);
        iframe.setAttribute('title', options.title || 'ZMAX Server Yönetim Arayüzü');
        iframe.setAttribute('height', String(options.initialHeight || 680));
        iframe.setAttribute('loading', 'lazy');
        iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms');
        iframe.setAttribute('referrerpolicy', 'strict-origin-when-cross-origin');

        container.innerHTML = '';
        container.appendChild(iframe);
        return createController(iframe, options);
    }

    function mountIframe(containerOrSelector, baseUrl, options) {
        var opts = Object.assign({}, options || {}, { baseUrl: baseUrl });
        return mount(containerOrSelector, opts);
    }

    return {
        MESSAGE_SOURCE: MESSAGE_SOURCE,
        buildEmbedUrl: buildEmbedUrl,
        detectHostTheme: detectHostTheme,
        applyTheme: applyTheme,
        sanitizeScope: sanitizeScope,
        parseEmbedContext: parseEmbedContext,
        initChild: initChild,
        mount: mount,
        mountIframe: mountIframe,
        attach: createController
    };
}));
