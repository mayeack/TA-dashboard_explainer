/*
 * Configuration page logic for TA-dashboard_explainer.
 *
 * Manages the default system prompt and per-dashboard overrides stored in the
 * `dashboard_explainer_prompts` KV Store collection.
 *
 * SECURITY:
 *   - Uses the user's session credentials.
 *   - Reads the CSRF token from the splunkweb_csrf_token cookie and sends it
 *     as X-Splunk-Form-Key on every state-changing request.
 *   - User-supplied app/view/name strings are validated with a strict allow-list
 *     before being used as URL keys (alphanumeric + underscore + hyphen + dot).
 *   - Renders prompt text and metadata strings via textContent to avoid XSS.
 */
(function () {
    'use strict';

    var APP_NAME = 'TA-dashboard_explainer';
    var COLLECTION = 'dashboard_explainer_prompts';
    var COLLECTION_BASE = '/en-US/splunkd/__raw/servicesNS/nobody/' + APP_NAME
        + '/storage/collections/data/' + COLLECTION;

    // Keep this string in sync with BUILTIN_DEFAULT_PROMPT in explain.js.
    // Executive brief: lead with the bottom line (which calls out the time
    // range), then KPIs and time-sensitive issues; hard word cap; no
    // panel-by-panel narrative.
    var BUILTIN_DEFAULT_PROMPT = [
        'You are writing an executive brief for a stakeholder who has 30 seconds.',
        'Be specific, action-oriented, and ruthless about brevity. Hard cap: 180 words total.',
        'No narrative, no panel-by-panel walkthrough, no restating the dashboard purpose or panel titles.',
        '',
        'You receive the dashboard definition and a "--- Live panel data ---" appendix with the actual rows for the selected time range. The appendix header includes a `timeRange=<earliest>..<latest>` field with Splunk time tokens (e.g. `-30d@d..now`). Translate that token pair into a natural-language phrase before you write — never print the raw `<earliest>..<latest>` to the reader.',
        '',
        'Time-range translation cheatsheet (apply the same pattern to similar tokens):',
        '- `-24h@h..now` -> "over the last 24 hours"',
        '- `-7d@d..now`  -> "over the last 7 days"',
        '- `-30d@d..now` -> "over the last 30 days"',
        '- `-1h@h..now` or `-60m@m..now` -> "over the last hour"',
        '- `-15m..now`   -> "in the last 15 minutes"',
        '- `@d..now`     -> "so far today"',
        '- `-1d@d..@d`   -> "yesterday"',
        '- `-7d@d..@d`   -> "the last 7 complete days"',
        '- `-1mon@mon..@mon` -> "last month"',
        '- `0..now` (no earliest) -> "across all time"',
        '- `rt-5m..rt`   -> "the last 5 minutes (real-time)"',
        'For tokens not in this list, infer the same way (e.g. `-90d@d..now` -> "over the last 90 days", `-2h@h..now` -> "over the last 2 hours"). If a token is genuinely ambiguous, fall back to the verbatim token in backticks.',
        '',
        'Output exactly these three sections, in this order, using Markdown headings:',
        '',
        '## Bottom Line',
        '- Lead with this section. One sentence covering overall posture and what the executive should do or watch next. Open it by naming the time window in the natural-language form from the cheatsheet above (e.g. "Over the last 30 days, ...").',
        '',
        '## Top 3 KPIs',
        '- Exactly three bullets, ranked by importance. Each bullet: **<metric>** = <current value with units> (<trend or delta vs prior window if visible>) — <one-line so-what>.',
        '',
        '## Time-Sensitive Issues',
        '- Bullets only for anomalies, threshold breaches, alerts, or sharp spikes/dips visible right now. Each bullet: **<issue>** — <evidence with numbers> — **Action:** <one concrete next step>.',
        '- If nothing notable, write "None detected." and stop this section.',
        '',
        'Rules: Quote numeric values verbatim from the live panel data, including units. Never invent metrics. If a panel is status=error or status=skipped, omit it silently unless it blocks one of the top KPIs, in which case note the gap in five words or fewer.'
    ].join('\n');

    /* Splunk web URL-safe identifier validator. Rejects /, .., :, ?, # etc. */
    var SAFE_ID_RE = /^[A-Za-z0-9_.\-]{1,80}$/;

    function readCsrfToken() {
        try {
            if (window.splunk && window.splunk.util && typeof window.splunk.util.getFormKey === 'function') {
                var k = window.splunk.util.getFormKey();
                if (k) return k;
            }
        } catch (e) { /* ignore */ }
        if (typeof document === 'undefined' || !document.cookie) return '';
        var cookies = document.cookie.split(/;\s*/);
        var bestExact = '';
        var bestPortSuffix = '';
        var bestAny = '';
        for (var i = 0; i < cookies.length; i++) {
            var eq = cookies[i].indexOf('=');
            if (eq <= 0) continue;
            var name = cookies[i].slice(0, eq);
            var value = cookies[i].slice(eq + 1);
            if (name === 'splunkweb_csrf_token') bestExact = value;
            else if (/^splunkweb_csrf_token_\d+$/.test(name)) bestPortSuffix = value;
            else if (name.indexOf('csrf_token') !== -1 && !bestAny) bestAny = value;
        }
        var token = bestExact || bestPortSuffix || bestAny;
        return token ? decodeURIComponent(token) : '';
    }

    function authHeaders(includeCsrf) {
        var h = { Accept: 'application/json' };
        if (includeCsrf) {
            var csrf = readCsrfToken();
            if (csrf) {
                h['X-Splunk-Form-Key'] = csrf;
                h['X-Requested-With'] = 'XMLHttpRequest';
            } else if (window.console && console.warn) {
                console.warn('[Dashboard Explainer] No CSRF token found in cookies or splunk.util.getFormKey()');
            }
        }
        return h;
    }

    function getDoc(key) {
        var url = COLLECTION_BASE + '/' + encodeURIComponent(key) + '?output_mode=json';
        return fetch(url, { credentials: 'same-origin', headers: authHeaders(false) })
            .then(function (res) { if (!res.ok) return null; return res.json(); })
            .catch(function () { return null; });
    }

    function listAll() {
        var url = COLLECTION_BASE + '?output_mode=json';
        return fetch(url, { credentials: 'same-origin', headers: authHeaders(false) })
            .then(function (res) { if (!res.ok) return []; return res.json(); })
            .then(function (rows) { return Array.isArray(rows) ? rows : []; })
            .catch(function () { return []; });
    }

    function upsertDoc(key, data) {
        var headers = authHeaders(true);
        headers['Content-Type'] = 'application/json';
        return getDoc(key).then(function (existing) {
            if (existing && existing._key) {
                return fetch(COLLECTION_BASE + '/' + encodeURIComponent(key) + '?output_mode=json', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: headers,
                    body: JSON.stringify(data),
                });
            }
            var body = Object.assign({ _key: key }, data);
            return fetch(COLLECTION_BASE + '?output_mode=json', {
                method: 'POST',
                credentials: 'same-origin',
                headers: headers,
                body: JSON.stringify(body),
            });
        }).then(function (res) {
            if (!res.ok) return res.text().then(function (txt) { throw new Error('HTTP ' + res.status + ': ' + (txt || '').slice(0, 300)); });
            return res.json().catch(function () { return {}; });
        });
    }

    function deleteDoc(key) {
        return fetch(COLLECTION_BASE + '/' + encodeURIComponent(key) + '?output_mode=json', {
            method: 'DELETE',
            credentials: 'same-origin',
            headers: authHeaders(true),
        }).then(function (res) {
            if (!res.ok && res.status !== 404) {
                return res.text().then(function (txt) { throw new Error('HTTP ' + res.status + ': ' + (txt || '').slice(0, 300)); });
            }
            return true;
        });
    }

    function currentUser() {
        // Splunk exposes the current user via window.$C from older shells; if not,
        // we fall back to "unknown" - the server will record the actual user via
        // the session principal.
        if (window.$C && window.$C.USERNAME) return window.$C.USERNAME;
        return 'unknown';
    }

    function setStatus(node, text, kind) {
        if (!node) return;
        node.classList.remove('success', 'error');
        if (kind) node.classList.add(kind);
        node.textContent = text || '';
    }

    /* ---------------- Default prompt ---------------- */

    function loadDefault() {
        var ta = document.getElementById('dx-default-prompt');
        var status = document.getElementById('dx-default-status');
        if (!ta) return;
        setStatus(status, 'Loading...', '');
        getDoc('default').then(function (row) {
            if (row && row.system_prompt) {
                ta.value = String(row.system_prompt);
                setStatus(status, 'Loaded.', 'success');
            } else {
                ta.value = BUILTIN_DEFAULT_PROMPT;
                setStatus(status, 'No default saved yet; showing built-in. Click Save to persist.', '');
            }
        }).catch(function (err) {
            setStatus(status, err && err.message ? err.message : 'Failed to load default.', 'error');
        });
    }

    function saveDefault() {
        var ta = document.getElementById('dx-default-prompt');
        var status = document.getElementById('dx-default-status');
        if (!ta) return;
        var text = String(ta.value || '').trim();
        if (!text) { setStatus(status, 'Prompt cannot be empty.', 'error'); return; }
        setStatus(status, 'Saving...', '');
        upsertDoc('default', {
            scope: 'default',
            app: '',
            view: '',
            name: 'Default system prompt',
            system_prompt: text,
            updated_by: currentUser(),
            updated_at: Math.floor(Date.now() / 1000),
        }).then(function () {
            setStatus(status, 'Saved.', 'success');
        }).catch(function (err) {
            setStatus(status, 'Save failed: ' + (err && err.message ? err.message : err), 'error');
        });
    }

    function resetDefault() {
        var ta = document.getElementById('dx-default-prompt');
        if (!ta) return;
        ta.value = BUILTIN_DEFAULT_PROMPT;
        setStatus(document.getElementById('dx-default-status'), 'Reset to built-in. Click Save to persist.', '');
    }

    /* ---------------- Overrides ---------------- */

    function loadOverrides() {
        var tbody = document.getElementById('dx-override-tbody');
        if (!tbody) return;
        listAll().then(function (rows) {
            renderOverrides(rows.filter(function (r) { return r && r.scope === 'dashboard'; }));
        }).catch(function () {
            tbody.innerHTML = '';
            var tr = document.createElement('tr');
            var td = document.createElement('td');
            td.colSpan = 6;
            td.textContent = 'Failed to load overrides.';
            tr.appendChild(td);
            tbody.appendChild(tr);
        });
    }

    function renderOverrides(rows) {
        var tbody = document.getElementById('dx-override-tbody');
        if (!tbody) return;
        tbody.innerHTML = '';
        if (!rows.length) {
            var tr = document.createElement('tr');
            var td = document.createElement('td');
            td.colSpan = 6;
            var em = document.createElement('em');
            em.textContent = 'No per-dashboard overrides yet.';
            td.appendChild(em);
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        rows.sort(function (a, b) { return (a.app || '').localeCompare(b.app || '') || (a.view || '').localeCompare(b.view || ''); });
        rows.forEach(function (r) { tbody.appendChild(renderOverrideRow(r)); });
    }

    function renderOverrideRow(row) {
        var tr = document.createElement('tr');
        appendCell(tr, row.app);
        appendCell(tr, row.view);
        appendCell(tr, row.name);
        appendCell(tr, row.updated_by);
        appendCell(tr, formatTs(row.updated_at));
        var actions = document.createElement('td');
        var div = document.createElement('div');
        div.className = 'dx-row-actions';
        var editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.textContent = 'Edit';
        editBtn.addEventListener('click', function () { populateOverrideForm(row); });
        var delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'dx-delete';
        delBtn.textContent = 'Delete';
        delBtn.addEventListener('click', function () {
            if (!window.confirm('Delete override for ' + row.app + '/' + row.view + '?')) return;
            deleteDoc(row._key).then(function () { loadOverrides(); });
        });
        div.appendChild(editBtn);
        div.appendChild(delBtn);
        actions.appendChild(div);
        tr.appendChild(actions);
        return tr;
    }

    function appendCell(tr, text) {
        var td = document.createElement('td');
        td.textContent = text == null ? '' : String(text);
        tr.appendChild(td);
    }

    function formatTs(ts) {
        var n = Number(ts);
        if (!n) return '';
        try { return new Date(n * 1000).toISOString().replace('T', ' ').slice(0, 19) + 'Z'; }
        catch (e) { return ''; }
    }

    function populateOverrideForm(row) {
        document.getElementById('dx-override-app').value = row.app || '';
        document.getElementById('dx-override-view').value = row.view || '';
        document.getElementById('dx-override-name').value = row.name || '';
        document.getElementById('dx-override-prompt').value = row.system_prompt || '';
        document.getElementById('dx-override-app').focus();
    }

    function clearOverrideForm() {
        ['dx-override-app', 'dx-override-view', 'dx-override-name', 'dx-override-prompt'].forEach(function (id) {
            var el = document.getElementById(id);
            if (el) el.value = '';
        });
        setStatus(document.getElementById('dx-override-status'), '', '');
    }

    function saveOverride() {
        var app = String(document.getElementById('dx-override-app').value || '').trim();
        var view = String(document.getElementById('dx-override-view').value || '').trim();
        var name = String(document.getElementById('dx-override-name').value || '').trim();
        var prompt = String(document.getElementById('dx-override-prompt').value || '').trim();
        var status = document.getElementById('dx-override-status');

        if (!SAFE_ID_RE.test(app)) {
            setStatus(status, 'App name must be 1-80 chars, A-Z a-z 0-9 . _ -', 'error');
            return;
        }
        if (!SAFE_ID_RE.test(view)) {
            setStatus(status, 'View id must be 1-80 chars, A-Z a-z 0-9 . _ -', 'error');
            return;
        }
        if (!prompt) {
            setStatus(status, 'Prompt cannot be empty.', 'error');
            return;
        }
        var key = app + '__' + view;

        setStatus(status, 'Saving...', '');
        upsertDoc(key, {
            scope: 'dashboard',
            app: app,
            view: view,
            name: name || (app + '/' + view),
            system_prompt: prompt,
            updated_by: currentUser(),
            updated_at: Math.floor(Date.now() / 1000),
        }).then(function () {
            setStatus(status, 'Saved.', 'success');
            loadOverrides();
        }).catch(function (err) {
            setStatus(status, 'Save failed: ' + (err && err.message ? err.message : err), 'error');
        });
    }

    /* ---------------- Bootstrap ---------------- */

    function init() {
        var defSave = document.getElementById('dx-default-save');
        var defReset = document.getElementById('dx-default-reset');
        var ovSave = document.getElementById('dx-override-save');
        var ovClear = document.getElementById('dx-override-clear');

        if (defSave) defSave.addEventListener('click', saveDefault);
        if (defReset) defReset.addEventListener('click', resetDefault);
        if (ovSave) ovSave.addEventListener('click', saveOverride);
        if (ovClear) ovClear.addEventListener('click', clearOverrideForm);

        loadDefault();
        loadOverrides();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
