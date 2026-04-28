/*
 * Explain launcher logic for TA-dashboard_explainer.
 *
 * Loaded by default/data/ui/views/explain.xml as a Simple XML form, so
 * SplunkJS MVC, jQuery, and CSRF are all available natively.
 *
 * High-level flow on Run Explanation:
 *   1. Read `dashboard` and `app` from URL search params, validate against an
 *      allowlist regex to prevent path-injection into the REST endpoint.
 *   2. Fetch the source view JSON via /servicesNS/.../data/ui/views/<id>.
 *      Detect format: Splunk Dashboard Studio v2 (JSON-in-CDATA) or Simple
 *      XML (`<dashboard>` / `<form>`).
 *   3. Read the on-page time picker (`explain_time` token) and seed it from
 *      the source dashboard's own time-range default once we have the view.
 *      The picker is the sole source of truth for the panel-search time
 *      range; there are NO URL-driven token overrides.
 *   4. Format-agnostic panel extraction: walk Studio data sources
 *      (ds.search / ds.savedSearch / ds.chain / ds.test) or Simple XML
 *      <search>/<search ref=>/<search base=> elements. Saved searches are
 *      resolved via REST (cached); chained searches are walked to the root
 *      with a depth/cycle guard.
 *   5. Substitute SPL tokens ($name$): time sub-tokens come from the picker,
 *      everything else from the dashboard's own input defaults; multiselect
 *      arrays and unresolved tokens fall back to "*". Context-only tokens
 *      (click.*, row.*, result.*, selection.*) cause that panel to be
 *      skipped with a clear reason. Substituted values are escaped (\\, ")
 *      to prevent breaking out of quoted SPL contexts.
 *   6. Run all panel searches in parallel (concurrency 6) against the
 *      DASHBOARD's app context (so app-scoped macros/lookups/saved searches
 *      resolve), with X-Splunk-Form-Key on every POST and a per-task timeout.
 *      Realtime ranges (rt*) are skipped. Failures don't abort the run.
 *   7. Build an enriched prompt: <system prompt> + <definition> + a
 *      "--- Live panel data ---" appendix listing each panel's title, viz
 *      type, status, substituted SPL, and result rows (truncated). Caps:
 *      40 panels, 50 rows/panel, ~5 KB JSON/panel, 500 KB total.
 *   8. POST a single oneshot job:
 *        | makeresults | eval prompt="<combined>" | ai prompt="{prompt}"
 *      The AI Toolkit treats `prompt=` as a Python str.format template;
 *      "{prompt}" expands to the column value (str.format does NOT recurse
 *      into substituted values, so braces inside the dashboard JSON stay
 *      literal). The | ai job runs in the explainer's app since the `ai`
 *      command is registered globally by Splunk_ML_Toolkit.
 *   9. Render `ai_result_1` via textContent (no HTML, no markdown rendering
 *      of LLM output to defend against prompt-injection echoing).
 *
 * SECURITY (per workspace codeguard rules)
 *   - URL params: only `app` and `dashboard`, both validated by SAFE_ID_RE
 *     (^[A-Za-z0-9_.\-]{1,80}$). No URL params drive SPL substitution.
 *   - Time picker values are validated (^[A-Za-z0-9@,+\-:.]{1,64}$|^now$);
 *     anything else falls back to -24h@h / now.
 *   - All substituted token values are escaped (\\ -> \\\\, " -> \\")
 *     before splicing so they cannot break out of quoted SPL contexts.
 *   - Saved search names from the dashboard are URL-encoded into REST paths
 *     and rejected if they contain "/" or NUL.
 *   - LLM output rendered with textContent; never innerHTML.
 *   - X-Splunk-Form-Key (CSRF) attached to every POST.
 *   - Resource caps: 40 panels, 50 rows/panel, 5 KB JSON/panel, 500 KB
 *     total payload, concurrency 6, 60 s per-panel timeout.
 *   - Saved-search resolver caches in-memory only (page lifetime).
 */
require([
    'jquery',
    'splunkjs/mvc',
    'splunkjs/mvc/simplexml/ready!'
], function ($, mvc) {
    'use strict';

    // --------------------------------------------------------------------
    // Constants
    // --------------------------------------------------------------------

    var APP_NAME = 'TA-dashboard_explainer';
    var COLLECTION = 'dashboard_explainer_prompts';
    var RUNS_COLLECTION = 'dashboard_explainer_runs';

    var SAFE_ID_RE = /^[A-Za-z0-9_.\-]{1,80}$/;
    var TIME_TOKEN_RE = /^[A-Za-z0-9@,+\-:.]{1,64}$|^now$/;
    var SAVED_SEARCH_NAME_RE = /^[^\/\x00]{1,256}$/;
    var TOKEN_RE = /\$([A-Za-z0-9_.]+)\$/g;
    var CONTEXT_TOKEN_PREFIX_RE = /^(click|row|result|selection|job|trellis)(\.|$)/;

    var MAX_PAYLOAD = 500 * 1024;
    var MAX_PANELS = 40;
    var ROWS_PER_PANEL = 50;
    var MAX_PANEL_JSON_BYTES = 5 * 1024;
    var CONCURRENCY = 6;
    var PANEL_TIMEOUT_MS = 60 * 1000;
    var CHAIN_DEPTH_CAP = 5;

    var DEFAULT_EARLIEST = '-24h@h';
    var DEFAULT_LATEST = 'now';

    // Executive brief: lead with the bottom line (which calls out the time
    // range), then KPIs and time-sensitive issues; hard word cap; no
    // panel-by-panel narrative. Joined with '\n' so the section headings
    // arrive at the model intact.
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

    // --------------------------------------------------------------------
    // Tiny utilities
    // --------------------------------------------------------------------

    function getParam(name) {
        try {
            return new URL(window.location.href).searchParams.get(name);
        } catch (e) {
            return null;
        }
    }

    function csrfToken() {
        try {
            if (window.splunk && window.splunk.util && typeof window.splunk.util.getFormKey === 'function') {
                return window.splunk.util.getFormKey() || '';
            }
        } catch (e) { /* ignore */ }
        return '';
    }

    function getCurrentUser() {
        try {
            if (window.$C && window.$C.USERNAME) {
                return String(window.$C.USERNAME);
            }
        } catch (e) { /* ignore */ }
        return 'nobody';
    }

    function setStatus(el, text, kind) {
        if (!el) return;
        el.classList.remove('error', 'success', 'running');
        if (kind) el.classList.add(kind);
        el.textContent = text || '';
    }

    function escapeSpl(s) {
        return String(s)
            .replace(/\\/g, '\\\\')
            .replace(/"/g, '\\"')
            .replace(/\r/g, '\\r')
            .replace(/\n/g, '\\n')
            .replace(/\t/g, '\\t');
    }

    // Escape a value for inline splicing inside an SPL token context.
    // We don't know if the token sits inside double quotes or naked, so we
    // defensively escape both backslash and double-quote.
    function escapeForSplValue(s) {
        return String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    }

    function validateTime(s) {
        if (s == null) return null;
        var v = String(s).trim();
        if (!v) return null;
        return TIME_TOKEN_RE.test(v) ? v : null;
    }

    function byteLen(s) {
        try {
            return new Blob([String(s)]).size;
        } catch (e) {
            return String(s).length;
        }
    }

    function truncateString(s, maxBytes) {
        var str = String(s);
        if (byteLen(str) <= maxBytes) return str;
        // Conservative byte-size shrink loop.
        var lo = 0;
        var hi = str.length;
        while (lo < hi) {
            var mid = (lo + hi + 1) >>> 1;
            if (byteLen(str.slice(0, mid)) <= maxBytes - 16) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        return str.slice(0, lo) + '... [truncated]';
    }

    // --------------------------------------------------------------------
    // View fetch
    // --------------------------------------------------------------------

    function fetchView(app, dashboard) {
        var url = Splunk.util.make_url(
            '/splunkd/__raw/servicesNS/nobody/' + encodeURIComponent(app)
            + '/data/ui/views/' + encodeURIComponent(dashboard)
            + '?output_mode=json'
        );
        return $.ajax({ url: url, type: 'GET', dataType: 'json' })
            .then(function (response) {
                var entry = response && response.entry && response.entry[0];
                if (!entry) {
                    return $.Deferred().reject({ message: 'Dashboard "' + dashboard + '" not found in app "' + app + '".' }).promise();
                }
                var content = entry.content || {};
                var eai = content['eai:data'];
                if (!eai) {
                    return $.Deferred().reject({ message: 'Dashboard "' + dashboard + '" has no definition.' }).promise();
                }
                var label = content.label || entry.name || dashboard;
                var match = eai.match(/<definition>\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*<\/definition>/);
                if (match) {
                    var defText = match[1];
                    var parsed = null;
                    try { parsed = JSON.parse(defText); } catch (e) { parsed = null; }
                    return {
                        format: 'studio',
                        label: label,
                        app: app,
                        dashboard: dashboard,
                        definition: defText,
                        parsed: parsed,
                        xmlDoc: null
                    };
                }
                // Simple XML
                var xmlDoc = null;
                try {
                    xmlDoc = new DOMParser().parseFromString(eai, 'text/xml');
                    if (xmlDoc.getElementsByTagName('parsererror').length) xmlDoc = null;
                } catch (e) { xmlDoc = null; }
                return {
                    format: 'simplexml',
                    label: label,
                    app: app,
                    dashboard: dashboard,
                    definition: eai,
                    parsed: null,
                    xmlDoc: xmlDoc
                };
            });
    }

    // --------------------------------------------------------------------
    // KV Store prompt fetch
    // --------------------------------------------------------------------

    function fetchDoc(key) {
        var url = Splunk.util.make_url(
            '/splunkd/__raw/servicesNS/nobody/' + APP_NAME
            + '/storage/collections/data/' + COLLECTION
            + '/' + encodeURIComponent(key) + '?output_mode=json'
        );
        var d = $.Deferred();
        $.ajax({ url: url, type: 'GET', dataType: 'json' })
            .done(function (row) { d.resolve(row); })
            .fail(function () { d.resolve(null); });
        return d.promise();
    }

    function fetchPrompt(app, dashboard) {
        var key = app + '__' + dashboard;
        return fetchDoc(key).then(function (override) {
            if (override && override.system_prompt) {
                return { prompt: String(override.system_prompt), source: 'override (' + key + ')' };
            }
            return fetchDoc('default').then(function (def) {
                if (def && def.system_prompt) {
                    return { prompt: String(def.system_prompt), source: 'saved default' };
                }
                return { prompt: BUILTIN_DEFAULT_PROMPT, source: 'built-in default (not yet saved)' };
            });
        });
    }

    // --------------------------------------------------------------------
    // Saved-search resolver (cached)
    // --------------------------------------------------------------------

    var savedSearchCache = {}; // key: <app>::<name> -> {search, earliest, latest} | null

    function resolveSavedSearch(app, name) {
        if (!SAFE_ID_RE.test(app) || !SAVED_SEARCH_NAME_RE.test(name)) {
            return $.Deferred().resolve(null).promise();
        }
        var key = app + '::' + name;
        if (Object.prototype.hasOwnProperty.call(savedSearchCache, key)) {
            return $.Deferred().resolve(savedSearchCache[key]).promise();
        }
        var url = Splunk.util.make_url(
            '/splunkd/__raw/servicesNS/nobody/' + encodeURIComponent(app)
            + '/saved/searches/' + encodeURIComponent(name)
            + '?output_mode=json'
        );
        var d = $.Deferred();
        $.ajax({ url: url, type: 'GET', dataType: 'json' })
            .done(function (response) {
                var entry = response && response.entry && response.entry[0];
                if (!entry || !entry.content || !entry.content.search) {
                    savedSearchCache[key] = null;
                    d.resolve(null);
                    return;
                }
                var c = entry.content;
                var info = {
                    search: String(c.search),
                    earliest: c['dispatch.earliest_time'] != null ? String(c['dispatch.earliest_time']) : null,
                    latest: c['dispatch.latest_time'] != null ? String(c['dispatch.latest_time']) : null
                };
                savedSearchCache[key] = info;
                d.resolve(info);
            })
            .fail(function () {
                savedSearchCache[key] = null;
                d.resolve(null);
            });
        return d.promise();
    }

    // --------------------------------------------------------------------
    // Studio chain resolver
    // --------------------------------------------------------------------

    function resolveStudioChain(parsed, dsId) {
        var dataSources = (parsed && parsed.dataSources) || {};
        var visited = {};
        var stack = [];
        var current = dsId;
        var depth = 0;
        while (current) {
            if (visited[current]) {
                return { skipReason: 'chain cycle detected at ' + current };
            }
            visited[current] = true;
            if (++depth > CHAIN_DEPTH_CAP) {
                return { skipReason: 'chain too deep (>' + CHAIN_DEPTH_CAP + ')' };
            }
            var ds = dataSources[current];
            if (!ds) {
                return { skipReason: 'missing data source ' + current };
            }
            stack.push(ds);
            if (ds.type === 'ds.chain' && ds.options && ds.options.extend) {
                current = ds.options.extend;
            } else {
                break;
            }
        }
        // Walk root -> leaf, concatenating SPL via |.
        var rootDs = stack[stack.length - 1];
        var rootType = rootDs && rootDs.type;
        if (rootType !== 'ds.search' && rootType !== 'ds.savedSearch') {
            return { skipReason: 'chain root has unsupported type=' + rootType };
        }
        var queryParts = [];
        var rootQuery = (rootDs.options && rootDs.options.query) || '';
        if (rootType === 'ds.savedSearch') {
            // Caller (resolvePanelDataSource) will handle the saved-search lookup;
            // mark and bubble up.
            return {
                kind: 'chain-on-savedSearch',
                rootSavedSearchRef: rootDs.options && rootDs.options.ref,
                rootDs: rootDs,
                stack: stack
            };
        }
        if (rootQuery) queryParts.push(String(rootQuery));
        for (var i = stack.length - 2; i >= 0; i--) {
            var link = stack[i];
            var q = link.options && link.options.query;
            if (q) queryParts.push(String(q));
        }
        var earliest = null;
        var latest = null;
        if (rootDs.options && rootDs.options.queryParameters) {
            earliest = rootDs.options.queryParameters.earliest || null;
            latest = rootDs.options.queryParameters.latest || null;
        }
        return {
            kind: 'chain-resolved',
            query: queryParts.join(' | '),
            earliest: earliest,
            latest: latest
        };
    }

    // --------------------------------------------------------------------
    // Format-agnostic panel extraction
    // --------------------------------------------------------------------

    /**
     * Returns a Promise resolving to:
     *   {
     *     panels: [{panelId, panelTitle, vizType, dataSourceId, dataSourceType,
     *               query, earliest, latest, app, skipReason?, inlineRows?}],
     *     inputs: { tokenName -> {kind: 'time'|'value', defaultValue, isMulti, type} },
     *     timeTokens: Set<string>  // base names of input.timerange tokens
     *   }
     */
    function extractPanels(view) {
        if (view.format === 'studio') {
            return extractStudioPanels(view);
        } else if (view.format === 'simplexml') {
            return extractSimpleXmlPanels(view);
        }
        return $.Deferred().resolve({ panels: [], inputs: {}, timeTokens: {} }).promise();
    }

    function extractStudioInputs(parsed) {
        var inputs = {};
        var timeTokens = {};
        var rawInputs = (parsed && parsed.inputs) || {};
        Object.keys(rawInputs).forEach(function (id) {
            var inp = rawInputs[id] || {};
            var opts = inp.options || {};
            var token = opts.token;
            if (!token) return;
            var info = {
                kind: inp.type === 'input.timerange' ? 'time' : 'value',
                type: inp.type,
                defaultValue: opts.defaultValue,
                valuePrefix: opts.valuePrefix,
                valueSuffix: opts.valueSuffix,
                delimiter: opts.delimiter
            };
            inputs[token] = info;
            if (info.kind === 'time') timeTokens[token] = true;
        });
        return { inputs: inputs, timeTokens: timeTokens };
    }

    function extractStudioPanels(view) {
        var parsed = view.parsed;
        if (!parsed || typeof parsed !== 'object') {
            return $.Deferred().resolve({ panels: [], inputs: {}, timeTokens: {} }).promise();
        }

        var inp = extractStudioInputs(parsed);
        var dataSources = parsed.dataSources || {};
        var visualizations = parsed.visualizations || {};

        var globalEarliest = null;
        var globalLatest = null;
        try {
            var qp = parsed.defaults
                && parsed.defaults.dataSources
                && parsed.defaults.dataSources['ds.search']
                && parsed.defaults.dataSources['ds.search'].options
                && parsed.defaults.dataSources['ds.search'].options.queryParameters;
            if (qp) {
                globalEarliest = qp.earliest != null ? String(qp.earliest) : null;
                globalLatest = qp.latest != null ? String(qp.latest) : null;
            }
        } catch (e) { /* ignore */ }

        // Build viz -> dsId mapping.
        var vizIds = Object.keys(visualizations);
        var pendingPanels = vizIds.slice(0, MAX_PANELS).map(function (vizId, idx) {
            var viz = visualizations[vizId] || {};
            var dsId = viz.dataSources && viz.dataSources.primary;
            return {
                panelId: vizId,
                panelTitle: viz.title || vizId || ('Panel ' + (idx + 1)),
                vizType: viz.type || '(unknown)',
                dataSourceId: dsId || null,
                dataSourceType: null,
                query: null,
                earliest: globalEarliest,
                latest: globalLatest,
                app: view.app
            };
        });

        // Carry over an overflow marker for excess panels.
        var overflowPanels = [];
        if (vizIds.length > MAX_PANELS) {
            for (var i = MAX_PANELS; i < vizIds.length; i++) {
                var vid = vizIds[i];
                var viz = visualizations[vid] || {};
                overflowPanels.push({
                    panelId: vid,
                    panelTitle: viz.title || vid,
                    vizType: viz.type || '(unknown)',
                    dataSourceId: null,
                    dataSourceType: null,
                    query: null,
                    earliest: null,
                    latest: null,
                    app: view.app,
                    skipReason: 'panel cap reached (>' + MAX_PANELS + ' panels)'
                });
            }
        }

        // Resolve each panel's data source.
        var promises = pendingPanels.map(function (p) {
            return resolveStudioPanelDataSource(p, dataSources, view.app);
        });

        return $.when.apply($, promises).then(function () {
            var resolved = [].slice.call(arguments);
            var allPanels = resolved.concat(overflowPanels);
            return {
                panels: allPanels,
                inputs: inp.inputs,
                timeTokens: inp.timeTokens
            };
        });
    }

    function resolveStudioPanelDataSource(panel, dataSources, app) {
        var dsId = panel.dataSourceId;
        if (!dsId) {
            panel.skipReason = 'no primary data source';
            return $.Deferred().resolve(panel).promise();
        }
        var ds = dataSources[dsId];
        if (!ds) {
            panel.skipReason = 'data source ' + dsId + ' not defined';
            return $.Deferred().resolve(panel).promise();
        }
        panel.dataSourceType = ds.type || '(unknown)';
        var qp = (ds.options && ds.options.queryParameters) || null;
        if (qp) {
            if (qp.earliest != null) panel.earliest = String(qp.earliest);
            if (qp.latest != null) panel.latest = String(qp.latest);
        }

        if (ds.type === 'ds.search') {
            panel.query = (ds.options && ds.options.query) || '';
            return $.Deferred().resolve(panel).promise();
        }
        if (ds.type === 'ds.savedSearch') {
            var ref = ds.options && ds.options.ref;
            if (!ref) {
                panel.skipReason = 'ds.savedSearch missing ref';
                return $.Deferred().resolve(panel).promise();
            }
            return resolveSavedSearch(app, String(ref)).then(function (info) {
                if (!info) {
                    panel.skipReason = "saved search '" + ref + "' not accessible";
                } else {
                    panel.query = info.search;
                    if (info.earliest && !panel.earliest) panel.earliest = info.earliest;
                    if (info.latest && !panel.latest) panel.latest = info.latest;
                }
                return panel;
            });
        }
        if (ds.type === 'ds.chain') {
            var chainRes = resolveStudioChain({ dataSources: dataSources }, dsId);
            if (chainRes.skipReason) {
                panel.skipReason = chainRes.skipReason;
                return $.Deferred().resolve(panel).promise();
            }
            if (chainRes.kind === 'chain-resolved') {
                panel.query = chainRes.query;
                if (chainRes.earliest && !panel.earliest) panel.earliest = chainRes.earliest;
                if (chainRes.latest && !panel.latest) panel.latest = chainRes.latest;
                return $.Deferred().resolve(panel).promise();
            }
            if (chainRes.kind === 'chain-on-savedSearch') {
                if (!chainRes.rootSavedSearchRef) {
                    panel.skipReason = 'chain root ds.savedSearch missing ref';
                    return $.Deferred().resolve(panel).promise();
                }
                return resolveSavedSearch(app, String(chainRes.rootSavedSearchRef)).then(function (info) {
                    if (!info) {
                        panel.skipReason = "chain root saved search '" + chainRes.rootSavedSearchRef + "' not accessible";
                        return panel;
                    }
                    var parts = [info.search];
                    var stack = chainRes.stack;
                    for (var j = stack.length - 2; j >= 0; j--) {
                        var link = stack[j];
                        var q = link.options && link.options.query;
                        if (q) parts.push(String(q));
                    }
                    panel.query = parts.join(' | ');
                    var rootDs = chainRes.rootDs;
                    var rootQp = rootDs && rootDs.options && rootDs.options.queryParameters;
                    if (rootQp && rootQp.earliest && !panel.earliest) panel.earliest = String(rootQp.earliest);
                    if (rootQp && rootQp.latest && !panel.latest) panel.latest = String(rootQp.latest);
                    if (info.earliest && !panel.earliest) panel.earliest = info.earliest;
                    if (info.latest && !panel.latest) panel.latest = info.latest;
                    return panel;
                });
            }
            panel.skipReason = 'unhandled chain result';
            return $.Deferred().resolve(panel).promise();
        }
        if (ds.type === 'ds.test') {
            var inline = ds.options && ds.options.data;
            if (inline) {
                panel.inlineRows = inline;
            }
            panel.skipReason = 'ds.test inline data (no search executed)';
            return $.Deferred().resolve(panel).promise();
        }
        panel.skipReason = 'unsupported data source type=' + ds.type;
        return $.Deferred().resolve(panel).promise();
    }

    // --------------------------------------------------------------------
    // Simple XML extraction
    // --------------------------------------------------------------------

    function getDirectChildren(parent, tagName) {
        var out = [];
        var nodes = parent.childNodes || [];
        for (var i = 0; i < nodes.length; i++) {
            var n = nodes[i];
            if (n.nodeType === 1 && n.localName === tagName) out.push(n);
        }
        return out;
    }

    function getDirectChild(parent, tagName) {
        var arr = getDirectChildren(parent, tagName);
        return arr.length ? arr[0] : null;
    }

    function textOf(el) {
        if (!el) return '';
        return (el.textContent || '').trim();
    }

    function extractSimpleXmlInputs(rootEl) {
        var inputs = {};
        var timeTokens = {};
        if (!rootEl) return { inputs: inputs, timeTokens: timeTokens };
        var inputEls = rootEl.getElementsByTagName('input');
        for (var i = 0; i < inputEls.length; i++) {
            var el = inputEls[i];
            var token = el.getAttribute('token');
            if (!token) continue;
            var type = el.getAttribute('type') || 'text';
            var defaultEl = getDirectChild(el, 'default');
            var info;
            if (type === 'time') {
                var earliest = '-24h@h';
                var latest = 'now';
                if (defaultEl) {
                    var ee = getDirectChild(defaultEl, 'earliest');
                    var ll = getDirectChild(defaultEl, 'latest');
                    if (ee) earliest = textOf(ee) || earliest;
                    if (ll) latest = textOf(ll) || latest;
                }
                info = {
                    kind: 'time',
                    type: 'input.timerange',
                    defaultValue: { earliest: earliest, latest: latest }
                };
                timeTokens[token] = true;
            } else {
                info = {
                    kind: 'value',
                    type: 'input.' + type,
                    defaultValue: defaultEl ? textOf(defaultEl) : null
                };
            }
            inputs[token] = info;
        }
        return { inputs: inputs, timeTokens: timeTokens };
    }

    function extractSimpleXmlPanels(view) {
        if (!view.xmlDoc) {
            return $.Deferred().resolve({ panels: [], inputs: {}, timeTokens: {} }).promise();
        }
        var root = view.xmlDoc.documentElement;
        if (!root) {
            return $.Deferred().resolve({ panels: [], inputs: {}, timeTokens: {} }).promise();
        }

        var inp = extractSimpleXmlInputs(root);

        // Index base searches by id (top-level <search id="...">).
        var baseSearches = {};
        var topLevelSearches = root.getElementsByTagName('search');
        for (var i = 0; i < topLevelSearches.length; i++) {
            var s = topLevelSearches[i];
            var sid = s.getAttribute('id');
            if (sid) baseSearches[sid] = s;
        }

        // Walk every <panel>; for each, find visualization-bearing children.
        var vizTags = ['chart', 'table', 'single', 'event', 'list', 'map', 'viz'];
        var panels = [];
        var panelEls = root.getElementsByTagName('panel');
        outer: for (var p = 0; p < panelEls.length; p++) {
            var panelEl = panelEls[p];
            var panelTitleEl = getDirectChild(panelEl, 'title');
            var panelTitle = textOf(panelTitleEl) || ('Panel ' + (p + 1));
            for (var v = 0; v < vizTags.length; v++) {
                var vizs = getDirectChildren(panelEl, vizTags[v]);
                for (var k = 0; k < vizs.length; k++) {
                    if (panels.length >= MAX_PANELS) {
                        break outer;
                    }
                    var vizEl = vizs[k];
                    var vizTitleEl = getDirectChild(vizEl, 'title');
                    var title = textOf(vizTitleEl) || panelTitle;
                    var searchEl = getDirectChild(vizEl, 'search');
                    var panelEntry = buildSimpleXmlPanelEntry(
                        title, vizTags[v], searchEl, baseSearches, view.app
                    );
                    panels.push(panelEntry);
                }
            }
        }

        // Add an overflow marker if we hit the cap.
        var totalVizs = 0;
        for (var pp = 0; pp < panelEls.length; pp++) {
            for (var vv = 0; vv < vizTags.length; vv++) {
                totalVizs += getDirectChildren(panelEls[pp], vizTags[vv]).length;
            }
        }
        if (totalVizs > MAX_PANELS) {
            panels.push({
                panelId: '__overflow__',
                panelTitle: '(' + (totalVizs - MAX_PANELS) + ' more panels)',
                vizType: '(overflow)',
                dataSourceId: null,
                dataSourceType: null,
                query: null,
                earliest: null,
                latest: null,
                app: view.app,
                skipReason: 'panel cap reached (>' + MAX_PANELS + ' panels)'
            });
        }

        // For panels referencing a saved search via ref=, resolve via REST.
        var unresolvedRefs = panels.filter(function (pn) { return pn.__needsSavedSearch; });
        if (!unresolvedRefs.length) {
            return $.Deferred().resolve({
                panels: panels,
                inputs: inp.inputs,
                timeTokens: inp.timeTokens
            }).promise();
        }
        var lookups = unresolvedRefs.map(function (pn) {
            return resolveSavedSearch(pn.app, pn.__needsSavedSearch).then(function (info) {
                if (!info) {
                    pn.skipReason = "saved search '" + pn.__needsSavedSearch + "' not accessible";
                } else {
                    var basePieces = [info.search];
                    if (pn.__postProcess) basePieces.push(pn.__postProcess);
                    pn.query = basePieces.join(' | ');
                    if (info.earliest && !pn.earliest) pn.earliest = info.earliest;
                    if (info.latest && !pn.latest) pn.latest = info.latest;
                }
                delete pn.__needsSavedSearch;
                delete pn.__postProcess;
                return pn;
            });
        });
        return $.when.apply($, lookups).then(function () {
            return {
                panels: panels,
                inputs: inp.inputs,
                timeTokens: inp.timeTokens
            };
        });
    }

    function buildSimpleXmlPanelEntry(title, vizType, searchEl, baseSearches, app) {
        var entry = {
            panelId: title,
            panelTitle: title,
            vizType: vizType,
            dataSourceId: null,
            dataSourceType: 'simplexml',
            query: null,
            earliest: null,
            latest: null,
            app: app
        };
        if (!searchEl) {
            entry.skipReason = 'no <search> element';
            return entry;
        }
        var earliestEl = getDirectChild(searchEl, 'earliest');
        var latestEl = getDirectChild(searchEl, 'latest');
        if (earliestEl) entry.earliest = textOf(earliestEl);
        if (latestEl) entry.latest = textOf(latestEl);

        var ref = searchEl.getAttribute('ref');
        var base = searchEl.getAttribute('base');
        var inlineQueryEl = getDirectChild(searchEl, 'query');
        var inlineQuery = textOf(inlineQueryEl);

        if (ref) {
            entry.dataSourceType = 'simplexml.savedSearch';
            entry.__needsSavedSearch = ref;
            if (inlineQuery) entry.__postProcess = inlineQuery;
            return entry;
        }
        if (base) {
            entry.dataSourceType = 'simplexml.chain';
            var baseEl = baseSearches[base];
            if (!baseEl) {
                entry.skipReason = "base search '" + base + "' not found";
                return entry;
            }
            // Inherit base earliest/latest if not overridden inline.
            if (!entry.earliest) {
                var baseEarliest = getDirectChild(baseEl, 'earliest');
                if (baseEarliest) entry.earliest = textOf(baseEarliest);
            }
            if (!entry.latest) {
                var baseLatest = getDirectChild(baseEl, 'latest');
                if (baseLatest) entry.latest = textOf(baseLatest);
            }
            // Base may itself have ref= or query.
            var baseRef = baseEl.getAttribute('ref');
            var baseQueryEl = getDirectChild(baseEl, 'query');
            var baseQuery = textOf(baseQueryEl);
            if (baseRef) {
                entry.__needsSavedSearch = baseRef;
                entry.__postProcess = inlineQuery || null;
            } else if (baseQuery) {
                var parts = [baseQuery];
                if (inlineQuery) parts.push(inlineQuery);
                entry.query = parts.join(' | ');
            } else {
                entry.skipReason = "base search '" + base + "' has no query";
            }
            return entry;
        }
        if (inlineQuery) {
            entry.dataSourceType = 'simplexml.inline';
            entry.query = inlineQuery;
            return entry;
        }
        entry.skipReason = 'empty <search>';
        return entry;
    }

    // --------------------------------------------------------------------
    // Token resolution
    // --------------------------------------------------------------------

    /**
     * ctx = {
     *   inputs: { tokenName -> {kind,type,defaultValue,...} },
     *   timeTokens: { tokenName -> true },
     *   pickerEarliest: '-24h@h',
     *   pickerLatest: 'now'
     * }
     */
    function resolveToken(name, ctx) {
        // 1. Time sub-tokens of any input.timerange in the dashboard,
        //    OR bare "earliest"/"latest", get the picker values.
        var dot = name.indexOf('.');
        if (dot > 0) {
            var base = name.slice(0, dot);
            var sub = name.slice(dot + 1);
            if (ctx.timeTokens[base] && (sub === 'earliest' || sub === 'latest')) {
                return sub === 'earliest' ? ctx.pickerEarliest : ctx.pickerLatest;
            }
        }
        if (name === 'earliest') return ctx.pickerEarliest;
        if (name === 'latest') return ctx.pickerLatest;

        // 2. Direct match in dashboard inputs.
        var inp = ctx.inputs[name];
        if (inp) {
            if (inp.kind === 'time') {
                return inp.defaultValue && inp.defaultValue.earliest
                    ? inp.defaultValue.earliest + ',' + inp.defaultValue.latest
                    : ctx.pickerEarliest + ',' + ctx.pickerLatest;
            }
            var dv = inp.defaultValue;
            if (Array.isArray(dv)) {
                // Multiselect arrays: best-effort, fall back to *.
                if (dv.length === 0) return '*';
                if (dv.length === 1) return String(dv[0]);
                return '*';
            }
            if (dv != null && dv !== '') return String(dv);
            return '*';
        }

        // 3. Context-only tokens never resolvable from defaults -> sentinel
        //    triggering a panel skip.
        if (CONTEXT_TOKEN_PREFIX_RE.test(name)) {
            return { __contextOnly: true, name: name };
        }

        // 4. Hard fallback: filter-shaped tokens default to *.
        return '*';
    }

    function substituteTokens(query, ctx) {
        if (!query) return { query: query, contextOnly: null };
        var contextOnly = null;
        var out = String(query).replace(TOKEN_RE, function (match, name) {
            var v = resolveToken(name, ctx);
            if (v && typeof v === 'object' && v.__contextOnly) {
                if (!contextOnly) contextOnly = v.name;
                return match;
            }
            return escapeForSplValue(String(v));
        });
        return { query: out, contextOnly: contextOnly };
    }

    // --------------------------------------------------------------------
    // Panel-search runner
    // --------------------------------------------------------------------

    function runPanelSearch(panel, ctx, csrf) {
        var d = $.Deferred();
        var earliest = validateTime(panel.earliest) || ctx.pickerEarliest;
        var latest = validateTime(panel.latest) || ctx.pickerLatest;

        if (/^rt/.test(earliest) || /^rt/.test(latest)) {
            d.resolve({ status: 'skipped', message: 'realtime search', rows: null });
            return d.promise();
        }

        var subbed = substituteTokens(panel.query, ctx);
        if (subbed.contextOnly) {
            d.resolve({
                status: 'skipped',
                message: 'context-only token $' + subbed.contextOnly + '$ not available',
                rows: null,
                substitutedQuery: subbed.query
            });
            return d.promise();
        }
        var spl = subbed.query;
        if (!spl || !spl.trim()) {
            d.resolve({ status: 'skipped', message: 'empty query after substitution', rows: null, substitutedQuery: spl });
            return d.promise();
        }
        var trimmed = spl.trim();
        if (trimmed.charAt(0) !== '|' && !/^search\b/i.test(trimmed)) {
            spl = 'search ' + trimmed;
        }

        var headers = { 'X-Requested-With': 'XMLHttpRequest' };
        if (csrf) headers['X-Splunk-Form-Key'] = csrf;

        var url = Splunk.util.make_url(
            '/splunkd/__raw/servicesNS/' + encodeURIComponent(getCurrentUser())
            + '/' + encodeURIComponent(panel.app)
            + '/search/jobs?output_mode=json'
        );

        var xhr = $.ajax({
            url: url,
            type: 'POST',
            headers: headers,
            timeout: PANEL_TIMEOUT_MS,
            data: {
                search: spl,
                exec_mode: 'oneshot',
                output_mode: 'json',
                count: ROWS_PER_PANEL,
                earliest_time: earliest,
                latest_time: latest
            }
        });
        xhr.done(function (response) {
            var rows = (response && response.results) || [];
            d.resolve({
                status: 'ok',
                rows: rows,
                totalRows: rows.length,
                substitutedQuery: spl,
                earliest: earliest,
                latest: latest
            });
        }).fail(function (xhrObj, textStatus) {
            var msg = 'search failed';
            if (textStatus === 'timeout') {
                msg = 'timeout after ' + (PANEL_TIMEOUT_MS / 1000) + 's';
            } else if (xhrObj && xhrObj.responseJSON && xhrObj.responseJSON.messages && xhrObj.responseJSON.messages.length) {
                msg = xhrObj.responseJSON.messages.map(function (m) { return m.text; }).join('; ');
            } else if (xhrObj && xhrObj.status) {
                msg = 'HTTP ' + xhrObj.status;
            }
            d.resolve({
                status: 'error',
                message: String(msg).slice(0, 200),
                rows: null,
                substitutedQuery: spl
            });
        });
        return d.promise();
    }

    function runPanelSearches(panels, ctx, onProgress) {
        var csrf = csrfToken();
        var results = new Array(panels.length);
        var completed = 0;
        var nextIdx = 0;
        var d = $.Deferred();

        // Pre-fill skipped panels.
        var runnable = [];
        panels.forEach(function (p, i) {
            if (p.skipReason) {
                results[i] = { status: 'skipped', message: p.skipReason, rows: null };
                completed++;
            } else if (!p.query || !String(p.query).trim()) {
                results[i] = { status: 'skipped', message: 'no query', rows: null };
                completed++;
            } else {
                runnable.push(i);
            }
        });
        if (onProgress) onProgress(completed, panels.length);
        if (!runnable.length) {
            d.resolve(results);
            return d.promise();
        }

        function spawn() {
            while (nextIdx < runnable.length && active < CONCURRENCY) {
                var idx = runnable[nextIdx++];
                active++;
                (function (i) {
                    runPanelSearch(panels[i], ctx, csrf).always(function (r) {
                        results[i] = r;
                        active--;
                        completed++;
                        if (onProgress) onProgress(completed, panels.length);
                        if (completed >= panels.length) {
                            d.resolve(results);
                        } else {
                            spawn();
                        }
                    });
                })(idx);
            }
        }
        var active = 0;
        spawn();
        return d.promise();
    }

    // --------------------------------------------------------------------
    // Enriched payload assembly
    // --------------------------------------------------------------------

    function serializeRows(rows, capBytes) {
        if (!Array.isArray(rows) || !rows.length) return '(no rows)';
        var out = [];
        var used = 0;
        for (var i = 0; i < rows.length; i++) {
            var line;
            try {
                line = JSON.stringify(rows[i]);
            } catch (e) {
                line = '{}';
            }
            // Per-row cap of 1 KB so a single huge row can't dominate.
            if (line.length > 1024) {
                line = line.slice(0, 1024) + '... [row truncated]';
            }
            if (used + line.length + 1 > capBytes) {
                out.push('[+' + (rows.length - i) + ' more rows omitted]');
                break;
            }
            out.push(line);
            used += line.length + 1;
        }
        return out.join('\n');
    }

    function serializePanel(panel, result) {
        var status = (result && result.status) || 'unknown';
        var head = '### Panel: ' + panel.panelTitle
            + '   (vizType=' + panel.vizType
            + ', dsType=' + (panel.dataSourceType || 'unknown')
            + ', status=' + status;
        if (status === 'ok' && result.rows) {
            head += ', rows=' + result.rows.length;
        }
        head += ')';

        var lines = [head];
        var spl = (result && result.substitutedQuery) || panel.query;
        if (spl) {
            lines.push('SPL: ' + truncateString(spl, 1024));
        }
        if (panel.earliest || panel.latest || (result && (result.earliest || result.latest))) {
            var er = (result && result.earliest) || panel.earliest || '(default)';
            var lt = (result && result.latest) || panel.latest || '(default)';
            lines.push('TimeRange: ' + er + ' .. ' + lt);
        }
        if (status === 'ok') {
            lines.push('Rows:');
            lines.push(serializeRows(result.rows, MAX_PANEL_JSON_BYTES));
        } else if (status === 'skipped') {
            lines.push('Skipped: ' + (result.message || panel.skipReason || 'unspecified'));
            if (panel.inlineRows) {
                lines.push('InlineData:');
                try {
                    lines.push(truncateString(JSON.stringify(panel.inlineRows), MAX_PANEL_JSON_BYTES));
                } catch (e) { /* ignore */ }
            }
        } else if (status === 'error') {
            lines.push('Error: ' + (result.message || 'unknown error'));
        } else {
            lines.push('Status: ' + status);
        }
        return lines.join('\n');
    }

    function buildEnrichedPrompt(systemPrompt, view, panels, panelResults, ctx) {
        var header = systemPrompt
            + '\n\n--- Dashboard definition'
            + ' (format=' + view.format
            + ', app=' + view.app
            + ', dashboard=' + view.dashboard + ') ---\n';
        var defBody;
        if (view.format === 'studio' && view.parsed) {
            try { defBody = JSON.stringify(view.parsed, null, 2); }
            catch (e) { defBody = view.definition; }
        } else {
            defBody = view.definition;
        }

        var dataHeader = '\n\n--- Live panel data'
            + ' (timeRange=' + ctx.pickerEarliest + '..' + ctx.pickerLatest
            + ', captured=' + new Date().toISOString()
            + ', panels=' + panels.length + ') ---\n';

        // Build panel blocks; truncate if total payload exceeds cap.
        var panelBlocks = [];
        for (var i = 0; i < panels.length; i++) {
            panelBlocks.push(serializePanel(panels[i], panelResults[i] || {}));
        }
        if (!panelBlocks.length) {
            panelBlocks.push('(no panels detected; explanation will rely on the definition only)');
        }

        var combined = header + defBody + dataHeader + panelBlocks.join('\n\n');
        if (byteLen(combined) <= MAX_PAYLOAD) {
            return combined;
        }
        // Over the cap: drop tail panel blocks until under the cap, leaving
        // the definition intact (it carries more context per byte).
        var fixedHead = header + defBody + dataHeader;
        var budget = MAX_PAYLOAD - byteLen(fixedHead) - 64;
        if (budget <= 0) {
            // Definition alone exceeds cap; truncate the definition.
            return truncateString(header + defBody, MAX_PAYLOAD - 64);
        }
        var keep = [];
        var used = 0;
        for (var j = 0; j < panelBlocks.length; j++) {
            var blk = panelBlocks[j];
            var add = (used ? 2 : 0) + blk.length;
            if (used + add > budget) {
                keep.push('[+' + (panelBlocks.length - j) + ' more panels omitted: payload cap]');
                break;
            }
            keep.push(blk);
            used += add;
        }
        return fixedHead + keep.join('\n\n');
    }

    // --------------------------------------------------------------------
    // Final | ai search
    // --------------------------------------------------------------------

    function extractAnswer(row) {
        if (!row) return '';
        var keys = ['ai_result_1', 'ai_result', 'completion', 'response'];
        for (var i = 0; i < keys.length; i++) {
            if (row[keys[i]]) return String(row[keys[i]]);
        }
        for (var k in row) {
            if (Object.prototype.hasOwnProperty.call(row, k)
                && /^ai_result/.test(k)
                && row[k]) {
                return String(row[k]);
            }
        }
        return '';
    }

    function buildAiSpl(combinedPrompt) {
        return '| makeresults | eval prompt="' + escapeSpl(combinedPrompt)
            + '" | ai prompt="{prompt}"';
    }

    /**
     * Persist a completed run to the dashboard_explainer_runs KV store.
     * Best-effort: failures are logged to the console but never block the UI.
     *
     * Writes go to the `nobody` namespace so rows are globally visible via
     * `| inputlookup dashboard_explainer_runs_lookup` regardless of the user
     * running the search. User attribution is preserved in the `user` field
     * stored inside the record body itself.
     */
    function persistRun(record) {
        var url = Splunk.util.make_url(
            '/splunkd/__raw/servicesNS/nobody/' + APP_NAME
            + '/storage/collections/data/' + RUNS_COLLECTION
            + '?output_mode=json'
        );
        var headers = {
            'X-Requested-With': 'XMLHttpRequest',
            'Content-Type': 'application/json'
        };
        var csrf = csrfToken();
        if (csrf) headers['X-Splunk-Form-Key'] = csrf;
        return $.ajax({
            url: url,
            type: 'POST',
            headers: headers,
            data: JSON.stringify(record)
        }).fail(function (xhr) {
            try {
                var msg = (xhr && xhr.responseJSON && xhr.responseJSON.messages
                    && xhr.responseJSON.messages.length)
                    ? xhr.responseJSON.messages.map(function (m) { return m.text; }).join('; ')
                    : (xhr && xhr.status ? 'HTTP ' + xhr.status : 'unknown');
                if (window.console && console.warn) {
                    console.warn('dashboard_explainer: failed to persist run record:', msg);
                }
            } catch (e) { /* ignore */ }
        });
    }

    function countByStatus(results, status) {
        var n = 0;
        for (var i = 0; i < results.length; i++) {
            if (results[i] && results[i].status === status) n++;
        }
        return n;
    }

    function runAi(combinedPrompt, ctx, els) {
        setStatus(els.status, 'Calling AI Toolkit (this can take 5-30 seconds)...', 'running');
        var spl = buildAiSpl(combinedPrompt);
        var csrf = csrfToken();
        var headers = { 'X-Requested-With': 'XMLHttpRequest' };
        if (csrf) headers['X-Splunk-Form-Key'] = csrf;
        return $.ajax({
            url: Splunk.util.make_url('/splunkd/__raw/services/search/jobs?output_mode=json'),
            type: 'POST',
            headers: headers,
            data: {
                search: spl,
                exec_mode: 'oneshot',
                output_mode: 'json',
                earliest_time: ctx.pickerEarliest,
                latest_time: ctx.pickerLatest
            }
        }).then(function (response) {
            var results = response && response.results;
            if (!results || !results.length) {
                return $.Deferred().reject({ message: 'AI Toolkit returned no rows. Verify the default model connection.' }).promise();
            }
            var answer = extractAnswer(results[0]);
            return { answer: answer, raw: results[0] };
        });
    }

    // --------------------------------------------------------------------
    // Init
    // --------------------------------------------------------------------

    function getPickerTimes() {
        try {
            var tokens = mvc.Components.get('default');
            if (tokens) {
                var er = validateTime(tokens.get('explain_time.earliest')) || DEFAULT_EARLIEST;
                var lt = validateTime(tokens.get('explain_time.latest')) || DEFAULT_LATEST;
                return { earliest: er, latest: lt };
            }
        } catch (e) { /* ignore */ }
        return { earliest: DEFAULT_EARLIEST, latest: DEFAULT_LATEST };
    }

    function setPickerTimes(earliest, latest) {
        try {
            var tokens = mvc.Components.get('default');
            if (tokens) {
                tokens.set('explain_time.earliest', earliest);
                tokens.set('explain_time.latest', latest);
            }
            var widget = mvc.Components.get('explain_time');
            if (widget && typeof widget.val === 'function') {
                widget.val({ earliest_time: earliest, latest_time: latest });
            }
        } catch (e) { /* ignore */ }
    }

    function pickDashboardTimeDefault(view, extracted) {
        // Prefer the first input.timerange's defaultValue.
        var keys = Object.keys(extracted.timeTokens || {});
        if (keys.length) {
            var first = extracted.inputs[keys[0]];
            if (first && first.defaultValue && first.defaultValue.earliest) {
                return {
                    earliest: validateTime(first.defaultValue.earliest) || DEFAULT_EARLIEST,
                    latest: validateTime(first.defaultValue.latest) || DEFAULT_LATEST
                };
            }
            // Studio stores defaultValue as "earliest,latest" string.
            if (first && typeof first.defaultValue === 'string') {
                var parts = String(first.defaultValue).split(',');
                if (parts.length === 2) {
                    return {
                        earliest: validateTime(parts[0]) || DEFAULT_EARLIEST,
                        latest: validateTime(parts[1]) || DEFAULT_LATEST
                    };
                }
            }
        }
        // Studio global queryParameters.
        if (view.format === 'studio' && view.parsed) {
            try {
                var qp = view.parsed.defaults
                    && view.parsed.defaults.dataSources
                    && view.parsed.defaults.dataSources['ds.search']
                    && view.parsed.defaults.dataSources['ds.search'].options
                    && view.parsed.defaults.dataSources['ds.search'].options.queryParameters;
                if (qp && qp.earliest) {
                    return {
                        earliest: validateTime(qp.earliest) || DEFAULT_EARLIEST,
                        latest: validateTime(qp.latest) || DEFAULT_LATEST
                    };
                }
            } catch (e) { /* ignore */ }
        }
        return { earliest: DEFAULT_EARLIEST, latest: DEFAULT_LATEST };
    }

    function init() {
        var dashboardId = getParam('dashboard') || '';
        var appId = getParam('app') || '';

        var els = {
            title: document.getElementById('explainTitle'),
            subtitle: document.getElementById('explainSubtitle'),
            status: document.getElementById('explainStatus'),
            output: document.getElementById('explainOutput'),
            btn: document.getElementById('runExplainBtn'),
            preview: document.getElementById('explainPromptPreview')
        };

        if (!els.btn) return;

        if (!SAFE_ID_RE.test(appId) || !SAFE_ID_RE.test(dashboardId)) {
            setStatus(els.status, 'Missing or invalid "app" / "dashboard" URL parameters. Expected /explain?dashboard=<id>&app=<app>.', 'error');
            els.btn.disabled = true;
            return;
        }

        if (els.subtitle) els.subtitle.textContent = appId + ' / ' + dashboardId;

        setStatus(els.status, 'Loading dashboard, prompt, and panels...', '');
        els.btn.disabled = true;

        var viewState = null;
        var extractedState = null;
        var promptState = null;

        $.when(fetchView(appId, dashboardId), fetchPrompt(appId, dashboardId))
            .then(function (viewArr, promptArr) {
                // $.when wraps each promise's resolve args in an array when more
                // than one promise is passed. fetchView/fetchPrompt resolve with
                // a single value, so [0] is the value.
                var view = $.isArray(viewArr) ? viewArr[0] : viewArr;
                var prompt = $.isArray(promptArr) ? promptArr[0] : promptArr;
                viewState = view;
                promptState = prompt;
                if (els.title && view.label) els.title.textContent = 'Explain: ' + view.label;
                if (els.preview) els.preview.textContent = prompt.prompt;
                return extractPanels(view).then(function (extracted) {
                    extractedState = extracted;
                    var times = pickDashboardTimeDefault(view, extracted);
                    setPickerTimes(times.earliest, times.latest);
                    var panelsCount = extracted.panels.length;
                    var msg = 'Ready. Prompt source: ' + prompt.source + '. ';
                    if (panelsCount > 0) {
                        msg += panelsCount + ' panel(s) detected. ';
                    } else {
                        msg += 'No panels detected (definition only). ';
                    }
                    msg += 'Click Run Explanation to call AI Toolkit.';
                    setStatus(els.status, msg, '');
                    els.btn.disabled = false;
                });
            })
            .fail(function (err) {
                var msg = (err && err.message)
                    || (err && err.responseText && String(err.responseText).slice(0, 300))
                    || 'Failed to load dashboard or prompt.';
                setStatus(els.status, msg, 'error');
            });

        els.btn.addEventListener('click', function () {
            if (!viewState || !promptState || !extractedState) {
                setStatus(els.status, 'Still loading...', '');
                return;
            }
            els.btn.disabled = true;
            els.output.textContent = '';

            var pickerTimes = getPickerTimes();
            var ctx = {
                inputs: extractedState.inputs || {},
                timeTokens: extractedState.timeTokens || {},
                pickerEarliest: pickerTimes.earliest,
                pickerLatest: pickerTimes.latest
            };

            var startedAt = Date.now();

            // Build a base record that any code path can extend.
            function baseRecord() {
                var nowMs = Date.now();
                return {
                    app: viewState.app,
                    dashboard: viewState.dashboard,
                    dashboard_label: String(viewState.label || ''),
                    format: String(viewState.format || ''),
                    user: getCurrentUser(),
                    run_at: Math.floor(nowMs / 1000),
                    run_at_iso: new Date(nowMs).toISOString(),
                    time_earliest: ctx.pickerEarliest,
                    time_latest: ctx.pickerLatest,
                    panel_count: 0,
                    ok_count: 0,
                    error_count: 0,
                    skipped_count: 0,
                    payload_bytes: 0,
                    duration_ms: nowMs - startedAt,
                    status: 'ok',
                    error_message: '',
                    prompt_source: String(promptState.source || ''),
                    system_prompt: String(promptState.prompt || ''),
                    payload: '',
                    ai_result: ''
                };
            }

            var panels = extractedState.panels || [];

            // Definition-only path (no panels detected).
            if (!panels.length) {
                setStatus(els.status, 'No panels detected; sending definition only...', 'running');
                var combinedNoPanels = buildEnrichedPrompt(promptState.prompt, viewState, [], [], ctx);
                runAi(combinedNoPanels, ctx, els).done(function (res) {
                    var rec = baseRecord();
                    rec.duration_ms = Date.now() - startedAt;
                    rec.payload = combinedNoPanels;
                    rec.payload_bytes = byteLen(combinedNoPanels);
                    if (!res.answer) {
                        setStatus(els.status, 'AI Toolkit response did not include an ai_result field.', 'error');
                        els.output.textContent = JSON.stringify(res.raw, null, 2);
                        rec.status = 'error';
                        rec.error_message = 'no ai_result field in response';
                        try { rec.ai_result = JSON.stringify(res.raw); } catch (e) { /* ignore */ }
                    } else {
                        els.output.textContent = res.answer;
                        setStatus(els.status, 'Done.', 'success');
                        rec.ai_result = res.answer;
                    }
                    persistRun(rec);
                }).fail(function (err) {
                    var rec = baseRecord();
                    rec.duration_ms = Date.now() - startedAt;
                    rec.payload = combinedNoPanels;
                    rec.payload_bytes = byteLen(combinedNoPanels);
                    rec.status = 'error';
                    rec.error_message = String((err && err.message) || 'AI call failed').slice(0, 500);
                    setStatus(els.status, rec.error_message, 'error');
                    persistRun(rec);
                }).always(function () { els.btn.disabled = false; });
                return;
            }

            // Normal path: panel searches, then | ai.
            setStatus(els.status, 'Running panel searches (0/' + panels.length + ')...', 'running');
            runPanelSearches(panels, ctx, function (done, total) {
                setStatus(els.status, 'Running panel searches (' + done + '/' + total + ')...', 'running');
            }).done(function (panelResults) {
                var combined = buildEnrichedPrompt(
                    promptState.prompt, viewState, panels, panelResults, ctx
                );
                runAi(combined, ctx, els).done(function (res) {
                    var rec = baseRecord();
                    rec.duration_ms = Date.now() - startedAt;
                    rec.payload = combined;
                    rec.payload_bytes = byteLen(combined);
                    rec.panel_count = panels.length;
                    rec.ok_count = countByStatus(panelResults, 'ok');
                    rec.error_count = countByStatus(panelResults, 'error');
                    rec.skipped_count = countByStatus(panelResults, 'skipped');
                    if (!res.answer) {
                        setStatus(els.status, 'AI Toolkit response did not include an ai_result field.', 'error');
                        els.output.textContent = JSON.stringify(res.raw, null, 2);
                        rec.status = 'error';
                        rec.error_message = 'no ai_result field in response';
                        try { rec.ai_result = JSON.stringify(res.raw); } catch (e) { /* ignore */ }
                    } else {
                        els.output.textContent = res.answer;
                        setStatus(
                            els.status,
                            'Done. ' + rec.ok_count + '/' + panels.length + ' panels with live data.',
                            'success'
                        );
                        rec.ai_result = res.answer;
                    }
                    persistRun(rec);
                }).fail(function (err) {
                    var rec = baseRecord();
                    rec.duration_ms = Date.now() - startedAt;
                    rec.payload = combined;
                    rec.payload_bytes = byteLen(combined);
                    rec.panel_count = panels.length;
                    rec.ok_count = countByStatus(panelResults, 'ok');
                    rec.error_count = countByStatus(panelResults, 'error');
                    rec.skipped_count = countByStatus(panelResults, 'skipped');
                    rec.status = 'error';
                    rec.error_message = String((err && err.message) || 'AI call failed').slice(0, 500);
                    setStatus(els.status, rec.error_message, 'error');
                    persistRun(rec);
                }).always(function () { els.btn.disabled = false; });
            }).fail(function () {
                var rec = baseRecord();
                rec.duration_ms = Date.now() - startedAt;
                rec.panel_count = panels.length;
                rec.status = 'error';
                rec.error_message = 'panel searches failed';
                setStatus(els.status, 'Panel searches failed.', 'error');
                persistRun(rec);
                els.btn.disabled = false;
            });
        });
    }

    init();
});
