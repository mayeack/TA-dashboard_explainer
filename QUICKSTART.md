# TA-dashboard_explainer — Quickstart

Drop-in code for adding the AI Explainer to a Splunk Dashboard Studio dashboard.

For full app docs, see [README.md](README.md). This file holds **just the
copy-paste recipes**; keep it in sync whenever a dashboard-facing feature is
added or changed.

---

## One-time install

1. Place the app at `$SPLUNK_HOME/etc/apps/TA-dashboard_explainer`.
2. Restart Splunk (or `| reload` + KV-store refresh).
3. Open `/app/TA-dashboard_explainer/configuration` once to seed the default
   prompt in the `dashboard_explainer_prompts` KV collection.
4. Grant the `dashboard_explainer_admin` role (or `edit_dashboard_explainer_prompts`
   capability) to anyone who should manage prompts.

---

## Recipe 1 — On-click "Explain" button (Dashboard Studio)

Adds an AI-star button to a Dashboard Studio dashboard. Clicking it captures
the dashboard definition + latest panel data and runs the AI Toolkit's default
model.

In Dashboard Studio open **Source** view and merge into `visualizations` and
`layout.structure`:

```json
"visualizations": {
  "viz_explain": {
    "type": "splunk.dashboardexplainer",
    "options": {
      "buttonLabel": "Explain"
    }
  }
},
"layout": {
  "structure": [
    { "item": "viz_explain", "type": "block",
      "position": { "x": 0, "y": 0, "w": 1440, "h": 56 } }
  ]
}
```

Requires the bundled custom visualization at
`appserver/static/visualizations/dashboardexplainer/visualization.js`.

---

## Recipe 2 — Two-panel auto-summary (any Dashboard Studio dashboard)

Panel 1 regenerates the AI summary on dashboard load and on time-range / filter
changes; Panel 2 displays the most recent persisted summary from KV store.

Backed by:
- Saved search `dashboard_explainer_generate_summary`
  (`default/savedsearches.conf`, `dispatchAs = owner` so non-admin viewers can
  trigger KV writes).
- KV collection `dashboard_explainer_prompts` rows keyed
  `summary__<app>__<view>` (cannot collide with prompt rows keyed `default` or
  `<app>__<view>`).

In Dashboard Studio open **Source** and merge into `dataSources`,
`visualizations`, and `layout.structure` (do not replace the existing keys —
add alongside):

```json
"dataSources": {
  "ds_explain_generate": {
    "type": "ds.savedSearch",
    "name": "Generate AI summary",
    "options": {
      "ref": "dashboard_explainer_generate_summary",
      "app": "TA-dashboard_explainer",
      "queryParameters": {
        "args.app":  "$env:app$",
        "args.view": "$env:viewName$",
        "args.user": "$env:user$",
        "earliest":  "$global_time.earliest$",
        "latest":    "$global_time.latest$"
      }
    }
  },
  "ds_explain_latest": {
    "type": "ds.search",
    "name": "Latest AI summary (KV)",
    "options": {
      "query": "| inputlookup dashboard_explainer_prompts_lookup where _key=\"summary__$env:app$__$env:viewName$\" | eval generated_at = strftime(last_summary_at, \"%Y-%m-%d %H:%M:%S\") | table generated_at, last_summary_by, last_summary"
    },
    "dependencies": ["ds_explain_generate"]
  }
},

"visualizations": {
  "viz_explain_generate": {
    "type": "splunk.singlevalue",
    "title": "AI Explainer (regenerating)",
    "description": "Auto-runs on dashboard load and on time-range / filter changes.",
    "dataSources": { "primary": "ds_explain_generate" },
    "options": {
      "majorValue": "> primary | seriesByName('last_summary_at') | lastPoint() | formatByType()",
      "underLabel": "Last regenerated (epoch seconds)"
    }
  },
  "viz_explain_latest": {
    "type": "splunk.markdown",
    "title": "Latest AI summary",
    "dataSources": { "primary": "ds_explain_latest" },
    "options": {
      "markdown": "> primary | seriesByName('last_summary') | lastPoint()"
    }
  }
},

"layout": {
  "structure": [
    { "item": "viz_explain_generate", "type": "block",
      "position": { "x": 0, "y": 0,  "w": 480,  "h": 80  } },
    { "item": "viz_explain_latest",   "type": "block",
      "position": { "x": 0, "y": 80, "w": 1440, "h": 280 } }
  ]
}
```

Both `$env:app$` and `$env:viewName$` resolve to the current dashboard's
identifiers, so this snippet is portable across dashboards and apps.

### Re-run on dashboard-specific filter changes

The time picker already triggers Panel 1 (it references
`$global_time.earliest/latest$`). To also re-run when other dashboard tokens
change, add them to `queryParameters`. Splunk re-dispatches whenever any
referenced token changes:

```json
"queryParameters": {
  "args.app":  "$env:app$",
  "args.view": "$env:viewName$",
  "args.user": "$env:user$",
  "args.filter_marker": "region=$region$|env=$environment$",
  "earliest":  "$global_time.earliest$",
  "latest":    "$global_time.latest$"
}
```

`args.filter_marker` is unused by the saved search itself; its presence forces
re-dispatch when `$region$` or `$environment$` change.

### Optional rate-limit (recommended for high-traffic dashboards)

Every dashboard load triggers an LLM call (5–30 s, real cost). To cache
summaries for 5 minutes, add this guard near the top of
`dashboard_explainer_generate_summary` in `default/savedsearches.conf` (before
the `| rest` line):

```spl
| inputlookup dashboard_explainer_prompts_lookup where _key="summary__"."$app$"."__"."$view$"
| where isnull(last_summary_at) OR (now() - last_summary_at) > 300
```

### Fallbacks for older Dashboard Studio versions

- If `splunk.markdown` rejects Dynamic Options Syntax, swap `viz_explain_latest`
  to `"type": "splunk.table"` — no other changes required.
- If `dependencies: ["ds_explain_generate"]` is unsupported on dataSources,
  replace it with `"options": { "refresh": "20s" }` on `ds_explain_latest`.

---

## Recipe 3 — Standalone Explain page (Simple XML)

A pre-built page lives at `default/data/ui/views/explain.xml` and accepts
`?app=<app>&dashboard=<view>` query parameters. Link to it from anywhere:

```
/app/TA-dashboard_explainer/explain?app=search&dashboard=ai_governance_overview
```

URL params are validated against `^[A-Za-z0-9_.\-]{1,80}$` before any REST
call.

---

## File locations referenced above

| File | Purpose |
| --- | --- |
| `default/collections.conf` | KV schema for prompts and cached summaries |
| `default/transforms.conf` | KV lookup definition |
| `default/savedsearches.conf` | `dashboard_explainer_generate_summary` |
| `default/data/ui/views/explain.xml` | Standalone Simple XML explain page |
| `appserver/static/explain.js` | On-click flow used by `explain.xml` |
| `appserver/static/configuration.js` | Configuration page logic |
| `metadata/default.meta` | Per-object access controls and `export = system` |
