# TA-dashboard_explainer

AI-powered "Explain" button for Splunk Dashboard Studio dashboards.

## What it does

Adds a custom Dashboard Studio visualization (`splunk.dashboardexplainer`) that
renders a button with an AI-star icon. When a user clicks the button, the TA:

1. Captures the dashboard definition and the latest results from every panel.
2. Looks up a system prompt in KV Store (per-dashboard override → global default).
3. Calls the Splunk AI Toolkit's default model via the `| ai` SPL command.
4. Renders the LLM summary (key sections, KPIs, trends, time-sensitive items) in
   a modal.

A configuration view at `/app/TA-dashboard_explainer/configuration` lets
administrators edit the default system prompt and create per-dashboard overrides.

## Requirements

- Splunk Enterprise 9.0+ (tested on 9.4.9)
- Splunk Dashboard Studio (bundled in 9.x)
- Splunk AI Toolkit (`Splunk_ML_Toolkit`) 5.7+ with at least one LLM connection
  configured in **AI Toolkit → Connection Management** and set as the default.

## Install

1. Place this directory at `$SPLUNK_HOME/etc/apps/TA-dashboard_explainer`.
2. Restart Splunk.
3. Open the **Configuration** page once to seed the default prompt.
4. Grant the `edit_dashboard_explainer_prompts` capability to roles that should
   manage prompts (or assign the bundled `dashboard_explainer_admin` role).

## Add the Explain button to a dashboard

In a Dashboard Studio dashboard, switch to **Source** view and add this to
`visualizations`:

```json
"viz_explain": {
  "type": "splunk.dashboardexplainer",
  "options": {
    "buttonLabel": "Explain"
  }
}
```

Add a layout entry, for example at the top of the dashboard:

```json
{ "item": "viz_explain", "type": "block",
  "position": { "x": 0, "y": 0, "w": 1440, "h": 56 } }
```

## Per-dashboard system prompts

By default every dashboard uses the global system prompt. Open the
**Configuration** page to add overrides keyed by `<app>/<view>`. The lookup
order is:

1. `<app>__<view>` (exact)
2. `default`

## Security notes

- LLM credentials are owned by the AI Toolkit Connection Management; this TA
  never reads, stores, or transmits them.
- KV Store CRUD uses the user's session and respects the capability gate.
- Dashboard payloads are capped (50 KB per panel, 500 KB total) before being
  sent to the LLM.
- LLM output is rendered through DOMPurify-sanitized markdown.

## Build the custom visualization (developers)

```bash
cd src
npm install
npm run build
```

The build produces `appserver/static/visualizations/dashboardexplainer/visualization.js`.

## Out of scope (v1)

- Streaming responses (AI Toolkit `| ai` is non-streaming).
- Per-user prompt overrides.
- Screenshot/image capture of the dashboard.
