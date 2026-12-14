"""Self-contained shadcn/ui Zinc Continuous PQC Compliance Control Plane (100% air-gap / on-prem ready)."""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>PQC Security Suite — Continuous PQC Compliance Platform</title>
<style>
  /* shadcn/ui Zinc design tokens (Light default + Dark mode toggle, zero external assets) */
  :root {
    --background: #ffffff;
    --foreground: #09090b;
    --card: #ffffff;
    --card-foreground: #09090b;
    --muted: #f4f4f5;
    --muted-foreground: #71717a;
    --border: #e4e4e7;
    --input: #e4e4e7;
    --ring: #18181b;
    --primary: #18181b;
    --primary-foreground: #fafafa;
    --primary-hover: #27272a;
    --accent-hover: #f4f4f5;
    --shadow-sm: 0 1px 2px 0 rgba(9, 9, 11, 0.05);
    --radius: 8px;

    --ok-bg: #f0fdf4; --ok-fg: #15803d; --ok-bd: #bbf7d0; --ok-bar: #16a34a;
    --info-bg: #f0f9ff; --info-fg: #0369a1; --info-bd: #bae6fd;
    --warn-bg: #fefce8; --warn-fg: #a16207; --warn-bd: #fef08a; --warn-bar: #ca8a04;
    --high-bg: #fff7ed; --high-fg: #c2410c; --high-bd: #fed7aa;
    --err-bg: #fef2f2; --err-fg: #b91c1c; --err-bd: #fecaca; --err-bar: #dc2626;

    --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  }

  [data-theme="dark"] {
    --background: #09090b;
    --foreground: #fafafa;
    --card: #09090b;
    --card-foreground: #fafafa;
    --muted: #18181b;
    --muted-foreground: #a1a1aa;
    --border: #27272a;
    --input: #27272a;
    --ring: #d4d4d8;
    --primary: #fafafa;
    --primary-foreground: #18181b;
    --primary-hover: #e4e4e7;
    --accent-hover: #18181b;
    --shadow-sm: 0 1px 2px 0 rgba(0, 0, 0, 0.45);

    --ok-bg: rgba(22, 163, 74, 0.14); --ok-fg: #4ade80; --ok-bd: rgba(34, 197, 94, 0.28); --ok-bar: #22c55e;
    --info-bg: rgba(2, 132, 199, 0.16); --info-fg: #38bdf8; --info-bd: rgba(56, 189, 248, 0.28);
    --warn-bg: rgba(202, 138, 4, 0.16); --warn-fg: #facc15; --warn-bd: rgba(250, 204, 21, 0.28); --warn-bar: #eab308;
    --high-bg: rgba(234, 88, 12, 0.16); --high-fg: #fb923c; --high-bd: rgba(251, 146, 60, 0.3);
    --err-bg: rgba(220, 38, 38, 0.16); --err-fg: #f87171; --err-bd: rgba(248, 113, 113, 0.3); --err-bar: #ef4444;
  }

  *, *::before, *::after { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    font-family: var(--sans);
    background: var(--background);
    color: var(--foreground);
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }

  /* Header */
  .topbar {
    position: sticky; top: 0; z-index: 20;
    background: color-mix(in srgb, var(--background) 90%, transparent);
    backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
  }
  .topbar-inner {
    max-width: 1160px; margin: 0 auto; padding: 0 24px; height: 56px;
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 15px; letter-spacing: -0.02em; white-space: nowrap; }
  .brand-icon {
    width: 28px; height: 28px; border-radius: 6px;
    background: var(--primary); color: var(--primary-foreground);
    display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
  }
  .topbar-right { display: flex; align-items: center; gap: 8px; }
  .status-pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 500;
    border: 1px solid var(--border); background: var(--card); color: var(--muted-foreground);
    white-space: nowrap;
  }
  .dot { width: 7px; height: 7px; border-radius: 999px; background: #22c55e; flex-shrink: 0; }
  .dot.offline { background: #ef4444; }
  .icon-btn {
    width: 34px; height: 34px; border-radius: var(--radius);
    border: 1px solid var(--border); background: var(--card); color: var(--foreground);
    display: inline-flex; align-items: center; justify-content: center;
    cursor: pointer; transition: background 0.15s;
  }
  .icon-btn:hover { background: var(--accent-hover); }

  /* Layout */
  .container { max-width: 1160px; margin: 0 auto; padding: 26px 24px 72px; }
  .page-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 16px; flex-wrap: wrap; margin-bottom: 20px; }
  .page-title { margin: 0; font-size: 24px; font-weight: 600; letter-spacing: -0.03em; line-height: 1.2; }
  .page-sub { margin: 4px 0 0; font-size: 13.5px; color: var(--muted-foreground); }

  /* shadcn Tabs */
  .tabs-list {
    display: inline-flex; align-items: center; padding: 4px; gap: 3px; flex-wrap: wrap;
    background: var(--muted); border-radius: 9px; border: 1px solid var(--border);
  }
  .tab-trigger {
    appearance: none; border: none; background: transparent; color: var(--muted-foreground);
    padding: 6px 12px; border-radius: 6px; font-family: var(--sans); font-size: 13px; font-weight: 500;
    cursor: pointer; white-space: nowrap; transition: all 0.15s;
  }
  .tab-trigger:hover { color: var(--foreground); }
  .tab-trigger.active { background: var(--card); color: var(--foreground); box-shadow: var(--shadow-sm); }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  /* shadcn Card */
  .card {
    background: var(--card); color: var(--card-foreground);
    border: 1px solid var(--border); border-radius: 10px;
    box-shadow: var(--shadow-sm); margin-bottom: 18px;
  }
  .card-header { padding: 18px 22px 0; display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .card-title { margin: 0; font-size: 15.5px; font-weight: 600; letter-spacing: -0.02em; }
  .card-desc { margin: 3px 0 0; font-size: 13px; color: var(--muted-foreground); }
  .card-content { padding: 16px 22px 20px; }

  /* Grids */
  .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-bottom: 18px; }
  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 15px 18px; box-shadow: var(--shadow-sm); }
  .kpi-label { font-size: 12px; font-weight: 500; color: var(--muted-foreground); }
  .kpi-val { margin-top: 6px; font-size: 24px; font-weight: 600; letter-spacing: -0.03em; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .kpi-val.mono { font-family: var(--mono); font-size: 15px; letter-spacing: 0; margin-top: 10px; }
  .kpi-sub { margin-top: 4px; font-size: 12px; color: var(--muted-foreground); }

  .fw-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin-bottom: 18px; }
  .fw-card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; box-shadow: var(--shadow-sm); }
  .fw-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
  .fw-name { font-weight: 600; font-size: 15px; letter-spacing: -0.01em; }
  .fw-dead { font-size: 12px; color: var(--muted-foreground); margin-top: 2px; }
  .fw-pct { font-family: var(--mono); font-size: 20px; font-weight: 700; }
  .progress { height: 7px; border-radius: 999px; background: var(--muted); overflow: hidden; margin: 12px 0 10px; }
  .progress-bar { height: 100%; border-radius: 999px; transition: width 0.25s; }
  .ctrl-list { margin-top: 10px; border-top: 1px solid var(--border); padding-top: 8px; display: flex; flex-direction: column; gap: 8px; }
  .ctrl-item { display: flex; align-items: flex-start; gap: 8px; font-size: 12.5px; }

  /* Forms & Buttons */
  .form-grid { display: grid; grid-template-columns: 1fr 220px auto; gap: 12px; align-items: end; }
  .form-2col { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .field { display: flex; flex-direction: column; gap: 5px; min-width: 0; }
  .label { font-size: 12.5px; font-weight: 500; color: var(--foreground); }
  .input, .textarea, .select {
    width: 100%; height: 36px; padding: 0 11px;
    border-radius: var(--radius); border: 1px solid var(--input);
    background: var(--background); color: var(--foreground);
    font-family: var(--sans); font-size: 13px; outline: none;
    transition: border-color 0.15s, box-shadow 0.15s;
  }
  .input.mono, .textarea { font-family: var(--mono); font-size: 12.5px; }
  .textarea { height: auto; min-height: 76px; padding: 9px 11px; resize: vertical; }
  .input:focus, .textarea:focus, .select:focus {
    border-color: var(--ring);
    box-shadow: 0 0 0 2px color-mix(in srgb, var(--ring) 18%, transparent);
  }
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    height: 36px; padding: 0 14px; border-radius: var(--radius);
    font-family: var(--sans); font-size: 13px; font-weight: 500;
    cursor: pointer; white-space: nowrap; text-decoration: none; transition: background 0.15s;
  }
  .btn-primary { border: 1px solid var(--primary); background: var(--primary); color: var(--primary-foreground); }
  .btn-primary:hover { background: var(--primary-hover); }
  .btn-outline { border: 1px solid var(--border); background: var(--card); color: var(--foreground); }
  .btn-outline:hover { background: var(--accent-hover); }
  .btn-sm { height: 28px; padding: 0 9px; font-size: 12px; border-radius: 6px; }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .row-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }

  /* Badges */
  .badge {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 8px; border-radius: 6px;
    font-size: 11.5px; font-weight: 500; line-height: 1.4;
    white-space: nowrap; border: 1px solid var(--border);
    background: var(--muted); color: var(--foreground);
  }
  .badge-mono { font-family: var(--mono); font-size: 11px; }
  .badge-ok { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }
  .badge-info { background: var(--info-bg); color: var(--info-fg); border-color: var(--info-bd); }
  .badge-warn { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }
  .badge-high { background: var(--high-bg); color: var(--high-fg); border-color: var(--high-bd); }
  .badge-err { background: var(--err-bg); color: var(--err-fg); border-color: var(--err-bd); }

  /* Grade + Alert */
  .grade-header { display: flex; align-items: flex-start; gap: 16px; }
  .grade-box {
    width: 60px; height: 60px; border-radius: 10px; flex-shrink: 0;
    display: flex; align-items: center; justify-content: center;
    font-size: 26px; font-weight: 700; font-family: var(--mono); border: 1px solid var(--border);
  }
  .grade-A { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }
  .grade-B { background: var(--info-bg); color: var(--info-fg); border-color: var(--info-bd); }
  .grade-C { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }
  .grade-D { background: var(--high-bg); color: var(--high-fg); border-color: var(--high-bd); }
  .grade-F { background: var(--err-bg); color: var(--err-fg); border-color: var(--err-bd); }

  .alert {
    margin-top: 12px; padding: 11px 14px; border-radius: var(--radius);
    border: 1px solid var(--border); background: var(--muted); font-size: 13px;
  }
  .alert-err { background: var(--err-bg); border-color: var(--err-bd); color: var(--err-fg); }
  .alert-ok { background: var(--ok-bg); border-color: var(--ok-bd); color: var(--ok-fg); }

  /* DataTable */
  .table-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
  .filter-pills { display: flex; gap: 4px; flex-wrap: wrap; }
  .table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  thead { background: var(--muted); }
  th { text-align: left; padding: 9px 11px; font-size: 11.5px; font-weight: 500; color: var(--muted-foreground); border-bottom: 1px solid var(--border); white-space: nowrap; }
  td { padding: 10px 11px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: color-mix(in srgb, var(--muted) 55%, transparent); }
  .nowrap { white-space: nowrap; }
  code { font-family: var(--mono); font-size: 12px; background: var(--muted); padding: 2px 5px; border-radius: 4px; }
  .cell-muted { font-size: 12px; color: var(--muted-foreground); margin-top: 2px; }
  pre { margin: 10px 0 0; background: var(--muted); border: 1px solid var(--border); border-radius: var(--radius); padding: 12px; overflow: auto; max-height: 320px; font-family: var(--mono); font-size: 12px; }

  .dropzone {
    border: 1px dashed var(--border); border-radius: 10px; padding: 18px;
    background: color-mix(in srgb, var(--muted) 45%, transparent);
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  }
  .section-label { font-size: 13px; font-weight: 600; margin: 16px 0 8px; letter-spacing: -0.01em; }
  .check-row { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; color: var(--muted-foreground); cursor: pointer; }

  @media (max-width: 920px) {
    .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .fw-grid { grid-template-columns: 1fr; }
    .form-grid { grid-template-columns: 1fr 1fr; }
    .form-grid .btn-primary { grid-column: 1 / -1; }
  }
  @media (max-width: 640px) {
    .container { padding: 18px 14px 56px; }
    .topbar-inner { padding: 0 14px; }
    .status-pill { display: none; }
    .form-grid, .form-2col, .kpi-grid { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <span class="brand-icon" aria-hidden="true">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
      </span>
      <span>PQC Security Suite</span>
      <span class="badge badge-mono">FIPS 203/204/205</span>
    </div>
    <div class="topbar-right">
      <span id="health-pill" class="status-pill"><span id="health-dot" class="dot"></span><span id="health-text">Checking runtime…</span></span>
      <button id="theme-btn" class="icon-btn" onclick="toggleTheme()" title="Toggle light / dark theme" aria-label="Toggle theme">
        <svg id="theme-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
      </button>
    </div>
  </div>
</header>

<main class="container">
  <div class="page-head">
    <div>
      <h1 class="page-title">Continuous PQC Compliance</h1>
      <p class="page-sub">Track NIST IR 8547, CNSA 2.0, EU DORA &amp; PCI/HIPAA readiness, monitor vendors, govern waivers, and issue ML-DSA signed proofs.</p>
    </div>
    <div class="tabs-list" role="tablist">
      <button class="tab-trigger active" role="tab" onclick="showTab('compliance', this)">Compliance</button>
      <button class="tab-trigger" role="tab" onclick="showTab('probe', this)">Live Endpoint</button>
      <button class="tab-trigger" role="tab" onclick="showTab('cbom', this)">CBOM &amp; Repo</button>
      <button class="tab-trigger" role="tab" onclick="showTab('vendors', this)">Vendor Graph</button>
      <button class="tab-trigger" role="tab" onclick="showTab('governance', this)">Governance &amp; Proofs</button>
      <button class="tab-trigger" role="tab" onclick="showTab('runtime', this)">Runtime &amp; Rollout</button>
    </div>
  </div>

  <!-- TAB 1: COMPLIANCE OVERVIEW -->
  <section id="tab-compliance" class="tab-panel active">
    <div id="compliance-kpis" class="kpi-grid"></div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Regulatory Framework Scorecards</h2>
          <p class="card-desc">Live control evaluation across repository CBOMs, monitored endpoints, third-party vendors, and approved waivers.</p>
        </div>
        <div class="row-actions">
          <input id="att-org" class="input" style="width:150px;height:30px;font-size:12px" placeholder="Organization" value="Acme Corp" />
          <button id="att-btn" class="btn btn-primary btn-sm" onclick="issueAttestation()">Sign Attestation</button>
          <button id="drift-btn" class="btn btn-outline btn-sm" onclick="runDriftCheck()">Run Drift Check</button>
          <button class="btn btn-outline btn-sm" onclick="downloadEvidencePack()">Auditor Pack (.zip)</button>
          <a class="btn btn-outline btn-sm" href="/trust" target="_blank" rel="noopener">Trust Center ↗</a>
          <button class="btn btn-outline btn-sm" onclick="downloadBoardReport()">Board (.md)</button>
          <button class="btn btn-outline btn-sm" onclick="loadCompliance()">Refresh</button>
        </div>
      </div>
      <div class="card-content">
        <div id="att-banner"></div>
        <div id="alerts-block"></div>
        <div id="fw-grid" class="fw-grid"></div>
        <div id="monitored-block"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Migration ROI, Budget &amp; Sprint Simulator</h2>
          <p class="card-desc">Adjust the quantum horizon (CRQC year), team size, and day rate to model Mosca HNDL urgency and a 3-wave PQC migration budget.</p>
        </div>
        <button class="btn btn-outline btn-sm" onclick="loadRoadmapSim()">Recalculate</button>
      </div>
      <div class="card-content">
        <div class="form-grid" style="grid-template-columns:1fr 160px 140px">
          <div class="field">
            <label class="label" for="sim-crqc">Quantum Horizon (CRQC Year): <strong id="sim-crqc-lbl">2035</strong></label>
            <input id="sim-crqc" type="range" min="2030" max="2038" value="2035" oninput="document.getElementById('sim-crqc-lbl').textContent=this.value;loadRoadmapSim()" />
          </div>
          <div class="field">
            <label class="label" for="sim-rate">Eng Day Rate (USD)</label>
            <input id="sim-rate" class="input mono" type="number" value="1200" min="200" max="10000" onchange="loadRoadmapSim()" />
          </div>
          <div class="field">
            <label class="label" for="sim-team">Team Size</label>
            <input id="sim-team" class="input mono" type="number" value="3" min="1" max="50" onchange="loadRoadmapSim()" />
          </div>
        </div>
        <div id="sim-kpis" class="kpi-grid" style="margin-top:14px"></div>
        <div id="sim-waves"></div>
      </div>
    </div>
  </section>

  <!-- TAB 2: LIVE ENDPOINT CHECKER -->
  <section id="tab-probe" class="tab-panel">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Live Endpoint Checker</h2>
          <p class="card-desc">Handshake and public metadata only (TLS 1.3, STARTTLS, SSH KEX, OIDC/JWKS). No logins or payloads.</p>
        </div>
        <label class="check-row"><input id="probe-save" type="checkbox" checked /> Save to Continuous Monitor</label>
      </div>
      <div class="card-content">
        <div class="form-grid">
          <div class="field">
            <label class="label" for="probe-target">Target endpoint</label>
            <input id="probe-target" class="input mono" type="text" placeholder="api.example.com or ssh://bastion.example.com" value="cloudflare.com" onkeydown="if(event.key==='Enter')runProbe()" />
          </div>
          <div class="field">
            <label class="label" for="probe-origin">Origin (optional)</label>
            <input id="probe-origin" class="input mono" type="text" placeholder="10.0.0.5:443" onkeydown="if(event.key==='Enter')runProbe()" />
          </div>
          <button id="probe-btn" class="btn btn-primary" onclick="runProbe()">Run Probe</button>
        </div>
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:12px">
          <span style="font-size:12px;color:var(--muted-foreground)">Try:</span>
          <button class="btn btn-outline btn-sm" onclick="quickProbe('cloudflare.com')">cloudflare.com</button>
          <button class="btn btn-outline btn-sm" onclick="quickProbe('github.com')">github.com</button>
          <button class="btn btn-outline btn-sm" onclick="quickProbe('ssh://github.com')">ssh://github.com</button>
          <button class="btn btn-outline btn-sm" onclick="quickProbe('oidc://accounts.google.com')">oidc://accounts.google.com</button>
        </div>
        <div id="probe-error"></div>
      </div>
    </div>
    <div id="probe-result"></div>
  </section>

  <!-- TAB 3: CBOM & REPO -->
  <section id="tab-cbom" class="tab-panel">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">CycloneDX 1.7 CBOM &amp; HNDL Readiness</h2>
          <p class="card-desc">Scan an authorized mounted repository (persisted to compliance history &amp; auto-linked to Vendor Graph).</p>
        </div>
        <div class="row-actions">
          <button class="btn btn-outline btn-sm" onclick="downloadJson('cbom')">Export CBOM 1.7</button>
          <button class="btn btn-outline btn-sm" onclick="downloadJson('sarif')">Export SARIF 2.1.0</button>
        </div>
      </div>
      <div class="card-content">
        <div class="form-grid" style="grid-template-columns: 1fr auto">
          <div class="field">
            <label class="label" for="scan-subpath">Repository subpath (optional)</label>
            <input id="scan-subpath" class="input mono" type="text" placeholder="Leave blank to scan full mounted root" onkeydown="if(event.key==='Enter')runScan()" />
          </div>
          <button id="scan-btn" class="btn btn-primary" onclick="runScan()">Scan Mounted Repo</button>
        </div>
        <details style="margin-top:12px">
          <summary style="cursor:pointer;font-size:12.5px;color:var(--muted-foreground);font-weight:500">Analyze a pasted CycloneDX JSON instead</summary>
          <div style="margin-top:10px;display:flex;flex-direction:column;gap:8px">
            <textarea id="cbom-paste" class="textarea" placeholder='{"bomFormat":"CycloneDX","specVersion":"1.7","components":[...]}'></textarea>
            <div><button class="btn btn-outline btn-sm" onclick="analyzePastedCbom()">Validate &amp; Save</button></div>
          </div>
        </details>
        <div id="cbom-error"></div>
      </div>
    </div>
    <div id="cbom-result"></div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Binary, Container Image (OCI) &amp; Data-at-Rest Scanner</h2>
          <p class="card-desc">Scan compiled artifacts where source code isn&rsquo;t available (<code>.tar</code> Docker save, <code>.jar</code>/<code>.war</code>/<code>.whl</code>, ELF/Mach-O/PE binaries, or <code>.sql</code>/<code>.tf</code> storage configs).</p>
        </div>
      </div>
      <div class="card-content">
        <div class="dropzone">
          <div>
            <div style="font-weight:500;font-size:13.5px">Select artifact (.tar, .jar, .whl, .so, .sql, .tf)</div>
            <div style="font-size:12px;color:var(--muted-foreground)">Detects embedded OpenSSL &lt; 3.5, Go &lt; 1.24, RSA/ECDSA symbols, BouncyCastle &amp; pgcrypto/KMS HNDL risks</div>
          </div>
          <div class="row-actions">
            <input id="artifact-file" type="file" />
            <button id="artifact-btn" class="btn btn-primary btn-sm" onclick="runArtifactScan()">Scan Artifact</button>
          </div>
        </div>
        <div id="artifact-out" style="margin-top:12px"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Zero-Touch GitHub Remediation PR Generator</h2>
          <p class="card-desc">Computes Before &rarr; After compliance score lift and generates a sandbox-verified PR description (webhook receiver at <code>POST /api/v1/integrations/github/webhook</code>).</p>
        </div>
      </div>
      <div class="card-content">
        <div class="form-grid" style="grid-template-columns:1fr 160px auto">
          <div class="field"><label class="label">GitHub Repository (owner/repo)</label><input id="gh-repo" class="input mono" value="acme-corp/payments-api" /></div>
          <div class="field"><label class="label">Base Branch</label><input id="gh-base" class="input mono" value="main" /></div>
          <button id="gh-pr-btn" class="btn btn-primary" onclick="previewGithubPr()">Preview PR Plan</button>
        </div>
        <div id="gh-pr-out" style="margin-top:12px"></div>
      </div>
    </div>
  </section>

  <!-- TAB 4: THIRD-PARTY VENDOR PQC GRAPH -->
  <section id="tab-vendors" class="tab-panel">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Third-Party Vendor PQC Intelligence Graph</h2>
          <p class="card-desc">Continuously track post-quantum readiness of SaaS, cloud, AI, identity &amp; payment vendors linked to your repos.</p>
        </div>
        <div class="row-actions">
          <button id="v-filter-all" class="btn btn-primary btn-sm" onclick="loadVendors(false)">All Vendors</button>
          <button id="v-filter-ref" class="btn btn-outline btn-sm" onclick="loadVendors(true)">Referenced in Repos</button>
        </div>
      </div>
      <div class="card-content">
        <div id="vendor-error"></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Vendor</th><th>Category</th><th>Primary Host</th><th>Referenced By</th><th>Grade / Verdict</th><th>KEX / Cipher</th><th>Action</th></tr></thead>
            <tbody id="vendor-tbody"><tr><td colspan="7" style="text-align:center;color:var(--muted-foreground);padding:20px">Loading vendor graph…</td></tr></tbody>
          </table>
        </div>
        <details style="margin-top:14px">
          <summary style="cursor:pointer;font-size:12.5px;color:var(--muted-foreground);font-weight:500">Add custom vendor to monitor</summary>
          <div class="form-2col" style="margin-top:10px">
            <div class="field"><label class="label">Vendor name</label><input id="v-name" class="input" placeholder="e.g. Snowflake" /></div>
            <div class="field"><label class="label">Primary host</label><input id="v-host" class="input mono" placeholder="e.g. app.snowflake.com" /></div>
            <div class="field"><label class="label">Category</label><select id="v-cat" class="select"><option>saas</option><option>cloud</option><option>payments</option><option>identity</option><option>ai</option><option>database</option><option>comms</option></select></div>
            <div class="field"><label class="label">Roadmap note</label><input id="v-note" class="input" placeholder="Optional vendor PQC roadmap note" /></div>
          </div>
          <div style="margin-top:10px"><button class="btn btn-primary btn-sm" onclick="addVendor()">Add Vendor</button></div>
        </details>
      </div>
    </div>
  </section>

  <!-- TAB 5: GOVERNANCE (WAIVERS + ATTESTATIONS + AUDIT PACK VERIFIER) -->
  <section id="tab-governance" class="tab-panel">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Cryptographic Waiver &amp; Exception Governance</h2>
          <p class="card-desc">Formal approval workflow for justified exceptions (with owner, compensating control &amp; auto-expiry).</p>
        </div>
      </div>
      <div class="card-content">
        <div class="form-2col">
          <div class="field"><label class="label">Finding fingerprint</label><input id="w-fp" class="input mono" placeholder="pqc:fingerprint from CBOM" /></div>
          <div class="field"><label class="label">Algorithm &amp; location</label><input id="w-loc" class="input mono" placeholder="e.g. RSA @ tests/fixture.py:12" /></div>
          <div class="field"><label class="label">Business justification</label><input id="w-reason" class="input" placeholder="Why this exception is safe / required" /></div>
          <div class="field"><label class="label">Owner &amp; expiry (YYYY-MM-DD)</label>
            <div style="display:flex;gap:8px">
              <input id="w-owner" class="input" placeholder="owner@company.com" />
              <input id="w-exp" class="input mono" style="max-width:140px" placeholder="2027-06-30" />
            </div>
          </div>
        </div>
        <div style="margin-top:10px" class="row-actions">
          <button class="btn btn-primary btn-sm" onclick="submitWaiver()">Submit Waiver Request</button>
          <span id="waiver-msg" style="font-size:12.5px;color:var(--muted-foreground)"></span>
        </div>
        <div class="table-wrap" style="margin-top:14px">
          <table>
            <thead><tr><th>Status</th><th>Fingerprint</th><th>Target</th><th>Justification</th><th>Owner / Reviewer</th><th>Expires</th><th>Actions</th></tr></thead>
            <tbody id="waiver-tbody"><tr><td colspan="7" style="text-align:center;color:var(--muted-foreground);padding:20px">No waivers recorded.</td></tr></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Human + AI Agent Activity &amp; MCP Integration</h2>
          <p class="card-desc">Shared live audit trail across Web UI, REST API, and MCP coding/ops agents. Agents can request waivers, run canaries, and rotate keys; humans approve waivers &amp; sign attestations.</p>
        </div>
        <div class="row-actions">
          <a class="btn btn-outline btn-sm" href="/openapi.json" target="_blank" rel="noopener">OpenAPI 3.1</a>
          <a class="btn btn-outline btn-sm" href="/llms.txt" target="_blank" rel="noopener">llms.txt</a>
          <a class="btn btn-outline btn-sm" href="/.well-known/mcp.json" target="_blank" rel="noopener">MCP Manifest</a>
          <button class="btn btn-outline btn-sm" onclick="loadActivity(activityActorFilter)">Refresh</button>
        </div>
      </div>
      <div class="card-content">
        <details style="margin-bottom:14px">
          <summary style="cursor:pointer;font-size:12.5px;color:var(--muted-foreground);font-weight:500">Connect an AI Agent (Claude Desktop / Cursor / Antigravity MCP config)</summary>
          <div style="margin-top:8px">
            <pre id="mcp-snippet"></pre>
            <div style="margin-top:8px"><button id="copy-mcp-btn" class="btn btn-outline btn-sm" onclick="copyMcpConfig()">Copy MCP JSON</button></div>
          </div>
        </details>
        <div class="table-toolbar">
          <div class="filter-pills">
            <button id="act-filter-all" class="btn btn-primary btn-sm" onclick="loadActivity('')">All Activity</button>
            <button id="act-filter-agent" class="btn btn-outline btn-sm" onclick="loadActivity('agent')">AI Agents</button>
            <button id="act-filter-human" class="btn btn-outline btn-sm" onclick="loadActivity('human')">Humans</button>
          </div>
          <span id="activity-summary" class="cell-muted"></span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Actor</th><th>Action</th><th>Target</th><th>Status</th><th>Summary</th><th>Timestamp</th></tr></thead>
            <tbody id="activity-tbody"><tr><td colspan="6" style="text-align:center;color:var(--muted-foreground);padding:20px">No activity recorded yet.</td></tr></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">ML-DSA Signed Compliance Attestations</h2>
          <p class="card-desc">Tamper-evident quarterly posture attestations signed with FIPS 204 ML-DSA.</p>
        </div>
      </div>
      <div class="card-content">
        <div id="att-verify-out"></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Attestation ID</th><th>Period</th><th>Organization</th><th>Score</th><th>Signature</th><th>Issued</th><th>Verify</th></tr></thead>
            <tbody id="att-tbody"><tr><td colspan="7" style="text-align:center;color:var(--muted-foreground);padding:20px">No attestations issued yet. Issue one from the Compliance tab.</td></tr></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Offline Audit Pack Verifier</h2>
          <p class="card-desc">Verify the ML-DSA signature and every SHA-256 artifact hash inside an <code>audit-pack.zip</code>.</p>
        </div>
      </div>
      <div class="card-content">
        <div class="dropzone">
          <div>
            <div style="font-weight:500;font-size:13.5px">Select audit-pack.zip</div>
            <div style="font-size:12px;color:var(--muted-foreground)">Maximum 25 MB · Zip-slip protected · Verified locally</div>
          </div>
          <input id="verify-file" type="file" accept=".zip" />
        </div>
        <div class="field" style="margin-top:12px">
          <label class="label" for="verify-pubkey">Pinned prover ML-DSA public key (optional hex)</label>
          <textarea id="verify-pubkey" class="textarea" style="min-height:60px" placeholder="Paste prover.key.pub hex to verify signer identity"></textarea>
        </div>
        <div style="margin-top:12px"><button id="verify-btn" class="btn btn-primary btn-sm" onclick="runVerify()">Verify Signature &amp; Hashes</button></div>
        <div id="verify-error"></div>
        <div id="verify-result" style="margin-top:12px"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Drift Alert Webhooks &amp; RBAC Security Posture</h2>
          <p class="card-desc">Deliver real-time Slack or HMAC-signed JSON alerts on waiver expiry, shadow crypto, and endpoint PQC regressions.</p>
        </div>
        <span id="rbac-badge" class="badge badge-mono">Checking auth…</span>
      </div>
      <div class="card-content">
        <div class="form-2col">
          <div class="field"><label class="label">Webhook name</label><input id="wh-name" class="input" placeholder="e.g. #secops-pqc-alerts" /></div>
          <div class="field"><label class="label">Target URL (https://)</label><input id="wh-url" class="input mono" placeholder="https://hooks.slack.com/services/..." /></div>
          <div class="field"><label class="label">Payload format</label><select id="wh-fmt" class="select"><option value="slack">Slack Incoming Webhook</option><option value="generic">Generic JSON + HMAC-SHA256</option></select></div>
          <div class="field"><label class="label">Signing secret (optional)</label><input id="wh-secret" class="input mono" placeholder="Optional X-PQC-Signature secret" /></div>
        </div>
        <div class="row-actions" style="margin-top:10px">
          <button class="btn btn-primary btn-sm" onclick="addWebhook()">Add Webhook</button>
          <span id="wh-msg" class="cell-muted"></span>
        </div>
        <div class="table-wrap" style="margin-top:14px">
          <table>
            <thead><tr><th>Name</th><th>Format</th><th>Endpoint</th><th>Signing</th><th>Action</th></tr></thead>
            <tbody id="wh-tbody"><tr><td colspan="5" style="text-align:center;color:var(--muted-foreground);padding:18px">No alert webhooks configured.</td></tr></tbody>
          </table>
        </div>
      </div>
    </div>
  </section>

  <!-- TAB 6: RUNTIME AGILITY, SHADOW SENSOR & CANARY ROLLOUT -->
  <section id="tab-runtime" class="tab-panel">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">PQC Canary Rollout &amp; Interop Matrix</h2>
          <p class="card-desc">Verify hybrid ML-KEM preference, MTU middlebox safety, legacy X25519 fallback, and projected ML-DSA-65 cert wire bytes before production rollout.</p>
        </div>
      </div>
      <div class="card-content">
        <div class="form-grid" style="grid-template-columns: 1fr auto">
          <div class="field">
            <label class="label" for="canary-target">Canary target host</label>
            <input id="canary-target" class="input mono" type="text" placeholder="api.example.com" value="cloudflare.com" onkeydown="if(event.key==='Enter')runCanary()" />
          </div>
          <button id="canary-btn" class="btn btn-primary" onclick="runCanary()">Run Canary Matrix</button>
        </div>
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:10px">
          <span style="font-size:12px;color:var(--muted-foreground)">Try:</span>
          <button class="btn btn-outline btn-sm" onclick="quickCanary('cloudflare.com')">cloudflare.com</button>
          <button class="btn btn-outline btn-sm" onclick="quickCanary('github.com')">github.com</button>
        </div>
        <div id="canary-error"></div>
        <div id="canary-result" style="margin-top:14px"></div>
        <div id="canary-history" style="margin-top:14px"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Live PQC PKI &amp; FIPS 204 ML-DSA Certificate Stress-Test Lab</h2>
          <p class="card-desc">Generates a real OpenSSL 3.5 ML-DSA X.509 certificate chain and executes a live full-PQC TLS 1.3 handshake (<code>X25519MLKEM768</code> + <code>ML-DSA</code>) to test proxy/middlebox buffer limits.</p>
        </div>
      </div>
      <div class="card-content">
        <div class="form-grid" style="grid-template-columns:1fr 160px 120px auto">
          <div class="field"><label class="label">Test Domain (SAN)</label><input id="pki-domain" class="input mono" value="pqc-lab.internal" /></div>
          <div class="field"><label class="label">FIPS 204 Algorithm</label><select id="pki-alg" class="select"><option value="ML-DSA-65">ML-DSA-65 (L3)</option><option value="ML-DSA-44">ML-DSA-44 (L2)</option><option value="ML-DSA-87">ML-DSA-87 (L5 CNSA)</option></select></div>
          <div class="field"><label class="label">Chain Depth</label><select id="pki-depth" class="select"><option value="3">3 (Root+Int+Leaf)</option><option value="2">2 (Root+Leaf)</option></select></div>
          <button id="pki-btn" class="btn btn-primary" onclick="runPkiLab()">Run PKI Lab</button>
        </div>
        <div id="pki-error"></div>
        <div id="pki-result" style="margin-top:14px"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Passive Runtime Shadow-Crypto Flows</h2>
          <p class="card-desc">Correlates live K8s/VPC TLS handshake telemetry against scanned repos &amp; monitored endpoints to uncover shadow cryptography.</p>
        </div>
        <div class="row-actions">
          <button id="flow-filter-all" class="btn btn-primary btn-sm" onclick="loadRuntimeFlows(false)">All Flows</button>
          <button id="flow-filter-shadow" class="btn btn-outline btn-sm" onclick="loadRuntimeFlows(true)">Shadow Only</button>
          <button id="flow-demo-btn" class="btn btn-outline btn-sm" onclick="ingestSampleFlows()">Ingest Sample K8s Telemetry</button>
        </div>
      </div>
      <div class="card-content">
        <div id="flow-kpis" class="kpi-grid"></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Workload</th><th>Destination</th><th>Inventory</th><th>TLS / Negotiated Group</th><th>Cipher</th><th>PQC Status</th></tr></thead>
            <tbody id="flow-tbody"><tr><td colspan="6" style="text-align:center;color:var(--muted-foreground);padding:20px">No runtime TLS flows ingested yet. Deploy the K8s shadow sensor DaemonSet or click &ldquo;Ingest Sample K8s Telemetry&rdquo;.</td></tr></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Managed Crypto-Agility &amp; Zero-Downtime Re-Encryption</h2>
          <p class="card-desc">Policy-driven hybrid encryption (<code>X25519 + ML-KEM + AES-256-GCM</code>). Rotate keys or upgrade <code>ML-KEM-768 → ML-KEM-1024</code> without downtime.</p>
        </div>
        <button class="btn btn-outline btn-sm" onclick="loadAgility()">Refresh</button>
      </div>
      <div class="card-content">
        <div id="agility-msg"></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Policy</th><th>KEM Algorithm</th><th>Mode</th><th>Active Key ID</th><th>Keyring</th><th>Actions</th></tr></thead>
            <tbody id="agility-tbody"><tr><td colspan="6" style="text-align:center;color:var(--muted-foreground);padding:20px">Loading policies…</td></tr></tbody>
          </table>
        </div>

        <div class="section-label">Zero-Downtime Rotation &amp; Batch Re-Encryption Lab</div>
        <div class="form-2col">
          <div class="field">
            <label class="label" for="ag-policy">Target policy</label>
            <select id="ag-policy" class="select"></select>
          </div>
          <div class="field">
            <label class="label" for="ag-plain">Sample record payload</label>
            <input id="ag-plain" class="input mono" value="customer_ssn=123-45-6789;plan=enterprise" />
          </div>
        </div>
        <div class="row-actions" style="margin-top:10px">
          <button class="btn btn-primary btn-sm" onclick="demoEncrypt()">1. Encrypt Record</button>
          <button class="btn btn-outline btn-sm" onclick="demoRotateSelected()">2. Rotate Policy Key</button>
          <button class="btn btn-outline btn-sm" onclick="demoReencryptBatch()">3. Re-Encrypt Stale Envelopes (<span id="ag-env-count">0</span>)</button>
        </div>
        <div id="ag-lab-out" style="margin-top:12px"></div>
        <div id="ag-jobs-out" style="margin-top:14px"></div>
      </div>
    </div>
  </section>
</main>

<script>
let lastCbom = null, lastSarif = null, lastLedger = null, activePrioFilter = 'ALL', searchQuery = '', vendorsOnlyRef = false;
let flowsOnlyShadow = false, demoEnvelopes = [], activityActorFilter = '';

function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function setTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('pqc-theme', theme);
  document.getElementById('theme-icon').innerHTML = theme === 'dark'
    ? '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>'
    : '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
}
function toggleTheme() { setTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'); }
setTheme(localStorage.getItem('pqc-theme') || 'light');

function showTab(name, btn) {
  document.querySelectorAll('.tab-panel').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-trigger').forEach(el => el.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  if (btn) btn.classList.add('active');
  else document.querySelector(`.tab-trigger[onclick*="'${name}'"]`)?.classList.add('active');
  if (name === 'compliance') loadCompliance();
  if (name === 'vendors') loadVendors(vendorsOnlyRef);
  if (name === 'governance') { loadWaivers(); loadAttestations(); loadActivity(activityActorFilter); renderMcpSnippet(); loadWebhooks(); }
  if (name === 'runtime') { loadCanaryHistory(); loadRuntimeFlows(flowsOnlyShadow); loadAgility(); }
}

function quickProbe(target) {
  document.getElementById('probe-target').value = target;
  document.getElementById('probe-origin').value = '';
  showTab('probe');
  runProbe();
}

function prioBadge(p) {
  const cls = p === 'P0-CRITICAL' ? 'badge-err' : p === 'P1-HIGH' ? 'badge-high' : p === 'P2-MEDIUM' ? 'badge-warn' : p === 'SAFE' ? 'badge-ok' : 'badge-info';
  return `<span class="badge badge-mono ${cls}">${esc(p)}</span>`;
}
function statusBadge(st) {
  const cls = st === 'pass' || st === 'approved' ? 'badge-ok' : st === 'partial' || st === 'pending' ? 'badge-warn' : st === 'fail' || st === 'expired' || st === 'rejected' ? 'badge-err' : '';
  return `<span class="badge badge-mono ${cls}">${esc(st)}</span>`;
}
function gradeBadge(letter) {
  if (!letter) return '<span class="badge">unprobed</span>';
  const cls = letter.startsWith('A') ? 'badge-ok' : letter === 'B' ? 'badge-info' : letter === 'C' ? 'badge-warn' : letter === 'D' ? 'badge-high' : 'badge-err';
  return `<span class="badge badge-mono ${cls}">${esc(letter)}</span>`;
}
function verdictBadge(v, letter) {
  const cls = (letter || '').startsWith('A') ? 'badge-ok' : letter === 'B' ? 'badge-info' : letter === 'C' ? 'badge-warn' : letter === 'D' ? 'badge-high' : 'badge-err';
  return `<span class="badge badge-mono ${cls}">${esc(v)}</span>`;
}

async function checkHealth() {
  try {
    const d = await (await fetch('/api/v1/health')).json();
    document.getElementById('health-dot').className = 'dot';
    document.getElementById('health-text').textContent = `liboqs ${d.liboqs_version || '?'} · OpenSSL ML-KEM ${d.openssl_mlkem ? 'OK' : 'N/A'}`;
  } catch {
    document.getElementById('health-dot').className = 'dot offline';
    document.getElementById('health-text').textContent = 'API offline';
  }
}

// ------------------------------------------------------------------ COMPLIANCE
async function loadCompliance() {
  try {
    const d = await (await fetch('/api/v1/compliance')).json();
    const ov = d.overview;
    const pendBanner = document.getElementById('att-banner');
    if (ov.pending_waivers > 0 && !pendBanner.innerHTML.includes('Issued ML-DSA')) {
      pendBanner.innerHTML = `<div class="alert" style="margin-top:0;margin-bottom:14px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
        <span><strong>${esc(ov.pending_waivers)} pending waiver request(s)</strong> awaiting human security review (including any submitted by AI agents via MCP).</span>
        <button class="btn btn-outline btn-sm" onclick="showTab('governance')">Review in Governance</button>
      </div>`;
    }
    document.getElementById('compliance-kpis').innerHTML = `
      <div class="kpi"><div class="kpi-label">Overall Compliance</div><div class="kpi-val">${esc(d.overall_compliance_pct)}%</div><div class="kpi-sub">Across 4 regulatory frameworks</div></div>
      <div class="kpi"><div class="kpi-label">Monitored Assets</div><div class="kpi-val">${esc(ov.repos_monitored)} repos · ${esc(ov.endpoints_monitored)} eps</div><div class="kpi-sub">${esc(ov.endpoints_pq_ready)}/${esc(ov.endpoints_monitored)} endpoints PQC-ready</div></div>
      <div class="kpi"><div class="kpi-label">Mosca At Risk Now</div><div class="kpi-val">${esc(ov.mosca_at_risk_now)}</div><div class="kpi-sub">${esc(ov.active_vulnerable)} active vulnerable · ${esc(ov.waived_assets)} waived</div></div>
      <div class="kpi"><div class="kpi-label">Third-Party Vendors</div><div class="kpi-val">${esc(ov.vendors_probed)}/${esc(ov.vendors_referenced)}</div><div class="kpi-sub">${esc(ov.vendors_classical)} classical-only · ${esc(ov.pending_waivers)} pending waivers</div></div>`;

    document.getElementById('fw-grid').innerHTML = (d.frameworks || []).map(fw => {
      const barCol = fw.score_pct >= 80 ? 'var(--ok-bar)' : fw.score_pct >= 50 ? 'var(--warn-bar)' : 'var(--err-bar)';
      const ctrls = fw.controls.map(c => `<div class="ctrl-item">
        ${statusBadge(c.status)}
        <div><div style="font-weight:500">${esc(c.id)} · ${esc(c.title)}</div><div class="cell-muted">${esc(c.detail)}</div></div>
      </div>`).join('');
      return `<div class="fw-card">
        <div class="fw-top">
          <div><div class="fw-name">${esc(fw.name)}</div><div class="fw-dead">${esc(fw.deadline)}</div></div>
          <div class="fw-pct">${esc(fw.score_pct)}%</div>
        </div>
        <div class="progress"><div class="progress-bar" style="width:${fw.score_pct}%;background:${barCol}"></div></div>
        <div class="row-actions" style="font-size:12px">
          <span class="badge badge-ok">${fw.counts.pass} pass</span>
          <span class="badge badge-warn">${fw.counts.partial} partial</span>
          <span class="badge badge-err">${fw.counts.fail} fail</span>
        </div>
        <details style="margin-top:8px"><summary style="cursor:pointer;font-size:12px;color:var(--muted-foreground);font-weight:500">View ${fw.controls.length} controls</summary><div class="ctrl-list">${ctrls}</div></details>
      </div>`;
    }).join('');

    const eps = d.endpoints || [];
    const scans = d.recent_scans || [];
    let monHtml = '';
    if (eps.length) {
      monHtml += `<div class="section-label">Monitored Endpoints (${eps.length})</div>
        <div class="table-wrap"><table><thead><tr><th>Target</th><th>Protocol</th><th>Grade</th><th>Verdict</th><th>KEX</th><th>Cipher</th><th>Action</th></tr></thead><tbody>`
        + eps.map(e => `<tr>
          <td class="nowrap"><code>${esc(e.target)}</code></td>
          <td class="nowrap">${esc(e.protocol)}</td>
          <td class="nowrap">${gradeBadge(e.last_grade)}</td>
          <td class="nowrap">${verdictBadge(e.last_verdict, e.last_grade)}</td>
          <td class="nowrap"><code>${esc(e.key_exchange || 'n/a')}</code></td>
          <td class="nowrap"><code>${esc(e.cipher || 'n/a')}</code></td>
          <td class="nowrap"><button class="btn btn-outline btn-sm" onclick="quickProbe('${esc(e.target)}')">Re-probe</button></td>
        </tr>`).join('') + '</tbody></table></div>';
    }
    if (scans.length) {
      monHtml += `<div class="section-label">Recent Repository CBOM Snapshots (${scans.length})</div>
        <div class="table-wrap"><table><thead><tr><th>Repository</th><th>Readiness</th><th>Vulnerable</th><th>Mosca Now</th><th>HNDL Weight</th><th>Schema</th><th>Scanned At</th></tr></thead><tbody>`
        + scans.slice(0, 8).map(s => `<tr>
          <td class="nowrap"><code>${esc(s.repo_name)}</code></td>
          <td class="nowrap"><strong>${esc(s.compliant_pct)}%</strong></td>
          <td class="nowrap">${esc(s.vulnerable)} / ${esc(s.total_assets)}</td>
          <td class="nowrap">${esc(s.mosca_at_risk_now)}</td>
          <td class="nowrap">${esc(s.hndl_weight)}</td>
          <td class="nowrap">${s.schema_valid ? '<span class="badge badge-ok">Valid 1.7</span>' : '<span class="badge badge-err">Invalid</span>'}</td>
          <td class="nowrap cell-muted">${esc(s.created_at.slice(0,19).replace('T',' '))}Z</td>
        </tr>`).join('') + '</tbody></table></div>';
    }
    if (!eps.length && !scans.length) {
      monHtml = `<div class="alert">Get started: run a probe in <strong>Live Endpoint</strong> or scan a repo in <strong>CBOM &amp; Repo</strong> to populate continuous compliance scorecards.</div>`;
    }
    document.getElementById('monitored-block').innerHTML = monHtml;
    loadAlerts();
    loadRoadmapSim();
  } catch (e) {
    document.getElementById('att-banner').innerHTML = `<div class="alert alert-err">${esc(e.message)}</div>`;
  }
}

async function issueAttestation() {
  const btn = document.getElementById('att-btn'), banner = document.getElementById('att-banner');
  btn.disabled = true; btn.textContent = 'Signing ML-DSA…'; banner.innerHTML = '';
  try {
    const r = await fetch('/api/v1/attestations', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ org_name: document.getElementById('att-org').value || 'Organization' }),
    });
    const d = await r.json();
    if (!r.ok) { banner.innerHTML = `<div class="alert alert-err">${esc(d.error)}</div>`; return; }
    const a = d.attestation;
    banner.innerHTML = `<div class="alert alert-ok" style="margin-bottom:14px">Issued ML-DSA signed attestation <code>${esc(a.id)}</code> for <strong>${esc(a.org_name)}</strong> (${esc(a.period)}, ${esc(a.overall_score)}% compliance, key <code>${esc(a.public_key_sha256.slice(0,16))}…</code>).</div>`;
    loadCompliance();
  } finally { btn.disabled = false; btn.textContent = 'Sign Quarterly Attestation'; }
}

function downloadBoardReport() {
  const org = encodeURIComponent(document.getElementById('att-org').value || 'Organization');
  window.location.href = `/api/v1/compliance/report?org=${org}`;
}
function downloadEvidencePack() {
  const org = encodeURIComponent(document.getElementById('att-org').value || 'Organization');
  window.location.href = `/api/v1/compliance/evidence-pack.zip?org=${org}`;
}

// ------------------------------------------------------------------ LIVE PROBE
async function runProbe() {
  const btn = document.getElementById('probe-btn'), err = document.getElementById('probe-error'), out = document.getElementById('probe-result');
  err.innerHTML = ''; out.innerHTML = ''; btn.disabled = true; btn.textContent = 'Probing…';
  try {
    const r = await fetch('/api/v1/probe', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        target: document.getElementById('probe-target').value,
        origin: document.getElementById('probe-origin').value,
        save: document.getElementById('probe-save').checked,
      }),
    });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error || 'Probe failed')}</div>`; return; }
    const g = d.grade || {letter: 'F', summary: ''}, res = d.probe, gCls = 'grade-' + (g.letter[0] || 'F');
    let chainHtml = '';
    if (res.certificate_chain && res.certificate_chain.length) {
      chainHtml = `<div class="section-label">Certificate Chain</div>
        <div class="table-wrap"><table><thead><tr><th>Role</th><th>Subject</th><th>Key</th><th>Signature</th><th>Expires</th><th>Status</th></tr></thead><tbody>`
        + res.certificate_chain.map(c => `<tr>
          <td class="nowrap">${esc(c.role)}</td><td><code>${esc(c.subject)}</code></td>
          <td class="nowrap"><code>${esc(c.key_algorithm)}</code></td><td class="nowrap"><code>${esc(c.signature_algorithm)}</code></td>
          <td class="nowrap">${esc(c.not_after)}${c.valid_past_2030 ? ' <span class="badge badge-warn">&gt;2030</span>' : ''}</td>
          <td class="nowrap">${c.quantum_vulnerable ? '<span class="badge badge-high">Classical</span>' : '<span class="badge badge-ok">PQC</span>'}</td>
        </tr>`).join('') + '</tbody></table></div>';
    }
    const symLabel = res.symmetric_cnsa2_compliant === true ? 'Compliant' : res.symmetric_cnsa2_compliant === false ? 'Non-compliant' : 'n/a';
    const pqList = (res.pq_groups_supported || res.pq_kex_offered || []).join(', ') || 'None';
    out.innerHTML = `<div class="card"><div class="card-content">
      <div class="grade-header">
        <div class="grade-box ${gCls}">${esc(g.letter)}</div>
        <div style="min-width:0;flex:1">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <span style="font-size:17px;font-weight:600;letter-spacing:-0.02em">${esc(res.target)}</span>
            <span class="badge badge-mono">${esc(res.protocol)}</span>
            ${verdictBadge(res.verdict, g.letter)}
          </div>
          <div style="font-size:13px;color:var(--muted-foreground);margin-top:4px">${esc(g.summary)}</div>
        </div>
      </div>
      <div class="alert">${esc(res.remediation)}</div>
      <div class="kpi-grid" style="margin-top:16px;margin-bottom:0">
        <div class="kpi"><div class="kpi-label">Key Exchange</div><div class="kpi-val mono">${esc(res.key_exchange || 'n/a')}</div><div class="kpi-sub">Negotiated group / KEX</div></div>
        <div class="kpi"><div class="kpi-label">Cipher Suite</div><div class="kpi-val mono">${esc(res.cipher || 'n/a')}</div><div class="kpi-sub">${esc(res.pqc_probe?.protocol || res.classical_probe?.protocol || res.protocol)}</div></div>
        <div class="kpi"><div class="kpi-label">CNSA 2.0 Symmetric</div><div class="kpi-val" style="font-size:18px;margin-top:8px">${symLabel}</div><div class="kpi-sub">AES-256 + SHA-384/512</div></div>
        <div class="kpi"><div class="kpi-label">PQ Groups Offered</div><div class="kpi-val mono">${esc(pqList)}</div><div class="kpi-sub">FIPS 203 ML-KEM</div></div>
      </div>
      ${chainHtml}
      <details style="margin-top:14px"><summary style="cursor:pointer;font-size:12.5px;color:var(--muted-foreground);font-weight:500">Raw JSON transcript &amp; CBOM findings</summary><pre>${esc(JSON.stringify(d, null, 2))}</pre></details>
    </div></div>`;
  } catch (e) { err.innerHTML = `<div class="alert alert-err">${esc(e.message)}</div>`; }
  finally { btn.disabled = false; btn.textContent = 'Run Probe'; }
}

// ------------------------------------------------------------------ CBOM
function openWaiverFor(fp, alg, loc) {
  document.getElementById('w-fp').value = fp;
  document.getElementById('w-loc').value = `${alg} @ ${loc}`;
  showTab('governance');
  document.getElementById('w-reason').focus();
}

function renderFindingsTable() {
  const comps = (lastCbom && lastCbom.components) || [], q = searchQuery.trim().toLowerCase();
  const filtered = comps.filter(c => {
    const p = Object.fromEntries((c.properties || []).map(x => [x.name, x.value]));
    if (activePrioFilter !== 'ALL' && (p['pqc:hndl-priority'] || 'P2-MEDIUM') !== activePrioFilter) return false;
    if (q && !(c.name + ' ' + (p['pqc:location'] || '') + ' ' + (p['pqc:remediation'] || '')).toLowerCase().includes(q)) return false;
    return true;
  });
  const tbody = document.getElementById('cbom-tbody');
  if (!tbody) return;
  tbody.innerHTML = filtered.length ? filtered.map(c => {
    const p = Object.fromEntries((c.properties || []).map(x => [x.name, x.value]));
    const fp = p['pqc:fingerprint'] || '';
    const isVuln = (c.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel || 0) === 0;
    const waiveBtn = isVuln ? `<button class="btn btn-outline btn-sm" onclick="openWaiverFor('${esc(fp)}','${esc(c.name)}','${esc(p['pqc:location'])}')">Waive</button>` : '—';
    return `<tr>
      <td class="nowrap">${prioBadge(p['pqc:hndl-priority'] || 'P2-MEDIUM')}</td>
      <td class="nowrap"><code>${esc(c.name)}</code><div class="cell-muted">${esc(p['pqc:primitive'])}</div></td>
      <td class="nowrap"><code>${esc(p['pqc:location'])}</code></td>
      <td class="nowrap">${esc(p['pqc:mosca'])}</td>
      <td style="min-width:160px;color:var(--muted-foreground)">${esc(p['pqc:cnsa2-exclusive-by'])}</td>
      <td class="nowrap">${waiveBtn}</td>
    </tr>`;
  }).join('') : '<tr><td colspan="6" style="color:var(--muted-foreground);text-align:center;padding:24px">No matching cryptographic assets.</td></tr>';
}

function setPrioFilter(prio, btn) {
  activePrioFilter = prio;
  document.querySelectorAll('#prio-filters .btn').forEach(b => { b.classList.remove('btn-primary'); b.classList.add('btn-outline'); });
  btn.classList.remove('btn-outline'); btn.classList.add('btn-primary');
  renderFindingsTable();
}

function renderCbomDashboard(d) {
  lastCbom = d.cbom; lastSarif = d.sarif; lastLedger = d.ledger || null;
  activePrioFilter = 'ALL'; searchQuery = '';
  const s = d.summary;
  document.getElementById('cbom-result').innerHTML = `<div class="card">
    <div class="card-header">
      <div><h3 class="card-title">Readiness Overview</h3><p class="card-desc">${lastLedger ? `${lastLedger.files_scanned} of ${lastLedger.files_seen} files scanned (${lastLedger.coverage_pct}%)` : 'Analyzed CycloneDX CBOM'}</p></div>
      <span class="badge ${d.schema_valid ? 'badge-ok' : 'badge-err'}">CycloneDX 1.7 · ${d.schema_valid ? 'Schema Valid' : 'Schema Errors'}</span>
    </div>
    <div class="card-content">
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">Quantum Readiness</div><div class="kpi-val">${esc(s.compliant_pct)}%</div><div class="kpi-sub">${esc(s.safe)} of ${esc(s.total_assets)} compliant</div></div>
        <div class="kpi"><div class="kpi-label">Vulnerable Assets</div><div class="kpi-val">${esc(s.vulnerable)}</div><div class="kpi-sub">NIST PQ Level 0</div></div>
        <div class="kpi"><div class="kpi-label">Mosca At Risk Now</div><div class="kpi-val">${esc(s.mosca_at_risk_now)}</div><div class="kpi-sub">Data outlives CRQC horizon</div></div>
        <div class="kpi"><div class="kpi-label">Waived / Suppressed</div><div class="kpi-val">${esc(s.suppressed)}</div><div class="kpi-sub">Policy + GRC waivers</div></div>
      </div>
      <div class="table-toolbar">
        <div id="prio-filters" class="filter-pills">
          ${['ALL','P0-CRITICAL','P1-HIGH','P2-MEDIUM','P3-LOW','SAFE'].map(p => `<button class="btn ${p==='ALL'?'btn-primary':'btn-outline'} btn-sm" onclick="setPrioFilter('${p}', this)">${p}</button>`).join('')}
        </div>
        <input class="input" style="max-width:240px;height:30px;font-size:12px" type="text" placeholder="Filter algorithm or file…" oninput="searchQuery=this.value;renderFindingsTable()" />
      </div>
      <div class="table-wrap"><table><thead><tr><th>Priority</th><th>Algorithm</th><th>Location</th><th>Mosca</th><th>CNSA 2.0</th><th>Governance</th></tr></thead><tbody id="cbom-tbody"></tbody></table></div>
    </div></div>`;
  renderFindingsTable();
}

async function runScan() {
  const btn = document.getElementById('scan-btn'), err = document.getElementById('cbom-error');
  err.innerHTML = ''; btn.disabled = true; btn.textContent = 'Scanning…';
  try {
    const r = await fetch('/api/v1/scan', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ subpath: document.getElementById('scan-subpath').value }) });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error || 'Scan failed')}</div>`; return; }
    renderCbomDashboard(d);
  } catch (e) { err.innerHTML = `<div class="alert alert-err">${esc(e.message)}</div>`; }
  finally { btn.disabled = false; btn.textContent = 'Scan Mounted Repo'; }
}

async function analyzePastedCbom() {
  const err = document.getElementById('cbom-error'); err.innerHTML = '';
  try {
    const payload = JSON.parse(document.getElementById('cbom-paste').value);
    const r = await fetch('/api/v1/cbom/analyze?save=true', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload) });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error)}</div>`; return; }
    renderCbomDashboard(d);
  } catch (e) { err.innerHTML = `<div class="alert alert-err">${esc(e.message)}</div>`; }
}

function downloadJson(kind) {
  const data = kind === 'cbom' ? lastCbom : lastSarif;
  if (!data) return alert('Run a scan or analyze a CBOM first.');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'}));
  a.download = kind === 'cbom' ? 'cbom-cyclonedx-1.7.json' : 'pqc-findings.sarif';
  a.click();
}

// ------------------------------------------------------------------ VENDOR GRAPH
async function loadVendors(onlyRef) {
  vendorsOnlyRef = onlyRef;
  document.getElementById('v-filter-all').className = `btn ${onlyRef ? 'btn-outline' : 'btn-primary'} btn-sm`;
  document.getElementById('v-filter-ref').className = `btn ${onlyRef ? 'btn-primary' : 'btn-outline'} btn-sm`;
  const r = await fetch(`/api/v1/vendors?only_referenced=${onlyRef ? 'true' : 'false'}`);
  const d = await r.json();
  const tbody = document.getElementById('vendor-tbody');
  tbody.innerHTML = (d.vendors || []).length ? d.vendors.map(v => `<tr>
    <td><div style="font-weight:500">${esc(v.name)}</div><div class="cell-muted">${esc(v.roadmap_note)}</div></td>
    <td class="nowrap"><span class="badge">${esc(v.category)}</span></td>
    <td class="nowrap"><code>${esc(v.primary_host)}</code></td>
    <td class="nowrap">${(v.discovered_in_repos || []).length ? v.discovered_in_repos.map(x => `<code>${esc(x)}</code>`).join(' ') : '<span class="cell-muted">catalog</span>'}</td>
    <td class="nowrap">${gradeBadge(v.last_grade)} ${v.last_verdict ? `<div class="cell-muted">${esc(v.last_verdict)}</div>` : ''}</td>
    <td class="nowrap">${v.key_exchange ? `<code>${esc(v.key_exchange)}</code><div class="cell-muted">${esc(v.cipher || '')}</div>` : '<span class="cell-muted">—</span>'}</td>
    <td class="nowrap"><button class="btn btn-outline btn-sm" onclick="probeVendor('${esc(v.vendor_id)}', this)">Probe</button></td>
  </tr>`).join('') : '<tr><td colspan="7" style="text-align:center;color:var(--muted-foreground);padding:20px">No vendors matched this filter.</td></tr>';
}

async function probeVendor(vid, btn) {
  const err = document.getElementById('vendor-error'); err.innerHTML = '';
  btn.disabled = true; btn.textContent = 'Probing…';
  try {
    const r = await fetch(`/api/v1/vendors/${encodeURIComponent(vid)}/probe`, { method: 'POST' });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="alert alert-err" style="margin-bottom:12px">${esc(d.error)}</div>`; return; }
    loadVendors(vendorsOnlyRef);
  } finally { btn.disabled = false; btn.textContent = 'Probe'; }
}

async function addVendor() {
  const err = document.getElementById('vendor-error'); err.innerHTML = '';
  const r = await fetch('/api/v1/vendors', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      name: document.getElementById('v-name').value,
      primary_host: document.getElementById('v-host').value,
      category: document.getElementById('v-cat').value,
      roadmap_note: document.getElementById('v-note').value,
    }),
  });
  const d = await r.json();
  if (!r.ok) { err.innerHTML = `<div class="alert alert-err" style="margin-bottom:12px">${esc(d.error)}</div>`; return; }
  document.getElementById('v-name').value = ''; document.getElementById('v-host').value = ''; document.getElementById('v-note').value = '';
  loadVendors(vendorsOnlyRef);
}

// ------------------------------------------------------------------ GOVERNANCE (WAIVERS + ATTESTATIONS)
async function loadWaivers() {
  const d = await (await fetch('/api/v1/waivers')).json();
  const tbody = document.getElementById('waiver-tbody');
  tbody.innerHTML = (d.waivers || []).length ? d.waivers.map(w => `<tr>
    <td class="nowrap">${statusBadge(w.effective_status)}</td>
    <td class="nowrap"><code>${esc(w.fingerprint)}</code></td>
    <td><code>${esc(w.location || w.algorithm || '—')}</code></td>
    <td>${esc(w.reason)}</td>
    <td class="nowrap">${esc(w.owner || '—')}<div class="cell-muted">${esc(w.reviewer ? 'rev: ' + w.reviewer : '')}</div></td>
    <td class="nowrap">${esc(w.expires_at || 'none')}</td>
    <td class="nowrap"><div class="row-actions">
      ${w.effective_status !== 'approved' ? `<button class="btn btn-outline btn-sm" onclick="setWaiver('${esc(w.id)}','approved')">Approve</button>` : ''}
      ${w.effective_status === 'approved' || w.effective_status === 'pending' ? `<button class="btn btn-outline btn-sm" onclick="setWaiver('${esc(w.id)}','revoked')">Revoke</button>` : ''}
    </div></td>
  </tr>`).join('') : '<tr><td colspan="7" style="text-align:center;color:var(--muted-foreground);padding:20px">No waivers recorded.</td></tr>';
}

async function submitWaiver() {
  const msg = document.getElementById('waiver-msg');
  const locRaw = document.getElementById('w-loc').value;
  const r = await fetch('/api/v1/waivers', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      fingerprint: document.getElementById('w-fp').value,
      location: locRaw,
      reason: document.getElementById('w-reason').value,
      owner: document.getElementById('w-owner').value,
      expires_at: document.getElementById('w-exp').value,
      status: 'pending',
    }),
  });
  const d = await r.json();
  if (!r.ok) { msg.textContent = d.error; return; }
  msg.textContent = `Waiver ${d.waiver.id} created (pending review).`;
  document.getElementById('w-fp').value = ''; document.getElementById('w-reason').value = '';
  loadWaivers();
}

async function setWaiver(id, status) {
  await fetch(`/api/v1/waivers/${encodeURIComponent(id)}`, {
    method: 'PATCH', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ status, reviewer: 'security-review' }),
  });
  loadWaivers();
  loadActivity(activityActorFilter);
}

function renderMcpSnippet() {
  const el = document.getElementById('mcp-snippet');
  if (!el) return;
  const origin = window.location.origin;
  el.textContent = JSON.stringify({
    mcpServers: {
      "pqc-security-suite": {
        command: "python",
        args: ["-m", "src.mcp.pqc_mcp_server"],
        env: { PQC_CONTROL_PLANE_URL: origin, PQC_WEB_API_KEY: "" },
      },
    },
  }, null, 2);
}

async function copyMcpConfig() {
  const el = document.getElementById('mcp-snippet'), btn = document.getElementById('copy-mcp-btn');
  if (!el) return;
  try {
    await navigator.clipboard.writeText(el.textContent);
    btn.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = 'Copy MCP JSON'; }, 1500);
  } catch {}
}

function actorBadge(type, ch, name) {
  const cls = type === 'agent' ? 'badge-info' : type === 'sensor' ? 'badge-warn' : '';
  return `<span class="badge badge-mono ${cls}">${esc(type)} · ${esc(ch)}</span><div class="cell-muted">${esc(name)}</div>`;
}
function eventStatusBadge(st) {
  const cls = st === 'ok' ? 'badge-ok' : st === 'pending_approval' ? 'badge-warn' : 'badge-err';
  return `<span class="badge badge-mono ${cls}">${esc(st)}</span>`;
}

async function loadActivity(actorType) {
  activityActorFilter = actorType || '';
  document.getElementById('act-filter-all').className = `btn ${!activityActorFilter ? 'btn-primary' : 'btn-outline'} btn-sm`;
  document.getElementById('act-filter-agent').className = `btn ${activityActorFilter === 'agent' ? 'btn-primary' : 'btn-outline'} btn-sm`;
  document.getElementById('act-filter-human').className = `btn ${activityActorFilter === 'human' ? 'btn-primary' : 'btn-outline'} btn-sm`;
  try {
    const qs = activityActorFilter ? `?actor_type=${encodeURIComponent(activityActorFilter)}` : '';
    const d = await (await fetch('/api/v1/activity' + qs)).json();
    const s = d.summary || {total:0, agent:0, human:0, open_pending_waivers:0};
    document.getElementById('activity-summary').textContent = `${s.total} events · ${s.agent} agent · ${s.human} human · ${s.open_pending_waivers ?? s.pending_approval ?? 0} awaiting review`;
    const evts = d.events || [];
    document.getElementById('activity-tbody').innerHTML = evts.length ? evts.map(e => `<tr>
      <td class="nowrap">${actorBadge(e.actor_type, e.channel, e.actor_name)}</td>
      <td class="nowrap"><code>${esc(e.action)}</code></td>
      <td class="nowrap"><code>${esc(e.target || '—')}</code></td>
      <td class="nowrap">${eventStatusBadge(e.status)}</td>
      <td>${esc(e.summary)}</td>
      <td class="nowrap cell-muted">${esc(e.created_at.slice(0,19).replace('T',' '))}Z</td>
    </tr>`).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--muted-foreground);padding:20px">No activity recorded yet.</td></tr>';
  } catch {}
}

async function loadAttestations() {
  const d = await (await fetch('/api/v1/attestations')).json();
  const tbody = document.getElementById('att-tbody');
  tbody.innerHTML = (d.attestations || []).length ? d.attestations.map(a => `<tr>
    <td class="nowrap"><code>${esc(a.id)}</code></td>
    <td class="nowrap">${esc(a.period)}</td>
    <td>${esc(a.org_name)}</td>
    <td class="nowrap"><strong>${esc(a.overall_score)}%</strong></td>
    <td class="nowrap"><span class="badge badge-mono badge-ok">${esc(a.signature_alg)}</span></td>
    <td class="nowrap cell-muted">${esc(a.created_at.slice(0,19).replace('T',' '))}Z</td>
    <td class="nowrap"><button class="btn btn-outline btn-sm" onclick="verifyAtt('${esc(a.id)}')">Verify ML-DSA</button></td>
  </tr>`).join('') : '<tr><td colspan="7" style="text-align:center;color:var(--muted-foreground);padding:20px">No attestations issued yet. Issue one from the Compliance tab.</td></tr>';
}

async function verifyAtt(id) {
  const d = await (await fetch(`/api/v1/attestations/${encodeURIComponent(id)}/verify`)).json();
  document.getElementById('att-verify-out').innerHTML = `<div class="alert ${d.valid ? 'alert-ok' : 'alert-err'}" style="margin-top:0;margin-bottom:12px">
    ${d.valid ? `VALID ${esc(d.signature_alg)} signature on <code>${esc(d.attestation_id)}</code> (key SHA-256 <code>${esc(d.public_key_sha256.slice(0,16))}…</code>).` : 'INVALID: ' + esc((d.problems || []).join('; '))}
  </div>`;
}

async function runVerify() {
  const err = document.getElementById('verify-error'), out = document.getElementById('verify-result');
  const file = document.getElementById('verify-file').files[0];
  err.innerHTML = ''; out.innerHTML = '';
  if (!file) { err.innerHTML = '<div class="alert alert-err">Choose an audit-pack.zip file first.</div>'; return; }
  const fd = new FormData(); fd.append('pack', file);
  const pk = document.getElementById('verify-pubkey').value.trim(); if (pk) fd.append('pubkey', pk);
  const r = await fetch('/api/v1/verify', { method: 'POST', body: fd });
  const d = await r.json();
  if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error || 'Verification failed')}</div>`; return; }
  out.innerHTML = `<div class="alert ${d.valid ? 'alert-ok' : 'alert-err'}" style="margin-top:0;font-weight:600">
    ${d.valid ? `Valid ${esc(d.signature_alg)} signature (${esc(d.artifacts_checked)} artifacts verified).` : 'Failed: ' + esc((d.problems || []).join('; '))}
  </div>`;
}

// ------------------------------------------------------------------ STAGE 3: RUNTIME & ROLLOUT
function canaryVerdictBadge(v) {
  const cls = v === 'ROLLOUT_GO' ? 'badge-ok' : v === 'ROLLOUT_CAUTION' ? 'badge-warn' : 'badge-err';
  return `<span class="badge badge-mono ${cls}">${esc(v)}</span>`;
}
function flowStatusBadge(st) {
  const cls = st === 'PQC_HYBRID' ? 'badge-ok' : st === 'DEPRECATED_DRAFT' ? 'badge-warn' : st === 'TLS12_LEGACY' ? 'badge-err' : 'badge-high';
  return `<span class="badge badge-mono ${cls}">${esc(st)}</span>`;
}

function quickCanary(target) {
  document.getElementById('canary-target').value = target;
  runCanary();
}

async function runCanary() {
  const btn = document.getElementById('canary-btn'), err = document.getElementById('canary-error'), out = document.getElementById('canary-result');
  err.innerHTML = ''; out.innerHTML = ''; btn.disabled = true; btn.textContent = 'Running 6-profile matrix…';
  try {
    const r = await fetch('/api/v1/canary/run', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ target: document.getElementById('canary-target').value }),
    });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error || 'Canary failed')}</div>`; return; }
    const c = d.canary, lat = c.latency || {}, cs = c.certificate_sizing || {};
    const bannerCls = c.verdict === 'ROLLOUT_GO' ? 'alert-ok' : c.verdict === 'ROLLOUT_BLOCKED' ? 'alert-err' : '';
    const ovStr = lat.overhead_ms != null ? `${lat.overhead_ms >= 0 ? '+' : ''}${lat.overhead_ms} ms` : 'n/a';
    const warnHtml = (c.warnings || []).filter(w => w !== c.summary).map(w => `<div class="alert" style="margin-top:8px">${esc(w)}</div>`).join('');
    const rows = (c.profiles || []).map(p => {
      const st = p.timeout ? '<span class="badge badge-err">MTU Timeout</span>'
        : p.unsupported_locally ? '<span class="badge">Local N/A</span>'
        : p.connected ? (p.profile === 'deprecated_draft' ? '<span class="badge badge-warn">Accepted (Draft)</span>' : '<span class="badge badge-ok">OK</span>')
        : (p.profile === 'deprecated_draft' ? '<span class="badge badge-ok">Rejected</span>' : '<span class="badge badge-high">Unsupported</span>');
      return `<tr>
        <td><div style="font-weight:500">${esc(p.profile)}</div><div class="cell-muted">${esc(p.label)}</div></td>
        <td class="nowrap"><code>${esc(p.group_offered)}</code></td>
        <td class="nowrap"><code>${esc(p.negotiated_group)}</code></td>
        <td class="nowrap"><code>${esc(p.cipher)}</code></td>
        <td class="nowrap">${p.latency_ms != null ? esc(p.latency_ms) + ' ms' : '—'}</td>
        <td class="nowrap">${st}</td>
      </tr>`;
    }).join('');
    out.innerHTML = `
      <div class="alert ${bannerCls}" style="margin-top:0;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
        <div><strong>${esc(c.target)}</strong> — ${esc(c.summary)}</div>
        ${canaryVerdictBadge(c.verdict)}
      </div>
      ${warnHtml}
      <div class="kpi-grid" style="margin-top:14px">
        <div class="kpi"><div class="kpi-label">Rollout Decision</div><div class="kpi-val" style="font-size:18px;margin-top:8px">${esc(c.verdict)}</div><div class="kpi-sub">Legacy X25519 fallback: ${c.legacy_fallback_ok ? 'OK' : 'FAIL'}</div></div>
        <div class="kpi"><div class="kpi-label">Hybrid Overhead</div><div class="kpi-val">${esc(ovStr)}</div><div class="kpi-sub">Hybrid ${esc(lat.hybrid_ms ?? 'n/a')}ms vs X25519 ${esc(lat.classical_ms ?? 'n/a')}ms</div></div>
        <div class="kpi"><div class="kpi-label">Current Cert Chain</div><div class="kpi-val">${esc(cs.chain_der_bytes || 0)} B</div><div class="kpi-sub">${esc(cs.cert_count || 0)} certificates presented</div></div>
        <div class="kpi"><div class="kpi-label">Projected ML-DSA-65</div><div class="kpi-val">${esc(cs.ml_dsa_65_projected_bytes || 0)} B</div><div class="kpi-sub">Buffer risk: ${esc(cs.middlebox_size_risk || 'unknown')}</div></div>
      </div>
      <div class="table-wrap"><table><thead><tr><th>Profile</th><th>Offered</th><th>Negotiated</th><th>Cipher</th><th>Latency</th><th>Result</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    loadCanaryHistory();
  } catch (e) { err.innerHTML = `<div class="alert alert-err">${esc(e.message)}</div>`; }
  finally { btn.disabled = false; btn.textContent = 'Run Canary Matrix'; }
}

async function loadCanaryHistory() {
  try {
    const d = await (await fetch('/api/v1/canary')).json();
    const runs = d.runs || [];
    if (!runs.length) { document.getElementById('canary-history').innerHTML = ''; return; }
    document.getElementById('canary-history').innerHTML = `<div class="section-label">Recent Canary Runs (${runs.length})</div>
      <div class="table-wrap"><table><thead><tr><th>Target</th><th>Verdict</th><th>Hybrid ms</th><th>Overhead</th><th>ML-DSA-65 Est.</th><th>Ran At</th></tr></thead><tbody>`
      + runs.slice(0, 6).map(r => `<tr>
        <td class="nowrap"><code>${esc(r.target)}</code></td>
        <td class="nowrap">${canaryVerdictBadge(r.verdict)}</td>
        <td class="nowrap">${r.hybrid_ms != null ? esc(r.hybrid_ms) + ' ms' : '—'}</td>
        <td class="nowrap">${r.overhead_ms != null ? (r.overhead_ms >= 0 ? '+' : '') + esc(r.overhead_ms) + ' ms' : '—'}</td>
        <td class="nowrap">${esc(r.projected_mldsa_bytes)} B</td>
        <td class="nowrap cell-muted">${esc(r.ran_at.slice(0,19).replace('T',' '))}Z</td>
      </tr>`).join('') + '</tbody></table></div>';
  } catch {}
}

async function loadRuntimeFlows(onlyShadow) {
  flowsOnlyShadow = onlyShadow;
  document.getElementById('flow-filter-all').className = `btn ${onlyShadow ? 'btn-outline' : 'btn-primary'} btn-sm`;
  document.getElementById('flow-filter-shadow').className = `btn ${onlyShadow ? 'btn-primary' : 'btn-outline'} btn-sm`;
  try {
    const d = await (await fetch(`/api/v1/runtime/flows?only_shadow=${onlyShadow ? 'true' : 'false'}`)).json();
    const s = d.summary || {total:0, shadow:0, pqc_hybrid:0, classical_hndl:0, deprecated_draft:0, tls12_legacy:0};
    const vuln = (s.classical_hndl || 0) + (s.deprecated_draft || 0) + (s.tls12_legacy || 0);
    document.getElementById('flow-kpis').innerHTML = `
      <div class="kpi"><div class="kpi-label">Observed Flows</div><div class="kpi-val">${esc(s.total)}</div><div class="kpi-sub">Passive TLS handshakes</div></div>
      <div class="kpi"><div class="kpi-label">Shadow Crypto</div><div class="kpi-val">${esc(s.shadow)}</div><div class="kpi-sub">Unlisted in scanned repos</div></div>
      <div class="kpi"><div class="kpi-label">PQC Hybrid</div><div class="kpi-val">${esc(s.pqc_hybrid)}</div><div class="kpi-sub">FIPS 203 ML-KEM active</div></div>
      <div class="kpi"><div class="kpi-label">Quantum-Vulnerable</div><div class="kpi-val">${esc(vuln)}</div><div class="kpi-sub">${esc(s.deprecated_draft)} draft · ${esc(s.tls12_legacy)} TLS 1.2</div></div>`;
    const tbody = document.getElementById('flow-tbody');
    const flows = d.flows || [];
    tbody.innerHTML = flows.length ? flows.map(f => `<tr>
      <td class="nowrap"><code>${esc(f.src_workload)}</code></td>
      <td class="nowrap"><code>${esc(f.dst_host)}:${esc(f.dst_port)}</code></td>
      <td class="nowrap">${f.shadow ? '<span class="badge badge-err">Shadow</span>' : '<span class="badge badge-ok">Tracked</span>'}</td>
      <td class="nowrap"><code>${esc(f.tls_version)}</code> · <code>${esc(f.negotiated_group)}</code></td>
      <td class="nowrap"><code>${esc(f.cipher)}</code></td>
      <td class="nowrap">${flowStatusBadge(f.pqc_status)}</td>
    </tr>`).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--muted-foreground);padding:20px">No matching runtime flows.</td></tr>';
  } catch {}
}

async function ingestSampleFlows() {
  const btn = document.getElementById('flow-demo-btn');
  btn.disabled = true; btn.textContent = 'Ingesting…';
  try {
    await fetch('/api/v1/runtime/flows', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ flows: [
        { src_workload: 'checkout-api/pod-7f9b', dst_host: 'cloudflare.com', dst_port: 443, tls_version: 'TLSv1.3', negotiated_group: 'X25519MLKEM768', cipher: 'TLS_AES_256_GCM_SHA384' },
        { src_workload: 'billing-worker/pod-2c4a', dst_host: 'legacy-erp.partner-shadow.example', dst_port: 443, tls_version: 'TLSv1.2', negotiated_group: 'secp256r1', cipher: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' },
        { src_workload: 'ml-pipeline/pod-9d1e', dst_host: 'untracked-vector-db.internal.example', dst_port: 443, tls_version: 'TLSv1.3', negotiated_group: 'X25519Kyber768Draft00', cipher: 'TLS_AES_128_GCM_SHA256' },
        { src_workload: 'auth-proxy/pod-5a3c', dst_host: 'api.stripe.com', dst_port: 443, tls_version: 'TLSv1.3', negotiated_group: 'X25519', cipher: 'TLS_AES_256_GCM_SHA384' },
      ]}),
    });
    loadRuntimeFlows(flowsOnlyShadow);
  } finally { btn.disabled = false; btn.textContent = 'Ingest Sample K8s Telemetry'; }
}

async function loadAgility() {
  try {
    const d = await (await fetch('/api/v1/agility/policies')).json();
    const policies = d.policies || [];
    const tbody = document.getElementById('agility-tbody');
    tbody.innerHTML = policies.map(p => `<tr>
      <td><div style="font-weight:500"><code>${esc(p.name)}</code></div><div class="cell-muted">${esc(p.description)}</div></td>
      <td class="nowrap"><span class="badge badge-mono badge-ok">${esc(p.kem_alg)}</span></td>
      <td class="nowrap">${p.hybrid_mode ? '<span class="badge badge-info">Hybrid X25519</span>' : '<span class="badge">Pure PQC</span>'}</td>
      <td class="nowrap"><code>${esc(p.active_key_id)}</code><div class="cell-muted">v${esc(p.version)} · rot ${esc(p.rotation_days)}d</div></td>
      <td class="nowrap">${esc(p.key_count)} active/retained<div class="cell-muted">${p.keyring_encrypted ? '<span class="badge badge-ok" style="padding:1px 6px;font-size:10.5px">Vault AES-256-GCM</span>' : '<span class="badge" style="padding:1px 6px;font-size:10.5px">Set PQC_MASTER_KEY</span>'}</div></td>
      <td class="nowrap"><div class="row-actions">
        <button class="btn btn-outline btn-sm" onclick="rotatePolicy('${esc(p.name)}', null)">Rotate Key</button>
        ${p.kem_alg !== 'ML-KEM-1024' ? `<button class="btn btn-outline btn-sm" onclick="rotatePolicy('${esc(p.name)}', 'ML-KEM-1024')">Upgrade ML-KEM-1024</button>` : ''}
      </div></td>
    </tr>`).join('');
    const sel = document.getElementById('ag-policy');
    const prev = sel.value;
    sel.innerHTML = policies.map(p => `<option value="${esc(p.name)}">${esc(p.name)} (${esc(p.kem_alg)})</option>`).join('');
    if (prev && policies.some(p => p.name === prev)) sel.value = prev;

    const jobs = d.reencrypt_jobs || [];
    document.getElementById('ag-jobs-out').innerHTML = jobs.length ? `<div class="section-label">Zero-Downtime Re-Encryption Audit Log (${jobs.length})</div>
      <div class="table-wrap"><table><thead><tr><th>Job ID</th><th>Policy</th><th>Target Key / Alg</th><th>Upgraded</th><th>Already Current</th><th>Failed</th><th>Timestamp</th></tr></thead><tbody>`
      + jobs.slice(0, 6).map(j => `<tr>
        <td class="nowrap"><code>${esc(j.id)}</code></td>
        <td class="nowrap"><code>${esc(j.policy_name)}</code></td>
        <td class="nowrap"><code>${esc(j.target_key_id)}</code> <span class="badge badge-mono">${esc(j.target_alg)}</span></td>
        <td class="nowrap"><span class="badge badge-ok">${esc(j.upgraded)}</span></td>
        <td class="nowrap">${esc(j.already_current)}</td>
        <td class="nowrap">${esc(j.failed)}</td>
        <td class="nowrap cell-muted">${esc(j.created_at.slice(0,19).replace('T',' '))}Z</td>
      </tr>`).join('') + '</tbody></table></div>' : '';
  } catch {}
}

async function rotatePolicy(name, newKem) {
  const msg = document.getElementById('agility-msg');
  const body = newKem ? { kem_alg: newKem } : {};
  const r = await fetch(`/api/v1/agility/policies/${encodeURIComponent(name)}/rotate`, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body),
  });
  const d = await r.json();
  if (!r.ok) { msg.innerHTML = `<div class="alert alert-err" style="margin-bottom:12px">${esc(d.error)}</div>`; return; }
  msg.innerHTML = `<div class="alert alert-ok" style="margin-bottom:12px">Atomically rotated <code>${esc(d.policy.name)}</code> to <code>${esc(d.policy.active_key_id)}</code> (${esc(d.policy.kem_alg)}). Previous ${esc(d.policy.key_count - 1)} key(s) remain decryptable with zero downtime.</div>`;
  loadAgility();
  renderDemoEnvelopes();
}

async function demoEncrypt() {
  const policy = document.getElementById('ag-policy').value;
  const plaintext = document.getElementById('ag-plain').value;
  const r = await fetch('/api/v1/agility/encrypt', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ policy, plaintext }),
  });
  const d = await r.json();
  if (!r.ok) { document.getElementById('agility-msg').innerHTML = `<div class="alert alert-err" style="margin-bottom:12px">${esc(d.error)}</div>`; return; }
  demoEnvelopes.push({ policy, envelope: d.envelope, envelope_json: d.envelope_json });
  renderDemoEnvelopes();
}

async function demoRotateSelected() {
  const policy = document.getElementById('ag-policy').value;
  await rotatePolicy(policy, null);
}

async function demoReencryptBatch() {
  const policy = document.getElementById('ag-policy').value;
  const mine = demoEnvelopes.filter(x => x.policy === policy);
  if (!mine.length) {
    document.getElementById('agility-msg').innerHTML = '<div class="alert" style="margin-bottom:12px">Encrypt at least one record under this policy first.</div>';
    return;
  }
  const r = await fetch('/api/v1/agility/reencrypt-batch', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ policy, envelopes: mine.map(x => x.envelope_json) }),
  });
  const d = await r.json();
  if (!r.ok) { document.getElementById('agility-msg').innerHTML = `<div class="alert alert-err" style="margin-bottom:12px">${esc(d.error)}</div>`; return; }
  let i = 0;
  demoEnvelopes = demoEnvelopes.map(item => item.policy === policy ? { policy, envelope: d.envelopes[i], envelope_json: d.envelopes_json[i++] } : item);
  document.getElementById('agility-msg').innerHTML = `<div class="alert alert-ok" style="margin-bottom:12px">Batch re-encryption <code>${esc(d.job.id)}</code> complete: <strong>${esc(d.job.upgraded)}</strong> upgraded to <code>${esc(d.job.target_key_id)}</code>, ${esc(d.job.already_current)} already current, ${esc(d.job.failed)} failed.</div>`;
  loadAgility();
  renderDemoEnvelopes();
}

function renderDemoEnvelopes() {
  document.getElementById('ag-env-count').textContent = demoEnvelopes.length;
  const out = document.getElementById('ag-lab-out');
  if (!demoEnvelopes.length) { out.innerHTML = ''; return; }
  out.innerHTML = `<div class="table-wrap"><table><thead><tr><th>#</th><th>Policy</th><th>Key ID</th><th>Algorithm</th><th>Ciphertext Bytes</th></tr></thead><tbody>`
    + demoEnvelopes.map((x, idx) => `<tr>
      <td class="nowrap">${idx + 1}</td>
      <td class="nowrap"><code>${esc(x.policy)}</code></td>
      <td class="nowrap"><code>${esc(x.envelope.key_id)}</code></td>
      <td class="nowrap"><span class="badge badge-mono badge-ok">${esc(x.envelope.alg)}</span></td>
      <td class="nowrap">${esc(x.envelope_json.length)} B</td>
    </tr>`).join('') + '</tbody></table></div>';
}

// ------------------------------------------------------------------ STAGE 5: DRIFT ALERTS & WEBHOOKS
async function loadAlerts() {
  try {
    const d = await (await fetch('/api/v1/alerts?only_open=true')).json();
    const list = d.alerts || [];
    const blk = document.getElementById('alerts-block');
    if (!blk) return;
    if (!list.length) { blk.innerHTML = ''; return; }
    blk.innerHTML = `<div class="section-label" style="margin-top:0">Open Drift Alerts (${list.length})</div>
      <div class="table-wrap" style="margin-bottom:16px"><table><thead><tr><th>Severity</th><th>Category</th><th>Alert</th><th>Target</th><th>Action</th></tr></thead><tbody>`
      + list.slice(0, 8).map(a => {
        const cls = a.severity === 'critical' ? 'badge-err' : a.severity === 'high' ? 'badge-high' : 'badge-warn';
        return `<tr>
          <td class="nowrap"><span class="badge badge-mono ${cls}">${esc(a.severity)}</span></td>
          <td class="nowrap"><code>${esc(a.category)}</code></td>
          <td><div style="font-weight:500">${esc(a.title)}</div><div class="cell-muted">${esc(a.detail)}</div></td>
          <td class="nowrap"><code>${esc(a.target || '—')}</code></td>
          <td class="nowrap"><button class="btn btn-outline btn-sm" onclick="ackAlert('${esc(a.id)}')">Acknowledge</button></td>
        </tr>`;
      }).join('') + '</tbody></table></div>';
  } catch {}
}

async function runDriftCheck() {
  const btn = document.getElementById('drift-btn'), banner = document.getElementById('att-banner');
  btn.disabled = true; btn.textContent = 'Checking drift…';
  try {
    const r = await fetch('/api/v1/monitor/run', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ reprobe_endpoints: false }) });
    const d = await r.json();
    if (!r.ok) { banner.innerHTML = `<div class="alert alert-err" style="margin-bottom:14px">${esc(d.error)}</div>`; return; }
    banner.innerHTML = `<div class="alert alert-ok" style="margin-bottom:14px">Drift check complete: ${esc(d.signals_found)} signal(s) evaluated, <strong>${esc(d.new_alerts)}</strong> new alert(s), ${esc(d.webhooks_delivered)} webhook delivery(ies).</div>`;
    loadAlerts();
  } finally { btn.disabled = false; btn.textContent = 'Run Drift Check'; }
}

async function ackAlert(id) {
  await fetch(`/api/v1/alerts/${encodeURIComponent(id)}/ack`, { method: 'POST' });
  loadAlerts();
}

async function loadWebhooks() {
  try {
    const [wh, me] = await Promise.all([
      fetch('/api/v1/webhooks').then(r => r.json()),
      fetch('/api/v1/auth/whoami').then(r => r.json()),
    ]);
    const p = me.principal || {};
    const rbacEl = document.getElementById('rbac-badge');
    if (rbacEl) rbacEl.textContent = `Role: ${p.role || 'open'} · ${p.auth_mode || 'open'}`;
    const list = wh.webhooks || [];
    document.getElementById('wh-tbody').innerHTML = list.length ? list.map(w => `<tr>
      <td class="nowrap"><strong>${esc(w.name)}</strong></td>
      <td class="nowrap"><span class="badge badge-mono">${esc(w.format)}</span></td>
      <td><code>${esc(w.url)}</code></td>
      <td class="nowrap">${w.has_secret ? '<span class="badge badge-ok">HMAC-SHA256</span>' : '<span class="badge">unsigned</span>'}</td>
      <td class="nowrap"><button class="btn btn-outline btn-sm" onclick="deleteWebhook('${esc(w.id)}')">Remove</button></td>
    </tr>`).join('') : '<tr><td colspan="5" style="text-align:center;color:var(--muted-foreground);padding:18px">No alert webhooks configured.</td></tr>';
  } catch {}
}

async function addWebhook() {
  const msg = document.getElementById('wh-msg'); msg.textContent = '';
  const r = await fetch('/api/v1/webhooks', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      name: document.getElementById('wh-name').value,
      url: document.getElementById('wh-url').value,
      format: document.getElementById('wh-fmt').value,
      secret: document.getElementById('wh-secret').value,
    }),
  });
  const d = await r.json();
  if (!r.ok) { msg.textContent = d.error; return; }
  document.getElementById('wh-name').value = ''; document.getElementById('wh-url').value = ''; document.getElementById('wh-secret').value = '';
  msg.textContent = `Registered webhook ${d.webhook.name}.`;
  loadWebhooks();
}

async function deleteWebhook(id) {
  await fetch(`/api/v1/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
  loadWebhooks();
}

// ------------------------------------------------------------------ STAGE 6: 10x BREAKTHROUGHS
let lastPkiBundle = null;

async function loadRoadmapSim() {
  try {
    const crqc = document.getElementById('sim-crqc')?.value || 2035;
    const rate = document.getElementById('sim-rate')?.value || 1200;
    const team = document.getElementById('sim-team')?.value || 3;
    const d = await (await fetch(`/api/v1/roadmap/simulate?crqc_year=${crqc}&eng_day_rate=${rate}&team_size=${team}`)).json();
    document.getElementById('sim-kpis').innerHTML = `
      <div class="kpi"><div class="kpi-label">Mosca At Risk (${esc(d.assumptions.crqc_year)})</div><div class="kpi-val">${esc(d.mosca_at_risk_at_horizon)}</div><div class="kpi-sub">Active urgent assets</div></div>
      <div class="kpi"><div class="kpi-label">Estimated Effort</div><div class="kpi-val">${esc(d.total_eng_days)} d</div><div class="kpi-sub">${esc(d.estimated_sprints)} sprints (${esc(d.estimated_weeks)} wks)</div></div>
      <div class="kpi"><div class="kpi-label">Projected Budget</div><div class="kpi-val">$${Number(d.estimated_budget_usd).toLocaleString()}</div><div class="kpi-sub">@ $${esc(d.assumptions.eng_day_rate_usd)}/day · ${esc(d.assumptions.team_size)} engs</div></div>
      <div class="kpi"><div class="kpi-label">Current &rarr; Target</div><div class="kpi-val">${esc(d.current_compliance_pct)}% &rarr; 100%</div><div class="kpi-sub">3-wave rollout trajectory</div></div>`;
    document.getElementById('sim-waves').innerHTML = `<div class="table-wrap"><table><thead><tr><th>Wave</th><th>Window</th><th>Scope</th><th>Effort</th><th>Budget</th><th>Projected Score</th></tr></thead><tbody>`
      + (d.waves || []).map(w => `<tr>
        <td style="font-weight:500">${esc(w.name)}</td>
        <td class="nowrap">${esc(w.window)}</td>
        <td class="cell-muted" style="min-width:200px">${esc(w.scope)}</td>
        <td class="nowrap">${esc(w.eng_days)} d</td>
        <td class="nowrap">$${Number(w.budget_usd).toLocaleString()}</td>
        <td class="nowrap"><span class="badge badge-ok">${esc(w.projected_score_pct)}%</span></td>
      </tr>`).join('') + '</tbody></table></div>';
  } catch {}
}

async function runPkiLab() {
  const btn = document.getElementById('pki-btn'), err = document.getElementById('pki-error'), out = document.getElementById('pki-result');
  err.innerHTML = ''; out.innerHTML = ''; btn.disabled = true; btn.textContent = 'Generating ML-DSA Chain…';
  try {
    const r = await fetch('/api/v1/pki/stress-test', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        domain: document.getElementById('pki-domain').value,
        algorithm: document.getElementById('pki-alg').value,
        chain_depth: parseInt(document.getElementById('pki-depth').value, 10),
        run_live_handshake: true,
      }),
    });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error || 'PKI lab failed')}</div>`; return; }
    lastPkiBundle = d.bundle;
    const sz = d.sizing, hs = d.live_full_pqc_handshake;
    const rows = (d.compatibility_matrix || []).map(c => {
      const cls = c.status === 'READY' ? 'badge-ok' : c.status === 'HIGH_RISK' ? 'badge-err' : 'badge-warn';
      return `<tr><td style="font-weight:500">${esc(c.component)}</td><td class="nowrap"><span class="badge badge-mono ${cls}">${esc(c.status)}</span></td><td class="cell-muted">${esc(c.note)}</td></tr>`;
    }).join('');
    out.innerHTML = `
      <div class="alert ${hs.verified_chain ? 'alert-ok' : ''}" style="margin-top:0;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
        <div><strong>Live Full-PQC TLS 1.3 Handshake:</strong> ${hs.verified_chain ? `VERIFIED (${esc(hs.negotiated_group)} + ${esc(hs.peer_sig_type)} + ${esc(hs.cipher)} in ${esc(hs.handshake_ms)} ms)` : 'Generated chain (live handshake skipped/failed)'}</div>
        <button class="btn btn-outline btn-sm" onclick="downloadPkiPem()">Download Test PEM Chain</button>
      </div>
      <div class="kpi-grid" style="margin-top:14px">
        <div class="kpi"><div class="kpi-label">Presented Wire Chain</div><div class="kpi-val">${esc(sz.presented_wire_bytes)} B</div><div class="kpi-sub">Leaf ${esc(sz.leaf_der_bytes)}B + Int ${esc(sz.intermediate_der_bytes)}B</div></div>
        <div class="kpi"><div class="kpi-label">TCP / MTU Segments</div><div class="kpi-val">${esc(sz.mtu_1460_segments)} pkts</div><div class="kpi-sub">1460B MSS fragmentation</div></div>
        <div class="kpi"><div class="kpi-label">16KB Buffer Risk</div><div class="kpi-val" style="text-transform:uppercase">${esc(sz.buffer_risk)}</div><div class="kpi-sub">${sz.exceeds_16kb_tls_record ? 'Exceeds 16KB TLS record' : 'Fits within 16KB record'}</div></div>
        <div class="kpi"><div class="kpi-label">OpenSSL Chain Verify</div><div class="kpi-val">${d.chain_verified_openssl ? 'PASS' : 'FAIL'}</div><div class="kpi-sub">${esc(d.algorithm)} · depth ${esc(d.chain_depth)}</div></div>
      </div>
      <div class="table-wrap"><table><thead><tr><th>Infrastructure Component</th><th>Readiness</th><th>Engineering Guidance</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  } catch (e) { err.innerHTML = `<div class="alert alert-err">${esc(e.message)}</div>`; }
  finally { btn.disabled = false; btn.textContent = 'Run PKI Lab'; }
}

function downloadPkiPem() {
  if (!lastPkiBundle) return;
  const full = [lastPkiBundle.leaf_pem, lastPkiBundle.intermediate_pem, lastPkiBundle.root_pem].filter(Boolean).join('\\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([full], {type: 'application/x-pem-file'}));
  a.download = 'pqc-mldsa-test-chain.pem';
  a.click();
}

async function runArtifactScan() {
  const btn = document.getElementById('artifact-btn'), out = document.getElementById('artifact-out');
  const file = document.getElementById('artifact-file').files[0];
  if (!file) { out.innerHTML = '<div class="alert alert-err">Choose an artifact file first.</div>'; return; }
  btn.disabled = true; btn.textContent = 'Scanning…';
  try {
    const fd = new FormData(); fd.append('file', file);
    const r = await fetch('/api/v1/scan/artifact?save=true', { method: 'POST', body: fd });
    const d = await r.json();
    if (!r.ok) { out.innerHTML = `<div class="alert alert-err">${esc(d.error)}</div>`; return; }
    const rows = (d.findings || []).map(f => `<tr>
      <td class="nowrap"><code>${esc(f.algorithm)}</code></td>
      <td class="nowrap"><code>${esc(f.location)}</code></td>
      <td class="nowrap">${f.nist_quantum_level > 0 ? '<span class="badge badge-ok">Safe L'+esc(f.nist_quantum_level)+'</span>' : '<span class="badge badge-err">Level 0</span>'}</td>
      <td class="cell-muted">${esc(f.remediation_hint)}</td>
    </tr>`).join('') || '<tr><td colspan="4" class="cell-muted" style="text-align:center;padding:16px">No cryptographic symbols detected in artifact.</td></tr>';
    out.innerHTML = `<div class="alert alert-ok" style="margin-top:0;margin-bottom:10px">Scanned <code>${esc(d.artifact)}</code> (${esc(d.artifact_kind)}, ${esc(d.bytes_scanned)} B): <strong>${esc(d.vulnerable_count)}</strong> vulnerable, ${esc(d.safe_count)} safe.</div>
      <div class="table-wrap"><table><thead><tr><th>Algorithm</th><th>Location</th><th>NIST PQ</th><th>Remediation</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  } finally { btn.disabled = false; btn.textContent = 'Scan Artifact'; }
}

async function previewGithubPr() {
  const btn = document.getElementById('gh-pr-btn'), out = document.getElementById('gh-pr-out');
  btn.disabled = true; btn.textContent = 'Computing delta…';
  try {
    const r = await fetch('/api/v1/integrations/github/pr', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        repo: document.getElementById('gh-repo').value,
        base_branch: document.getElementById('gh-base').value,
        execute: false,
      }),
    });
    const d = await r.json();
    if (!r.ok) { out.innerHTML = `<div class="alert alert-err">${esc(d.error)}</div>`; return; }
    const p = d.plan, dl = p.compliance_delta;
    out.innerHTML = `<div class="alert alert-ok" style="margin-top:0"><strong>PR Preview (${esc(p.repo)} &larr; ${esc(p.head_branch)}):</strong> Compliance lifts from <strong>${esc(dl.overall_score_before_pct)}% &rarr; ${esc(dl.overall_score_after_pct)}%</strong> (+${esc(dl.score_delta_pct)}%).</div>
      <pre>${esc(p.body_markdown)}</pre>`;
  } finally { btn.disabled = false; btn.textContent = 'Preview PR Plan'; }
}

checkHealth();
loadCompliance();
</script>
</body>
</html>
"""
