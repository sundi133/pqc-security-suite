"""Self-contained shadcn/ui-inspired interactive dashboard for the PQC Control Plane (works air-gapped)."""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>PQC Security Suite — Post-Quantum Readiness</title>
<style>
  /* shadcn/ui Zinc design tokens (Light default + Dark mode toggle) */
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
    --secondary: #f4f4f5;
    --secondary-foreground: #18181b;
    --secondary-hover: #e4e4e7;
    --accent-hover: #f4f4f5;
    --shadow-sm: 0 1px 2px 0 rgba(9, 9, 11, 0.05);
    --radius: 8px;

    --ok-bg: #f0fdf4; --ok-fg: #15803d; --ok-bd: #bbf7d0;
    --info-bg: #f0f9ff; --info-fg: #0369a1; --info-bd: #bae6fd;
    --warn-bg: #fefce8; --warn-fg: #a16207; --warn-bd: #fef08a;
    --high-bg: #fff7ed; --high-fg: #c2410c; --high-bd: #fed7aa;
    --err-bg: #fef2f2; --err-fg: #b91c1c; --err-bd: #fecaca;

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
    --secondary: #27272a;
    --secondary-foreground: #fafafa;
    --secondary-hover: #3f3f46;
    --accent-hover: #18181b;
    --shadow-sm: 0 1px 2px 0 rgba(0, 0, 0, 0.4);

    --ok-bg: rgba(22, 163, 74, 0.14); --ok-fg: #4ade80; --ok-bd: rgba(34, 197, 94, 0.28);
    --info-bg: rgba(2, 132, 199, 0.16); --info-fg: #38bdf8; --info-bd: rgba(56, 189, 248, 0.28);
    --warn-bg: rgba(202, 138, 4, 0.16); --warn-fg: #facc15; --warn-bd: rgba(250, 204, 21, 0.28);
    --high-bg: rgba(234, 88, 12, 0.16); --high-fg: #fb923c; --high-bd: rgba(251, 146, 60, 0.3);
    --err-bg: rgba(220, 38, 38, 0.16); --err-fg: #f87171; --err-bd: rgba(248, 113, 113, 0.3);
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
    background: color-mix(in srgb, var(--background) 88%, transparent);
    backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
  }
  .topbar-inner {
    max-width: 1120px; margin: 0 auto; padding: 0 24px; height: 56px;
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
  .container { max-width: 1120px; margin: 0 auto; padding: 28px 24px 72px; }
  .page-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 16px; flex-wrap: wrap; margin-bottom: 22px; }
  .page-title { margin: 0; font-size: 24px; font-weight: 600; letter-spacing: -0.03em; line-height: 1.2; }
  .page-sub { margin: 4px 0 0; font-size: 14px; color: var(--muted-foreground); }

  /* shadcn Tabs */
  .tabs-list {
    display: inline-flex; align-items: center; padding: 4px; gap: 4px;
    background: var(--muted); border-radius: 9px; border: 1px solid var(--border);
  }
  .tab-trigger {
    appearance: none; border: none; background: transparent; color: var(--muted-foreground);
    padding: 6px 14px; border-radius: 6px; font-family: var(--sans); font-size: 13px; font-weight: 500;
    cursor: pointer; white-space: nowrap; transition: all 0.15s;
  }
  .tab-trigger:hover { color: var(--foreground); }
  .tab-trigger.active {
    background: var(--card); color: var(--foreground);
    box-shadow: var(--shadow-sm);
  }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  /* shadcn Card */
  .card {
    background: var(--card); color: var(--card-foreground);
    border: 1px solid var(--border); border-radius: 10px;
    box-shadow: var(--shadow-sm); margin-bottom: 18px;
  }
  .card-header { padding: 20px 24px 0; display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .card-title { margin: 0; font-size: 16px; font-weight: 600; letter-spacing: -0.02em; }
  .card-desc { margin: 4px 0 0; font-size: 13.5px; color: var(--muted-foreground); }
  .card-content { padding: 18px 24px 22px; }

  /* Form controls */
  .form-grid { display: grid; grid-template-columns: 1fr 240px auto; gap: 12px; align-items: end; }
  .field { display: flex; flex-direction: column; gap: 6px; min-width: 0; }
  .label { font-size: 12.5px; font-weight: 500; color: var(--foreground); }
  .input, .textarea, .select {
    width: 100%; height: 38px; padding: 0 12px;
    border-radius: var(--radius); border: 1px solid var(--input);
    background: var(--background); color: var(--foreground);
    font-family: var(--sans); font-size: 13.5px; outline: none;
    transition: border-color 0.15s, box-shadow 0.15s;
  }
  .input.mono, .textarea { font-family: var(--mono); font-size: 13px; }
  .textarea { height: auto; min-height: 92px; padding: 10px 12px; resize: vertical; }
  .input:focus, .textarea:focus, .select:focus {
    border-color: var(--ring);
    box-shadow: 0 0 0 2px color-mix(in srgb, var(--ring) 18%, transparent);
  }
  .input::placeholder, .textarea::placeholder { color: var(--muted-foreground); }

  /* Buttons */
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 7px;
    height: 38px; padding: 0 16px; border-radius: var(--radius);
    font-family: var(--sans); font-size: 13.5px; font-weight: 500;
    cursor: pointer; white-space: nowrap; transition: background 0.15s, border-color 0.15s;
  }
  .btn-primary {
    border: 1px solid var(--primary); background: var(--primary); color: var(--primary-foreground);
  }
  .btn-primary:hover { background: var(--primary-hover); }
  .btn-outline {
    border: 1px solid var(--border); background: var(--card); color: var(--foreground);
  }
  .btn-outline:hover { background: var(--accent-hover); }
  .btn-sm { height: 30px; padding: 0 10px; font-size: 12px; border-radius: 6px; }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }

  .quick-bar { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 12px; }
  .quick-label { font-size: 12px; color: var(--muted-foreground); margin-right: 2px; }

  /* Badges */
  .badge {
    display: inline-flex; align-items: center; gap: 5px;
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

  /* KPI Grid — always 4-up desktop, 2x2 tablet, 1-up mobile (no orphan row) */
  .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin: 18px 0; }
  .kpi {
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 16px 18px;
  }
  .kpi-label { font-size: 12px; font-weight: 500; color: var(--muted-foreground); }
  .kpi-val {
    margin-top: 6px; font-size: 22px; font-weight: 600; letter-spacing: -0.02em;
    color: var(--foreground); overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .kpi-val.mono { font-family: var(--mono); font-size: 15px; letter-spacing: 0; margin-top: 10px; }
  .kpi-sub { margin-top: 4px; font-size: 12px; color: var(--muted-foreground); }

  /* Grade + Alert */
  .grade-header { display: flex; align-items: flex-start; gap: 18px; }
  .grade-box {
    width: 64px; height: 64px; border-radius: 10px; flex-shrink: 0;
    display: flex; align-items: center; justify-content: center;
    font-size: 28px; font-weight: 700; font-family: var(--mono); border: 1px solid var(--border);
  }
  .grade-A { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }
  .grade-B { background: var(--info-bg); color: var(--info-fg); border-color: var(--info-bd); }
  .grade-C { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }
  .grade-D { background: var(--high-bg); color: var(--high-fg); border-color: var(--high-bd); }
  .grade-F { background: var(--err-bg); color: var(--err-fg); border-color: var(--err-bd); }

  .alert {
    margin-top: 14px; padding: 12px 14px; border-radius: var(--radius);
    border: 1px solid var(--border); background: var(--muted); font-size: 13px; color: var(--foreground);
  }
  .alert-err { background: var(--err-bg); border-color: var(--err-bd); color: var(--err-fg); }
  .alert-ok { background: var(--ok-bg); border-color: var(--ok-bd); color: var(--ok-fg); }

  /* shadcn DataTable */
  .table-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
  .filter-pills { display: flex; gap: 4px; flex-wrap: wrap; }
  .table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  thead { background: var(--muted); }
  th {
    text-align: left; padding: 10px 12px; font-size: 12px; font-weight: 500;
    color: var(--muted-foreground); border-bottom: 1px solid var(--border); white-space: nowrap;
  }
  td { padding: 11px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: color-mix(in srgb, var(--muted) 55%, transparent); }
  .nowrap { white-space: nowrap; }
  code {
    font-family: var(--mono); font-size: 12px;
    background: var(--muted); padding: 2px 5px; border-radius: 4px;
  }
  .cell-muted { font-size: 12px; color: var(--muted-foreground); margin-top: 2px; }
  pre {
    margin: 10px 0 0; background: var(--muted); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 14px; overflow: auto; max-height: 340px;
    font-family: var(--mono); font-size: 12px; color: var(--foreground);
  }

  /* Dropzone */
  .dropzone {
    border: 1px dashed var(--border); border-radius: 10px; padding: 22px;
    background: color-mix(in srgb, var(--muted) 45%, transparent);
    display: flex; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap;
  }

  .sep { height: 1px; background: var(--border); margin: 18px 0; }
  .section-label { font-size: 13px; font-weight: 600; margin: 18px 0 10px; letter-spacing: -0.01em; }
  .row-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }

  @media (max-width: 900px) {
    .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .form-grid { grid-template-columns: 1fr 1fr; }
    .form-grid .btn-primary { grid-column: 1 / -1; }
  }
  @media (max-width: 640px) {
    .container { padding: 20px 14px 56px; }
    .topbar-inner { padding: 0 14px; }
    .status-pill { display: none; }
    .form-grid { grid-template-columns: 1fr; }
    .kpi-grid { grid-template-columns: 1fr; }
    .card-header, .card-content { padding-left: 16px; padding-right: 16px; }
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
      <h1 class="page-title">Post-Quantum Readiness</h1>
      <p class="page-sub">Inspect live endpoints, explore CycloneDX 1.7 CBOMs, and verify ML-DSA signed audit packs.</p>
    </div>
    <div class="tabs-list" role="tablist">
      <button class="tab-trigger active" role="tab" onclick="showTab('probe', this)">Live Endpoint</button>
      <button class="tab-trigger" role="tab" onclick="showTab('cbom', this)">CBOM &amp; Readiness</button>
      <button class="tab-trigger" role="tab" onclick="showTab('verify', this)">Audit Verifier</button>
    </div>
  </div>

  <!-- TAB 1: LIVE ENDPOINT CHECKER -->
  <section id="tab-probe" class="tab-panel active">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Live Endpoint Checker</h2>
          <p class="card-desc">Handshake and public metadata only (TLS 1.3, STARTTLS, SSH KEX, OIDC/JWKS). No logins or payloads.</p>
        </div>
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
        <div class="quick-bar">
          <span class="quick-label">Try:</span>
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

  <!-- TAB 2: CBOM & READINESS -->
  <section id="tab-cbom" class="tab-panel">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">CycloneDX 1.7 CBOM &amp; HNDL Readiness</h2>
          <p class="card-desc">Scan an authorized mounted repository or inspect an existing CycloneDX CBOM JSON.</p>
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
        <details style="margin-top:14px">
          <summary style="cursor:pointer;font-size:12.5px;color:var(--muted-foreground);font-weight:500">Analyze a pasted CycloneDX JSON instead</summary>
          <div style="margin-top:10px;display:flex;flex-direction:column;gap:8px">
            <textarea id="cbom-paste" class="textarea" placeholder='{"bomFormat":"CycloneDX","specVersion":"1.7","components":[...]}'></textarea>
            <div><button class="btn btn-outline btn-sm" onclick="analyzePastedCbom()">Validate &amp; Visualize</button></div>
          </div>
        </details>
        <div id="cbom-error"></div>
      </div>
    </div>
    <div id="cbom-result"></div>
  </section>

  <!-- TAB 3: AUDIT PACK VERIFIER -->
  <section id="tab-verify" class="tab-panel">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">ML-DSA Audit Pack Verifier</h2>
          <p class="card-desc">Verify the FIPS 204 ML-DSA signature and every SHA-256 artifact hash inside an <code>audit-pack.zip</code>.</p>
        </div>
      </div>
      <div class="card-content">
        <div class="dropzone">
          <div>
            <div style="font-weight:500;font-size:13.5px">Select audit-pack.zip</div>
            <div style="font-size:12px;color:var(--muted-foreground);margin-top:2px">Maximum 25 MB · Zip-slip protected · Verified locally</div>
          </div>
          <input id="verify-file" type="file" accept=".zip" />
        </div>
        <div class="field" style="margin-top:14px">
          <label class="label" for="verify-pubkey">Pinned prover ML-DSA public key (optional hex)</label>
          <textarea id="verify-pubkey" class="textarea" style="min-height:68px" placeholder="Paste prover.key.pub hex to verify signer identity (leave blank to verify integrity only)"></textarea>
        </div>
        <div style="margin-top:14px">
          <button id="verify-btn" class="btn btn-primary" onclick="runVerify()">Verify Signature &amp; Hashes</button>
        </div>
        <div id="verify-error"></div>
      </div>
    </div>
    <div id="verify-result"></div>
  </section>
</main>

<script>
let lastCbom = null, lastSarif = null, lastLedger = null, activePrioFilter = 'ALL', searchQuery = '';

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function setTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('pqc-theme', theme);
  document.getElementById('theme-icon').innerHTML = theme === 'dark'
    ? '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>'
    : '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
}
function toggleTheme() {
  setTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
}
setTheme(localStorage.getItem('pqc-theme') || 'light');

function showTab(name, btn) {
  document.querySelectorAll('.tab-panel').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-trigger').forEach(el => el.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  if (btn) btn.classList.add('active');
  else document.querySelector(`.tab-trigger[onclick*="'${name}'"]`)?.classList.add('active');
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

function verdictBadge(v, letter) {
  const cls = letter.startsWith('A') ? 'badge-ok' : letter === 'B' ? 'badge-info' : letter === 'C' ? 'badge-warn' : letter === 'D' ? 'badge-high' : 'badge-err';
  return `<span class="badge badge-mono ${cls}">${esc(v)}</span>`;
}

async function checkHealth() {
  try {
    const r = await fetch('/api/v1/health');
    const d = await r.json();
    document.getElementById('health-dot').className = 'dot';
    document.getElementById('health-text').textContent = `liboqs ${d.liboqs_version || '?'} · OpenSSL ML-KEM ${d.openssl_mlkem ? 'OK' : 'N/A'}`;
  } catch (e) {
    document.getElementById('health-dot').className = 'dot offline';
    document.getElementById('health-text').textContent = 'API offline';
  }
}
checkHealth();

async function runProbe() {
  const btn = document.getElementById('probe-btn');
  const err = document.getElementById('probe-error');
  const out = document.getElementById('probe-result');
  err.innerHTML = ''; out.innerHTML = '';
  btn.disabled = true; btn.textContent = 'Probing…';
  try {
    const r = await fetch('/api/v1/probe', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        target: document.getElementById('probe-target').value,
        origin: document.getElementById('probe-origin').value,
      }),
    });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error || 'Probe failed')}</div>`; return; }
    const g = d.grade || {letter: 'F', summary: ''};
    const res = d.probe;
    const gCls = 'grade-' + (g.letter[0] || 'F');

    let chainHtml = '';
    if (res.certificate_chain && res.certificate_chain.length) {
      chainHtml = `<div class="section-label">Certificate Chain</div>
        <div class="table-wrap"><table>
          <thead><tr><th>Role</th><th>Subject</th><th>Key</th><th>Signature</th><th>Expires</th><th>Status</th></tr></thead>
          <tbody>` + res.certificate_chain.map(c => `<tr>
            <td class="nowrap">${esc(c.role)}</td>
            <td><code>${esc(c.subject)}</code></td>
            <td class="nowrap"><code>${esc(c.key_algorithm)}</code></td>
            <td class="nowrap"><code>${esc(c.signature_algorithm)}</code></td>
            <td class="nowrap">${esc(c.not_after)}${c.valid_past_2030 ? ' <span class="badge badge-warn">&gt;2030</span>' : ''}</td>
            <td class="nowrap">${c.quantum_vulnerable ? '<span class="badge badge-high">Classical</span>' : '<span class="badge badge-ok">PQC</span>'}</td>
          </tr>`).join('') + `</tbody></table></div>`;
    }

    const symLabel = res.symmetric_cnsa2_compliant === true ? 'Compliant' : res.symmetric_cnsa2_compliant === false ? 'Non-compliant' : 'n/a';
    const symSub = res.symmetric_cnsa2_compliant === true ? 'AES-256 + SHA-384/512' : res.symmetric_cnsa2_compliant === false ? '128-bit cipher (Grover)' : 'Not applicable';
    const pqList = (res.pq_groups_supported || res.pq_kex_offered || []).join(', ') || 'None';

    out.innerHTML = `
      <div class="card">
        <div class="card-content">
          <div class="grade-header">
            <div class="grade-box ${gCls}">${esc(g.letter)}</div>
            <div style="min-width:0;flex:1">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                <span style="font-size:17px;font-weight:600;letter-spacing:-0.02em">${esc(res.target)}</span>
                <span class="badge badge-mono">${esc(res.protocol)}</span>
                ${verdictBadge(res.verdict, g.letter)}
              </div>
              <div style="font-size:13.5px;color:var(--muted-foreground);margin-top:4px">${esc(g.summary)}</div>
            </div>
          </div>
          <div class="alert">${esc(res.remediation)}</div>
          <div class="kpi-grid">
            <div class="kpi"><div class="kpi-label">Key Exchange</div><div class="kpi-val mono" title="${esc(res.key_exchange || 'n/a')}">${esc(res.key_exchange || 'n/a')}</div><div class="kpi-sub">Negotiated group / KEX</div></div>
            <div class="kpi"><div class="kpi-label">Cipher Suite</div><div class="kpi-val mono" title="${esc(res.cipher || 'n/a')}">${esc(res.cipher || 'n/a')}</div><div class="kpi-sub">${esc(res.pqc_probe?.protocol || res.classical_probe?.protocol || res.protocol)}</div></div>
            <div class="kpi"><div class="kpi-label">CNSA 2.0 Symmetric</div><div class="kpi-val" style="font-size:18px;margin-top:8px">${symLabel}</div><div class="kpi-sub">${symSub}</div></div>
            <div class="kpi"><div class="kpi-label">PQ Groups Offered</div><div class="kpi-val mono" title="${esc(pqList)}">${esc(pqList)}</div><div class="kpi-sub">${res.pq_preferred === false ? 'Ranked after classical' : 'FIPS 203 ML-KEM'}</div></div>
          </div>
          ${chainHtml}
          <details style="margin-top:16px">
            <summary style="cursor:pointer;font-size:12.5px;color:var(--muted-foreground);font-weight:500">Raw JSON transcript &amp; CBOM findings</summary>
            <pre>${esc(JSON.stringify(d, null, 2))}</pre>
          </details>
        </div>
      </div>`;
  } catch (e) {
    err.innerHTML = `<div class="alert alert-err">${esc(e.message)}</div>`;
  } finally { btn.disabled = false; btn.textContent = 'Run Probe'; }
}

function renderFindingsTable() {
  const comps = (lastCbom && lastCbom.components) || [];
  const q = searchQuery.trim().toLowerCase();
  const filtered = comps.filter(c => {
    const p = Object.fromEntries((c.properties || []).map(x => [x.name, x.value]));
    const prio = p['pqc:hndl-priority'] || 'P2-MEDIUM';
    if (activePrioFilter !== 'ALL' && prio !== activePrioFilter) return false;
    if (q && !(c.name + ' ' + (p['pqc:location'] || '') + ' ' + (p['pqc:remediation'] || '')).toLowerCase().includes(q)) return false;
    return true;
  });
  const tbody = document.getElementById('cbom-tbody');
  if (!tbody) return;
  tbody.innerHTML = filtered.length ? filtered.map(c => {
    const p = Object.fromEntries((c.properties || []).map(x => [x.name, x.value]));
    const sup = p['pqc:suppressed'] === 'true' ? ' <span class="badge">suppressed</span>' : '';
    return `<tr>
      <td class="nowrap">${prioBadge(p['pqc:hndl-priority'] || 'P2-MEDIUM')}${sup}</td>
      <td class="nowrap"><code>${esc(c.name)}</code><div class="cell-muted">${esc(p['pqc:primitive'])}</div></td>
      <td class="nowrap"><code>${esc(p['pqc:location'])}</code></td>
      <td class="nowrap">${esc(p['pqc:mosca'])}</td>
      <td style="min-width:170px;color:var(--muted-foreground)">${esc(p['pqc:cnsa2-exclusive-by'])}</td>
      <td style="min-width:220px;color:var(--muted-foreground)">${esc(p['pqc:remediation'])}</td>
    </tr>`;
  }).join('') : '<tr><td colspan="6" style="color:var(--muted-foreground);text-align:center;padding:24px">No matching cryptographic assets.</td></tr>';
}

function setPrioFilter(prio, btn) {
  activePrioFilter = prio;
  document.querySelectorAll('#prio-filters .btn').forEach(b => b.classList.remove('btn-primary'));
  document.querySelectorAll('#prio-filters .btn').forEach(b => b.classList.add('btn-outline'));
  btn.classList.remove('btn-outline'); btn.classList.add('btn-primary');
  renderFindingsTable();
}

function renderCbomDashboard(d) {
  lastCbom = d.cbom; lastSarif = d.sarif; lastLedger = d.ledger || null;
  activePrioFilter = 'ALL'; searchQuery = '';
  const s = d.summary;

  let extrasHtml = '';
  const libs = (lastLedger && lastLedger.crypto_libraries) || [];
  const outbound = (lastLedger && lastLedger.outbound_endpoints) || {};
  const outKeys = Object.keys(outbound);
  if (libs.length || outKeys.length) {
    extrasHtml += '<div class="sep"></div>';
    if (libs.length) {
      extrasHtml += `<div class="section-label">Crypto Libraries (${libs.length})</div>
        <div class="table-wrap"><table><thead><tr><th>Package</th><th>Ecosystem</th><th>Category</th><th>Manifest</th><th>Imported By</th></tr></thead><tbody>`
        + libs.slice(0, 25).map(l => `<tr>
          <td class="nowrap"><code>${esc(l.name)}</code></td>
          <td class="nowrap">${esc(l.ecosystem)}</td>
          <td class="nowrap"><span class="badge ${l.category === 'pqc' ? 'badge-ok' : l.category === 'pqc-capable' ? 'badge-info' : 'badge-warn'}">${esc(l.category)}</span></td>
          <td class="nowrap"><code>${esc(l.manifest)}</code></td>
          <td class="nowrap">${(l.imported_by || []).length} file(s)${l.hidden_usage_lead ? ' <span class="badge badge-warn">hidden lead</span>' : ''}</td>
        </tr>`).join('') + '</tbody></table></div>';
    }
    if (outKeys.length) {
      extrasHtml += `<div class="section-label">Outbound Supply Chain (${outKeys.length} hosts)</div>
        <div class="table-wrap"><table><thead><tr><th>Host</th><th>Schemes</th><th>Referenced At</th><th>Action</th></tr></thead><tbody>`
        + outKeys.slice(0, 20).map(h => `<tr>
          <td class="nowrap"><code>${esc(h)}</code></td>
          <td class="nowrap">${esc((outbound[h].schemes || []).join(', '))}</td>
          <td class="nowrap"><code>${esc((outbound[h].locations || [])[0] || '')}</code></td>
          <td class="nowrap"><button class="btn btn-outline btn-sm" onclick="quickProbe('${esc(h)}')">Probe</button></td>
        </tr>`).join('') + '</tbody></table></div>';
    }
  }

  document.getElementById('cbom-result').innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Readiness Overview</h3>
          <p class="card-desc">${lastLedger ? `${lastLedger.files_scanned} of ${lastLedger.files_seen} files scanned (${lastLedger.coverage_pct}%)` : 'Analyzed CycloneDX CBOM'}</p>
        </div>
        <span class="badge ${d.schema_valid ? 'badge-ok' : 'badge-err'}">CycloneDX 1.7 · ${d.schema_valid ? 'Schema Valid' : 'Schema Errors'}</span>
      </div>
      <div class="card-content">
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">Quantum Readiness</div><div class="kpi-val">${esc(s.compliant_pct)}%</div><div class="kpi-sub">${esc(s.safe)} of ${esc(s.total_assets)} compliant</div></div>
          <div class="kpi"><div class="kpi-label">Vulnerable Assets</div><div class="kpi-val">${esc(s.vulnerable)}</div><div class="kpi-sub">NIST PQ Level 0</div></div>
          <div class="kpi"><div class="kpi-label">Mosca At Risk Now</div><div class="kpi-val">${esc(s.mosca_at_risk_now)}</div><div class="kpi-sub">Data outlives CRQC horizon</div></div>
          <div class="kpi"><div class="kpi-label">Audited Suppressions</div><div class="kpi-val">${esc(s.suppressed)}</div><div class="kpi-sub">Via .pqc.yaml waivers</div></div>
        </div>
        <div class="table-toolbar">
          <div id="prio-filters" class="filter-pills">
            ${['ALL','P0-CRITICAL','P1-HIGH','P2-MEDIUM','P3-LOW','SAFE'].map(p =>
              `<button class="btn ${p==='ALL'?'btn-primary':'btn-outline'} btn-sm" onclick="setPrioFilter('${p}', this)">${p}</button>`
            ).join('')}
          </div>
          <input class="input" style="max-width:260px;height:32px;font-size:12.5px" type="text" placeholder="Filter algorithm or file…" oninput="searchQuery=this.value;renderFindingsTable()" />
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Priority</th><th>Algorithm</th><th>Location</th><th>Mosca</th><th>CNSA 2.0</th><th>Remediation</th></tr></thead>
            <tbody id="cbom-tbody"></tbody>
          </table>
        </div>
        ${extrasHtml}
      </div>
    </div>`;
  renderFindingsTable();
}

async function runScan() {
  const btn = document.getElementById('scan-btn'), err = document.getElementById('cbom-error');
  err.innerHTML = ''; btn.disabled = true; btn.textContent = 'Scanning…';
  try {
    const r = await fetch('/api/v1/scan', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ subpath: document.getElementById('scan-subpath').value }),
    });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error || 'Scan failed')}</div>`; return; }
    renderCbomDashboard(d);
  } catch (e) { err.innerHTML = `<div class="alert alert-err">${esc(e.message)}</div>`; }
  finally { btn.disabled = false; btn.textContent = 'Scan Mounted Repo'; }
}

async function analyzePastedCbom() {
  const err = document.getElementById('cbom-error');
  err.innerHTML = '';
  try {
    const payload = JSON.parse(document.getElementById('cbom-paste').value);
    const r = await fetch('/api/v1/cbom/analyze', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload),
    });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error || 'Analysis failed')}</div>`; return; }
    renderCbomDashboard(d);
  } catch (e) { err.innerHTML = `<div class="alert alert-err">${esc(e.message)}</div>`; }
}

function downloadJson(kind) {
  const data = kind === 'cbom' ? lastCbom : lastSarif;
  if (!data) return alert('Run a scan or analyze a CBOM first.');
  const blob = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = kind === 'cbom' ? 'cbom-cyclonedx-1.7.json' : 'pqc-findings.sarif';
  a.click();
}

async function runVerify() {
  const err = document.getElementById('verify-error'), out = document.getElementById('verify-result');
  const file = document.getElementById('verify-file').files[0];
  err.innerHTML = ''; out.innerHTML = '';
  if (!file) { err.innerHTML = '<div class="alert alert-err">Choose an audit-pack.zip file first.</div>'; return; }
  const fd = new FormData();
  fd.append('pack', file);
  const pk = document.getElementById('verify-pubkey').value.trim();
  if (pk) fd.append('pubkey', pk);
  const r = await fetch('/api/v1/verify', { method: 'POST', body: fd });
  const d = await r.json();
  if (!r.ok) { err.innerHTML = `<div class="alert alert-err">${esc(d.error || 'Verification failed')}</div>`; return; }
  out.innerHTML = `<div class="card"><div class="card-content">
    <div class="alert ${d.valid ? 'alert-ok' : 'alert-err'}" style="margin-top:0;font-weight:600">
      ${d.valid ? 'Valid ML-DSA signature and artifact SHA-256 hashes.' : 'Verification failed: ' + esc((d.problems || []).join('; '))}
    </div>
    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Signature Algorithm</div><div class="kpi-val mono">${esc(d.signature_alg)}</div></div>
      <div class="kpi"><div class="kpi-label">Identity Pinned</div><div class="kpi-val" style="font-size:18px;margin-top:8px">${d.identity_pinned ? 'Yes' : 'No'}</div></div>
      <div class="kpi"><div class="kpi-label">Artifacts Verified</div><div class="kpi-val">${esc(d.artifacts_checked)}</div></div>
      <div class="kpi"><div class="kpi-label">Verdict</div><div class="kpi-val" style="font-size:18px;margin-top:8px">${d.valid ? 'PASS' : 'FAIL'}</div></div>
    </div>
    <details><summary style="cursor:pointer;font-size:12.5px;color:var(--muted-foreground);font-weight:500">Verification JSON</summary><pre>${esc(JSON.stringify(d, null, 2))}</pre></details>
  </div></div>`;
}
</script>
</body>
</html>
"""
