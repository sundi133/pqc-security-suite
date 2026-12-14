"""Self-contained interactive HTML/CSS/JS dashboard for the PQC Control Plane (works air-gapped)."""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>PQC Security Suite — Post-Quantum Readiness Control Plane</title>
<style>
  :root {
    --bg: #0b1020; --panel: #121a30; --panel2: #18233f; --border: #253358;
    --text: #e6ecf8; --muted: #93a4c8; --accent: #7c5cff; --accent2: #22d3ee;
    --green: #22c55e; --yellow: #eab308; --orange: #f97316; --red: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text); line-height: 1.5; }
  header {
    display: flex; align-items: center; justify-content: space-between; padding: 16px 28px;
    border-bottom: 1px solid var(--border); background: rgba(18,26,48,0.92); position: sticky; top: 0; z-index: 10;
  }
  .brand { display: flex; align-items: center; gap: 12px; font-weight: 700; font-size: 18px; letter-spacing: -0.01em; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; font-family: var(--mono); }
  .badge-purple { background: rgba(124,92,255,0.2); color: #c4b5fd; border: 1px solid rgba(124,92,255,0.4); }
  .badge-green { background: rgba(34,197,94,0.16); color: #86efac; border: 1px solid rgba(34,197,94,0.35); }
  .badge-yellow { background: rgba(234,179,8,0.16); color: #fde047; border: 1px solid rgba(234,179,8,0.35); }
  .badge-orange { background: rgba(249,115,22,0.18); color: #fdba74; border: 1px solid rgba(249,115,22,0.35); }
  .badge-red { background: rgba(239,68,68,0.18); color: #fca5a5; border: 1px solid rgba(239,68,68,0.35); }
  .tabs { display: flex; gap: 8px; }
  .tab {
    background: transparent; color: var(--muted); border: 1px solid transparent; padding: 8px 14px;
    border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 14px;
  }
  .tab.active { background: var(--panel2); color: var(--text); border-color: var(--border); }
  main { max-width: 1180px; margin: 28px auto; padding: 0 20px 64px; }
  .section { display: none; }
  .section.active { display: block; }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
    padding: 20px 24px; margin-bottom: 20px;
  }
  h2 { margin: 0 0 8px; font-size: 20px; }
  p.sub { margin: 0 0 18px; color: var(--muted); font-size: 14px; }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  input[type=text], textarea, select {
    background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 9px;
    padding: 10px 13px; font-size: 14px; font-family: var(--mono);
  }
  input[type=text] { flex: 1; min-width: 240px; }
  textarea { width: 100%; min-height: 110px; resize: vertical; }
  button.primary {
    background: linear-gradient(135deg, var(--accent), #5b3df5); color: #fff; border: none;
    padding: 10px 18px; border-radius: 9px; font-weight: 600; cursor: pointer; font-size: 14px;
  }
  button.secondary {
    background: var(--panel2); color: var(--text); border: 1px solid var(--border);
    padding: 9px 14px; border-radius: 9px; font-weight: 600; cursor: pointer; font-size: 13px;
  }
  button:disabled { opacity: 0.55; cursor: wait; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin: 16px 0; }
  .kpi { background: var(--panel2); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
  .kpi .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi .val { font-size: 26px; font-weight: 700; margin-top: 4px; font-family: var(--mono); }
  .grade {
    width: 78px; height: 78px; border-radius: 16px; display: flex; align-items: center; justify-content: center;
    font-size: 34px; font-weight: 800; font-family: var(--mono); flex-shrink: 0;
  }
  .grade-A { background: rgba(34,197,94,0.18); color: #4ade80; border: 2px solid #22c55e; }
  .grade-B { background: rgba(34,211,238,0.16); color: #67e8f9; border: 2px solid #22d3ee; }
  .grade-C { background: rgba(234,179,8,0.16); color: #facc15; border: 2px solid #eab308; }
  .grade-D { background: rgba(249,115,22,0.18); color: #fb923c; border: 2px solid #f97316; }
  .grade-F { background: rgba(239,68,68,0.2); color: #f87171; border: 2px solid #ef4444; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 12px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; }
  code { font-family: var(--mono); font-size: 12.5px; color: #c7d2fe; }
  pre {
    background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 14px;
    overflow: auto; max-height: 360px; font-size: 12px; font-family: var(--mono);
  }
  .err { color: #fca5a5; background: rgba(239,68,68,0.12); border: 1px solid rgba(239,68,68,0.35); padding: 10px 14px; border-radius: 9px; margin-top: 12px; font-size: 13px; }
  .muted { color: var(--muted); font-size: 13px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>PQC Security Suite</span>
    <span class="badge badge-purple">FIPS 203 / 204 / 205</span>
    <span id="health-pill" class="badge badge-green">checking...</span>
  </div>
  <nav class="tabs">
    <button class="tab active" onclick="showTab('probe')">Live Endpoint Checker</button>
    <button class="tab" onclick="showTab('cbom')">CBOM &amp; Readiness</button>
    <button class="tab" onclick="showTab('verify')">Audit Pack Verifier</button>
  </nav>
</header>

<main>
  <!-- TAB 1: LIVE ENDPOINT CHECKER -->
  <section id="tab-probe" class="section active">
    <div class="card">
      <h2>Live Post-Quantum Endpoint Readiness Check</h2>
      <p class="sub">
        Probe TLS 1.3 (<code>https://</code>), STARTTLS (<code>smtp://</code>, <code>postgres://</code>, <code>ldap://</code>),
        SSH (<code>ssh://</code>), or OIDC/JWKS (<code>oidc://</code>). Handshake &amp; public metadata only — no logins or payloads.
      </p>
      <div class="row">
        <input id="probe-target" type="text" placeholder="cloudflare.com  or  ssh://github.com  or  oidc://accounts.google.com" value="cloudflare.com" />
        <input id="probe-origin" type="text" style="max-width:260px" placeholder="Optional origin (ip:port) for ORIGIN_GAP" />
        <button id="probe-btn" class="primary" onclick="runProbe()">Run PQC Probe</button>
      </div>
      <div id="probe-error"></div>
    </div>
    <div id="probe-result"></div>
  </section>

  <!-- TAB 2: CBOM & READINESS EXPLORER -->
  <section id="tab-cbom" class="section">
    <div class="card">
      <h2>CycloneDX 1.7 CBOM &amp; HNDL Readiness Explorer</h2>
      <p class="sub">Scan a mounted repository (<code>PQC_WEB_SCAN_ROOT</code>) or analyze any existing CycloneDX CBOM JSON.</p>
      <div class="row" style="margin-bottom:14px">
        <input id="scan-subpath" type="text" placeholder="Optional subpath inside mounted scan root (leave blank for root)" />
        <button id="scan-btn" class="primary" onclick="runScan()">Scan Mounted Repo</button>
        <button class="secondary" onclick="downloadJson('cbom')">Download CBOM 1.7</button>
        <button class="secondary" onclick="downloadJson('sarif')">Download SARIF 2.1.0</button>
      </div>
      <details>
        <summary class="muted" style="cursor:pointer">Or paste an existing CBOM JSON to validate &amp; visualize</summary>
        <div style="margin-top:10px">
          <textarea id="cbom-paste" placeholder='{"bomFormat":"CycloneDX","specVersion":"1.7","components":[...]}'></textarea>
          <div style="margin-top:8px"><button class="secondary" onclick="analyzePastedCbom()">Analyze Pasted CBOM</button></div>
        </div>
      </details>
      <div id="cbom-error"></div>
    </div>
    <div id="cbom-result"></div>
  </section>

  <!-- TAB 3: AUDIT PACK VERIFIER -->
  <section id="tab-verify" class="section">
    <div class="card">
      <h2>ML-DSA Audit Pack Verifier</h2>
      <p class="sub">Cryptographically verify an <code>audit-pack.zip</code> ML-DSA signature and every SHA-256 artifact hash.</p>
      <div class="row" style="margin-bottom:12px">
        <input id="verify-file" type="file" accept=".zip" />
        <button id="verify-btn" class="primary" onclick="runVerify()">Verify Signature &amp; Hashes</button>
      </div>
      <textarea id="verify-pubkey" style="min-height:70px" placeholder="Optional pinned prover ML-DSA public key (hex) to verify signer identity"></textarea>
      <div id="verify-error"></div>
    </div>
    <div id="verify-result"></div>
  </section>
</main>

<script>
let lastCbom = null, lastSarif = null;

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function showTab(name) {
  document.querySelectorAll('.section').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  event.target.classList.add('active');
}
function prioBadge(p) {
  const cls = p === 'P0-CRITICAL' ? 'badge-red' : p === 'P1-HIGH' ? 'badge-orange' : p === 'P2-MEDIUM' ? 'badge-yellow' : p === 'SAFE' ? 'badge-green' : 'badge-purple';
  return `<span class="badge ${cls}">${esc(p)}</span>`;
}
async function checkHealth() {
  try {
    const r = await fetch('/api/v1/health');
    const d = await r.json();
    document.getElementById('health-pill').textContent = `liboqs ${d.liboqs_version || '?'} · OpenSSL ML-KEM ${d.openssl_mlkem ? 'OK' : 'N/A'}`;
  } catch (e) {
    document.getElementById('health-pill').textContent = 'API offline';
  }
}
checkHealth();

async function runProbe() {
  const btn = document.getElementById('probe-btn');
  const err = document.getElementById('probe-error');
  const out = document.getElementById('probe-result');
  err.innerHTML = ''; out.innerHTML = '';
  btn.disabled = true;
  try {
    const r = await fetch('/api/v1/probe', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ target: document.getElementById('probe-target').value, origin: document.getElementById('probe-origin').value })
    });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="err">${esc(d.error || 'Probe failed')}</div>`; return; }
    const g = d.grade || {letter: '?', summary: ''};
    const res = d.probe;
    const gCls = 'grade-' + (g.letter[0] || 'F');
    let chainHtml = '';
    if (res.certificate_chain && res.certificate_chain.length) {
      chainHtml = `<h3 style="margin:18px 0 6px;font-size:15px">Certificate Chain</h3>
        <table><thead><tr><th>Role</th><th>Subject</th><th>Key</th><th>Signature</th><th>Expires</th><th>Status</th></tr></thead><tbody>`
        + res.certificate_chain.map(c => `<tr><td>${esc(c.role)}</td><td><code>${esc(c.subject)}</code></td><td><code>${esc(c.key_algorithm)}</code></td><td><code>${esc(c.signature_algorithm)}</code></td><td>${esc(c.not_after)}${c.valid_past_2030 ? ' <span class="badge badge-yellow">&gt;2030</span>' : ''}</td><td>${c.quantum_vulnerable ? '<span class="badge badge-orange">Classical</span>' : '<span class="badge badge-green">PQC</span>'}</td></tr>`).join('')
        + `</tbody></table>`;
    }
    out.innerHTML = `
      <div class="card">
        <div class="row" style="gap:18px;align-items:flex-start">
          <div class="grade ${gCls}">${esc(g.letter)}</div>
          <div style="flex:1">
            <div style="font-size:18px;font-weight:700">${esc(res.target)} <span class="badge badge-purple">${esc(res.protocol)}</span> <span class="badge ${g.letter.startsWith('A') || g.letter === 'B' ? 'badge-green' : 'badge-red'}">${esc(res.verdict)}</span></div>
            <div class="muted" style="margin-top:4px">${esc(g.summary)}</div>
            <div style="margin-top:8px;font-size:13.5px">${esc(res.remediation)}</div>
          </div>
        </div>
        <div class="kpis">
          <div class="kpi"><div class="label">Key Exchange</div><div class="val" style="font-size:16px">${esc(res.key_exchange || 'n/a')}</div></div>
          <div class="kpi"><div class="label">Cipher Suite</div><div class="val" style="font-size:14px">${esc(res.cipher || 'n/a')}</div></div>
          <div class="kpi"><div class="label">CNSA 2.0 Symmetric</div><div class="val" style="font-size:18px">${res.symmetric_cnsa2_compliant === true ? 'Compliant' : res.symmetric_cnsa2_compliant === false ? 'Non-compliant' : 'n/a'}</div></div>
          <div class="kpi"><div class="label">PQ Groups / KEX</div><div class="val" style="font-size:14px">${esc((res.pq_groups_supported || res.pq_kex_offered || []).join(', ') || 'none')}</div></div>
        </div>
        ${chainHtml}
        <details style="margin-top:14px"><summary class="muted" style="cursor:pointer">Raw JSON transcript &amp; CBOM findings</summary><pre>${esc(JSON.stringify(d, null, 2))}</pre></details>
      </div>`;
  } catch (e) {
    err.innerHTML = `<div class="err">${esc(e.message)}</div>`;
  } finally { btn.disabled = false; }
}

function renderCbomDashboard(d) {
  lastCbom = d.cbom; lastSarif = d.sarif;
  const s = d.summary;
  const comps = (d.cbom && d.cbom.components) || [];
  const rows = comps.map(c => {
    const p = Object.fromEntries((c.properties || []).map(x => [x.name, x.value]));
    const sup = p['pqc:suppressed'] === 'true' ? ' <span class="badge badge-purple">suppressed</span>' : '';
    return `<tr>
      <td>${prioBadge(p['pqc:hndl-priority'] || 'P2-MEDIUM')}${sup}</td>
      <td><code>${esc(c.name)}</code><div class="muted">${esc(p['pqc:primitive'])}</div></td>
      <td><code>${esc(p['pqc:location'])}</code></td>
      <td>${esc(p['pqc:mosca'])}</td>
      <td class="muted">${esc(p['pqc:cnsa2-exclusive-by'])}</td>
      <td class="muted">${esc(p['pqc:remediation'])}</td>
    </tr>`;
  }).join('');
  document.getElementById('cbom-result').innerHTML = `
    <div class="card">
      <div class="row" style="justify-content:space-between">
        <h3 style="margin:0">Readiness Summary</h3>
        <span class="badge ${d.schema_valid ? 'badge-green' : 'badge-red'}">CycloneDX 1.7 Schema: ${d.schema_valid ? 'VALID' : 'INVALID'}</span>
      </div>
      <div class="kpis">
        <div class="kpi"><div class="label">Readiness</div><div class="val">${esc(s.compliant_pct)}%</div></div>
        <div class="kpi"><div class="label">Vulnerable Assets</div><div class="val">${esc(s.vulnerable)}</div></div>
        <div class="kpi"><div class="label">Mosca At Risk Now</div><div class="val">${esc(s.mosca_at_risk_now)}</div></div>
        <div class="kpi"><div class="label">Suppressed (Audited)</div><div class="val">${esc(s.suppressed)}</div></div>
      </div>
      <table>
        <thead><tr><th>Priority</th><th>Algorithm</th><th>Location</th><th>Mosca</th><th>CNSA 2.0</th><th>Remediation</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="6" class="muted">No cryptographic assets detected.</td></tr>'}</tbody>
      </table>
    </div>`;
}

async function runScan() {
  const btn = document.getElementById('scan-btn'), err = document.getElementById('cbom-error');
  err.innerHTML = ''; btn.disabled = true;
  try {
    const r = await fetch('/api/v1/scan', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ subpath: document.getElementById('scan-subpath').value })
    });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="err">${esc(d.error || 'Scan failed')}</div>`; return; }
    renderCbomDashboard(d);
  } catch (e) { err.innerHTML = `<div class="err">${esc(e.message)}</div>`; }
  finally { btn.disabled = false; }
}

async function analyzePastedCbom() {
  const err = document.getElementById('cbom-error');
  err.innerHTML = '';
  try {
    const payload = JSON.parse(document.getElementById('cbom-paste').value);
    const r = await fetch('/api/v1/cbom/analyze', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
    });
    const d = await r.json();
    if (!r.ok) { err.innerHTML = `<div class="err">${esc(d.error || 'Analysis failed')}</div>`; return; }
    renderCbomDashboard(d);
  } catch (e) { err.innerHTML = `<div class="err">${esc(e.message)}</div>`; }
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
  if (!file) { err.innerHTML = '<div class="err">Choose an audit-pack.zip file first.</div>'; return; }
  const fd = new FormData();
  fd.append('pack', file);
  const pk = document.getElementById('verify-pubkey').value.trim();
  if (pk) fd.append('pubkey', pk);
  const r = await fetch('/api/v1/verify', { method: 'POST', body: fd });
  const d = await r.json();
  if (!r.ok) { err.innerHTML = `<div class="err">${esc(d.error || 'Verification failed')}</div>`; return; }
  out.innerHTML = `<div class="card">
    <div style="font-size:18px;font-weight:700">${d.valid ? '<span class="badge badge-green">VALID SIGNATURE &amp; HASHES</span>' : '<span class="badge badge-red">VERIFICATION FAILED</span>'}</div>
    <pre style="margin-top:12px">${esc(JSON.stringify(d, null, 2))}</pre>
  </div>`;
}
</script>
</body>
</html>
"""
