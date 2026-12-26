"""Self-contained shadcn/ui Zinc Sign In / Create Account / SSO Token page (100% air-gap ready)."""
from __future__ import annotations

import html


def render_login_html(*, first_run: bool, allow_signup: bool, default_tab: str = "signin",
                      multi_tenant: bool = False, invite_token: str = "") -> str:
    invite_token = (invite_token or "").strip()[:200]
    if invite_token:
        default_tab = "signup"
    invite_field = f'<input id="su-invite" type="hidden" value="{html.escape(invite_token, quote=True)}" />'
    invite_banner = (
        '<div class="notice">You were invited to join an organization — create your account with the invited email.</div>'
        if invite_token else ""
    )
    org_field = (
        '<div class="field"><label class="label" for="su-org">Organization name</label>'
        '<input id="su-org" class="input" type="text" placeholder="Acme Corp" autocomplete="organization" /></div>'
        if multi_tenant and not invite_token else '<input id="su-org" type="hidden" value="" />'
    )
    init_tab = "signup" if (default_tab == "signup" and allow_signup) or (first_run and allow_signup and default_tab != "signin") else "signin"
    first_banner = (
        '<div class="notice">First-time workspace setup — the first account created automatically becomes <strong>Admin</strong>.</div>'
        if first_run and allow_signup
        else ""
    )
    signup_tab_btn = (
        f'<button class="tab {"active" if init_tab=="signup" else ""}" onclick="pickTab(\'signup\', this)">Create Account</button>'
        if allow_signup
        else ""
    )
    signup_pane = (
        f"""<form id="pane-signup" class="pane {"active" if init_tab=="signup" else ""}" onsubmit="doSignup(event)">
          {first_banner}
          {invite_banner}
          {invite_field}
          <div class="field"><label class="label" for="su-name">Full name</label><input id="su-name" class="input" type="text" required placeholder="Jane Doe" autocomplete="name" /></div>
          <div class="field"><label class="label" for="su-email">Work email</label><input id="su-email" class="input" type="email" required placeholder="jane@company.com" autocomplete="email" /></div>
          {org_field}
          <div class="field"><label class="label" for="su-pass">Password (min 8 chars)</label><input id="su-pass" class="input" type="password" required minlength="8" placeholder="••••••••" autocomplete="new-password" /></div>
          <button id="su-btn" class="btn btn-primary" type="submit">{'Create Admin Account' if first_run else 'Create Account'}</button>
        </form>"""
        if allow_signup
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Sign In — PQC Security Suite</title>
<style>
  :root {{
    --bg:#fafafa; --fg:#09090b; --card:#ffffff; --muted:#f4f4f5; --muted-fg:#71717a;
    --border:#e4e4e7; --primary:#18181b; --primary-fg:#fafafa; --primary-hover:#27272a;
    --err-bg:#fef2f2; --err-fg:#b91c1c; --err-bd:#fecaca;
    --info-bg:#f0f9ff; --info-fg:#0369a1; --info-bd:#bae6fd;
  }}
  [data-theme="dark"] {{
    --bg:#09090b; --fg:#fafafa; --card:#0c0c0f; --muted:#18181b; --muted-fg:#a1a1aa;
    --border:#27272a; --primary:#fafafa; --primary-fg:#18181b; --primary-hover:#e4e4e7;
    --err-bg:rgba(220,38,38,0.16); --err-fg:#f87171; --err-bd:rgba(248,113,113,0.3);
    --info-bg:rgba(2,132,199,0.16); --info-fg:#38bdf8; --info-bd:rgba(56,189,248,0.28);
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; min-height:100vh; display:flex; flex-direction:column; align-items:center; justify-content:center;
    padding:24px 16px; background:var(--bg); color:var(--fg);
    font-family:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; font-size:14px;
  }}
  .brand {{ display:flex; align-items:center; gap:10px; font-weight:600; font-size:16px; letter-spacing:-0.02em; margin-bottom:20px; }}
  .brand-icon {{
    width:32px; height:32px; border-radius:8px; background:var(--primary); color:var(--primary-fg);
    display:inline-flex; align-items:center; justify-content:center;
  }}
  .card {{
    width:100%; max-width:410px; background:var(--card); border:1px solid var(--border);
    border-radius:12px; padding:24px; box-shadow:0 1px 3px rgba(0,0,0,0.06);
  }}
  h1 {{ margin:0; font-size:19px; font-weight:600; letter-spacing:-0.02em; }}
  .sub {{ margin:4px 0 18px; font-size:13px; color:var(--muted-fg); }}
  .tabs {{
    display:grid; grid-auto-flow:column; grid-auto-columns:1fr; gap:3px; padding:3px;
    background:var(--muted); border:1px solid var(--border); border-radius:8px; margin-bottom:18px;
  }}
  .tab {{
    border:none; background:transparent; color:var(--muted-fg); padding:6px 8px; border-radius:6px;
    font-family:inherit; font-size:12.5px; font-weight:500; cursor:pointer;
  }}
  .tab.active {{ background:var(--card); color:var(--fg); box-shadow:0 1px 2px rgba(0,0,0,0.06); }}
  .pane {{ display:none; flex-direction:column; gap:13px; }}
  .pane.active {{ display:flex; }}
  .field {{ display:flex; flex-direction:column; gap:5px; }}
  .label {{ font-size:12.5px; font-weight:500; }}
  .input {{
    width:100%; height:38px; padding:0 11px; border-radius:8px;
    border:1px solid var(--border); background:var(--card); color:var(--fg);
    font-family:inherit; font-size:13.5px; outline:none;
  }}
  .input.mono {{ font-family:ui-monospace,monospace; font-size:12.5px; }}
  .input:focus {{ border-color:var(--primary); }}
  .btn {{
    width:100%; height:38px; border-radius:8px; border:1px solid var(--primary);
    background:var(--primary); color:var(--primary-fg); font-family:inherit;
    font-size:13.5px; font-weight:500; cursor:pointer; margin-top:4px;
  }}
  .btn:hover {{ background:var(--primary-hover); }}
  .btn:disabled {{ opacity:0.55; cursor:not-allowed; }}
  .err {{
    margin-top:12px; padding:10px 12px; border-radius:8px; font-size:13px;
    background:var(--err-bg); color:var(--err-fg); border:1px solid var(--err-bd); display:none;
  }}
  .err.show {{ display:block; }}
  .notice {{
    padding:10px 12px; border-radius:8px; font-size:12.5px;
    background:var(--info-bg); color:var(--info-fg); border:1px solid var(--info-bd);
  }}
  .foot {{
    margin-top:18px; display:flex; align-items:center; justify-content:space-between; gap:12px;
    font-size:12.5px; color:var(--muted-fg); width:100%; max-width:410px;
  }}
  .foot a {{ color:var(--muted-fg); text-decoration:none; }}
  .foot a:hover {{ color:var(--fg); text-decoration:underline; }}
</style>
</head>
<body>
  <div class="brand">
    <span class="brand-icon" aria-hidden="true">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
    </span>
    <span>PQC Security Suite</span>
  </div>

  <div class="card">
    <h1>Welcome back</h1>
    <p class="sub">Sign in to the Post-Quantum Cryptography Control Plane.</p>

    <div class="tabs" role="tablist">
      <button class="tab {'active' if init_tab=='signin' else ''}" onclick="pickTab('signin', this)">Sign In</button>
      {signup_tab_btn}
      <button class="tab" onclick="pickTab('token', this)">API Key / SSO</button>
    </div>

    <form id="pane-signin" class="pane {'active' if init_tab=='signin' else ''}" onsubmit="doLogin(event)">
      {first_banner if init_tab=='signin' else ''}
      <div class="field"><label class="label" for="li-email">Work email</label><input id="li-email" class="input" type="email" required placeholder="jane@company.com" autocomplete="email" /></div>
      <div class="field"><label class="label" for="li-pass">Password</label><input id="li-pass" class="input" type="password" required placeholder="••••••••" autocomplete="current-password" /></div>
      <button id="li-btn" class="btn" type="submit">Sign In</button>
    </form>

    {signup_pane}

    <form id="pane-token" class="pane" onsubmit="doTokenLogin(event)">
      <div class="notice">Use an RBAC API Key (<code>PQC_RBAC_KEYS</code>), Admin Key (<code>PQC_WEB_API_KEY</code>), or OIDC JWT Bearer token.</div>
      <div class="field"><label class="label" for="tk-val">API Key or OIDC JWT</label><input id="tk-val" class="input mono" type="password" required placeholder="Paste token…" /></div>
      <button id="tk-btn" class="btn" type="submit">Sign In with Token</button>
    </form>

    <div id="auth-err" class="err"></div>
  </div>

  <div class="foot">
    <a href="/trust">Public Trust Center ↗</a>
    <a href="javascript:void(0)" onclick="toggleTheme()">Toggle Theme</a>
  </div>

<script>
function setTheme(t) {{ document.documentElement.setAttribute('data-theme', t); localStorage.setItem('pqc-theme', t); }}
function toggleTheme() {{ setTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'); }}
setTheme(localStorage.getItem('pqc-theme') || 'light');

function showErr(msg) {{
  const el = document.getElementById('auth-err');
  el.textContent = msg || '';
  el.classList.toggle('show', Boolean(msg));
}}

function pickTab(name, btn) {{
  showErr('');
  document.querySelectorAll('.pane').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  document.getElementById('pane-' + name)?.classList.add('active');
  if (btn) btn.classList.add('active');
}}

async function doLogin(e) {{
  e.preventDefault(); showErr('');
  const btn = document.getElementById('li-btn'); btn.disabled = true; btn.textContent = 'Signing in…';
  try {{
    const r = await fetch('/api/v1/auth/login', {{
      method: 'POST', headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{ email: document.getElementById('li-email').value, password: document.getElementById('li-pass').value }}),
    }});
    const d = await r.json();
    if (!r.ok) {{ showErr(d.error || 'Invalid credentials.'); return; }}
    window.location.href = '/';
  }} catch (err) {{ showErr(err.message); }}
  finally {{ btn.disabled = false; btn.textContent = 'Sign In'; }}
}}

async function doSignup(e) {{
  e.preventDefault(); showErr('');
  const btn = document.getElementById('su-btn'); btn.disabled = true; btn.textContent = 'Creating account…';
  try {{
    const r = await fetch('/api/v1/auth/signup', {{
      method: 'POST', headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{
        name: document.getElementById('su-name').value,
        email: document.getElementById('su-email').value,
        org_name: document.getElementById('su-org').value,
        invite_token: document.getElementById('su-invite').value,
        password: document.getElementById('su-pass').value,
      }}),
    }});
    const d = await r.json();
    if (!r.ok) {{ showErr(d.error || 'Could not create account.'); return; }}
    window.location.href = '/';
  }} catch (err) {{ showErr(err.message); }}
  finally {{ btn.disabled = false; btn.textContent = 'Create Account'; }}
}}

async function doTokenLogin(e) {{
  e.preventDefault(); showErr('');
  const btn = document.getElementById('tk-btn'); btn.disabled = true; btn.textContent = 'Verifying…';
  try {{
    const r = await fetch('/api/v1/auth/token-login', {{
      method: 'POST', headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{ token: document.getElementById('tk-val').value }}),
    }});
    const d = await r.json();
    if (!r.ok) {{ showErr(d.error || 'Invalid token.'); return; }}
    window.location.href = '/';
  }} catch (err) {{ showErr(err.message); }}
  finally {{ btn.disabled = false; btn.textContent = 'Sign In with Token'; }}
}}
</script>
</body>
</html>"""
