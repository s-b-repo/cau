package pqicmp

// dashboardHTML is the full CAU Zero-Trust Post-Quantum Agent Management Board.
// It is purpose-built for managing distributed CAU endpoint agents across
// Linux, Windows, macOS, and Android (over LAN, Internet, or Cloudflare Tunnel)
// with True Zero-Trust Double 8-Digit TOTP verification for every serious command.
const dashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CAU Agent Management Board — Zero-Trust Post-Quantum Fleet Console</title>
<style>
  :root {
    --bg:#060a12; --sidebar:#0b1120; --panel:#0f172a; --panel2:#131d35;
    --border:#1e293b; --text:#e2e8f0; --muted:#94a3b8;
    --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --danger:#ef4444; --zt:#818cf8;
  }
  * { box-sizing:border-box; }
  html, body { height:100%; margin:0; background:var(--bg); color:var(--text); font-family:ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; font-size:13px; }
  .app { display:flex; min-height:100vh; }
  .sidebar { width:245px; flex-shrink:0; background:var(--sidebar); border-right:1px solid var(--border); display:flex; flex-direction:column; padding:18px 14px; }
  .brand { font-size:16px; font-weight:800; color:#f8fafc; letter-spacing:-.01em; display:flex; align-items:center; gap:8px; }
  .brand-dot { width:10px; height:10px; border-radius:999px; background:var(--ok); box-shadow:0 0 8px var(--ok); }
  .brand-sub { font-size:11px; color:var(--muted); margin-top:4px; line-height:1.4; }
  .nav { margin-top:20px; display:flex; flex-direction:column; gap:4px; }
  .nav button { background:transparent; border:1px solid transparent; color:#cbd5e1; text-align:left; padding:9px 11px; border-radius:8px; cursor:pointer; font-size:13px; font-weight:600; display:flex; justify-content:space-between; align-items:center; }
  .nav button:hover { background:#131d35; color:#fff; }
  .nav button.active { background:#172554; border-color:#1d4ed8; color:#93c5fd; }
  .nav .cnt { font-size:11px; background:#1e293b; color:#93c5fd; padding:1px 7px; border-radius:999px; }
  .sidebar-foot { margin-top:auto; padding-top:14px; border-top:1px solid var(--border); font-size:11px; color:var(--muted); line-height:1.5; }
  .main { flex:1; min-width:0; display:flex; flex-direction:column; }
  .topbar { background:var(--sidebar); border-bottom:1px solid var(--border); padding:12px 22px; display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }
  .badges { display:flex; gap:7px; flex-wrap:wrap; align-items:center; }
  .badge { font-size:11px; font-weight:600; padding:3px 9px; border-radius:999px; background:#1e293b; color:#bae6fd; border:1px solid #334155; }
  .badge.ok { background:#052e16; color:#86efac; border-color:#166534; }
  .badge.zt { background:#1e1b4b; color:#c7d2fe; border-color:#4338ca; }
  .badge.warn { background:#451a03; color:#fde68a; border-color:#b45309; }
  .content { padding:20px 24px; max-width:1460px; width:100%; }
  .view { display:none; }
  .view.active { display:block; }
  h1 { margin:0 0 4px 0; font-size:20px; color:#f8fafc; }
  h2 { margin:18px 0 10px 0; font-size:12px; color:#93c5fd; text-transform:uppercase; letter-spacing:.08em; }
  .muted { color:var(--muted); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin:14px 0 18px 0; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px; }
  .card .k { font-size:11px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); font-weight:600; }
  .card .v { font-size:22px; font-weight:700; margin-top:6px; color:var(--accent); }
  .card .v.ok { color:#4ade80; }
  .card .v.warn { color:#fbbf24; }
  .panel { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:15px; margin-bottom:14px; }
  .two-col { display:grid; grid-template-columns:repeat(auto-fit,minmax(400px,1fr)); gap:14px; }
  .row { display:flex; gap:8px; align-items:center; flex-wrap:wrap; margin-top:8px; }
  .toolbar { display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:12px; }
  input, select, textarea { background:#060a12; border:1px solid #334155; color:#f8fafc; border-radius:6px; padding:7px 10px; font-size:13px; }
  input:focus, select:focus { outline:none; border-color:var(--accent); }
  button.btn { background:#0284c7; border:none; color:#fff; border-radius:6px; padding:7px 13px; font-size:12px; font-weight:600; cursor:pointer; }
  button.btn:hover { background:#0369a1; }
  button.btn.danger { background:#b91c1c; }
  button.btn.danger:hover { background:#991b1b; }
  button.btn.warn { background:#b45309; }
  button.btn.ok { background:#15803d; }
  button.btn.sec { background:#1e293b; color:#e2e8f0; border:1px solid #334155; }
  button.btn.sm { padding:4px 8px; font-size:11px; }
  table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:10px; overflow:hidden; margin-bottom:14px; }
  th, td { text-align:left; padding:9px 11px; border-bottom:1px solid var(--border); font-size:12.5px; vertical-align:middle; }
  th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.05em; background:#0b1222; }
  tr:hover td { background:#131d35; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; background:#1e293b; color:#93c5fd; }
  .pill.ok { background:#052e16; color:#86efac; }
  .pill.warn { background:#451a03; color:#fdba74; }
  .pill.danger { background:#450a0a; color:#fca5a5; }
  .pill.zt { background:#1e1b4b; color:#c7d2fe; }
  pre, code { font-family:ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; color:#cbd5e1; margin:0; white-space:pre-wrap; word-break:break-word; }
  .codebox { background:#060a12; border:1px solid #1e293b; border-radius:8px; padding:12px; overflow:auto; max-height:280px; }
  .msg { font-size:12px; color:#fbbf24; margin-top:8px; min-height:16px; }
  .msg.ok { color:#4ade80; }
  .msg.err { color:#f87171; }
  .mass-bar { background:#172554; border:1px solid #1d4ed8; border-radius:10px; padding:10px 14px; margin-bottom:12px; display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; }
  .chan-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:10px; }
  .chan-bar-bg { height:7px; background:#1e293b; border-radius:999px; margin-top:6px; overflow:hidden; }
  .chan-bar-fg { height:100%; background:var(--accent); border-radius:999px; }
  .modal-bg { position:fixed; inset:0; background:rgba(2,6,23,.82); display:none; align-items:center; justify-content:center; z-index:50; padding:16px; }
  .modal-bg.open { display:flex; }
  .modal { background:var(--panel); border:1px solid #334155; border-radius:12px; max-width:560px; width:100%; padding:20px; box-shadow:0 20px 50px rgba(0,0,0,.6); }
  .modal h3 { margin:0 0 6px 0; font-size:16px; color:#f8fafc; }
  .field { display:flex; flex-direction:column; gap:4px; margin-top:10px; }
  .field label { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; font-weight:600; }
  .auth-banner { background:linear-gradient(90deg,#1e1b4b,#0f172a); border:1px solid #4338ca; border-radius:10px; padding:12px 15px; margin-bottom:16px; }
</style>
</head>
<body>
<div class="app">
  <aside class="sidebar">
    <div class="brand"><span class="brand-dot" id="live-dot"></span>CAU Fleet Console</div>
    <div class="brand-sub">Zero-Trust Post-Quantum Agent Management Board</div>
    <nav class="nav">
      <button class="active" data-view="fleet"><span>Managed Agents</span><span class="cnt" id="nav-agents">0</span></button>
      <button data-view="commands"><span>Response &amp; Quorum</span><span class="cnt" id="nav-cmds">0</span></button>
      <button data-view="alerts"><span>Agent Detections</span><span class="cnt" id="nav-alerts">0</span></button>
      <button data-view="enroll"><span>Enroll Agents</span><span class="cnt">4 OS</span></button>
      <button data-view="acl"><span>Zero-Trust ACL</span><span class="cnt" id="nav-users">0</span></button>
      <button data-view="network"><span>ICMP / CF Tunnel &amp; Audit</span><span class="cnt" id="nav-audit">0</span></button>
    </nav>
    <div class="sidebar-foot">
      <div><strong>Crypto:</strong> ML-KEM-1024 + X25519</div>
      <div><strong>FEC:</strong> QUIC 3+1 XOR (1-of-4)</div>
      <div><strong>Auth:</strong> Double 8-Digit TOTP</div>
      <div><strong>Policy:</strong> True Zero-Trust Deny</div>
      <div style="margin-top:8px;"><a href="/api/v1/pubkey" target="_blank" style="color:#38bdf8;text-decoration:none;">Download dashboard.pub &rarr;</a></div>
    </div>
  </aside>

  <div class="main">
    <div class="topbar">
      <div class="badges">
        <span class="badge ok" id="tb-crypto">ML-KEM-1024+X25519+AES-256-GCM</span>
        <span class="badge zt" id="tb-acl">ACL: Loading...</span>
        <span class="badge" id="tb-cf">Network: Direct</span>
        <span class="badge ok" id="tb-audit">Audit Chain: -</span>
      </div>
      <div class="row" style="margin:0;">
        <span id="session-pill" class="pill warn">Unauthenticated (Zero-Trust Deny)</span>
        <button class="btn sec sm" data-action="refresh">Refresh</button>
        <button class="btn sec sm" id="btn-logout" style="display:none;" data-action="logout">Sign Out</button>
      </div>
    </div>

    <div class="content">
      <div class="auth-banner" id="auth-box">
        <div style="font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:#c7d2fe;font-weight:700;">Zero-Trust Passwordless Operator Verification (Double 8-Digit TOTP &mdash; No Passwords)</div>
        <div class="row">
          <input id="u-user" placeholder="Operator Username (e.g. alice)">
          <input id="u-t1" placeholder="8-digit TOTP #1 (Device A)" maxlength="8" autocomplete="off">
          <input id="u-t2" placeholder="8-digit TOTP #2 (Device B)" maxlength="8" autocomplete="off">
          <button class="btn" data-action="open-session">Open Read Session</button>
          <span class="muted" style="font-size:11px;">Read sessions expire automatically &amp; are NEVER trusted for serious commands.</span>
        </div>
        <div id="auth-msg" class="msg"></div>
      </div>

      <!-- VIEW 1: MANAGED AGENTS FLEET -->
      <section id="view-fleet" class="view active">
        <h1>Managed Endpoint Fleet</h1>
        <div class="muted">Control CAU agents running on separate Linux, Windows, macOS, and Android hosts across LAN, Internet, or Cloudflare Tunnel.</div>

        <div class="grid">
          <div class="card"><div class="k">Registered Agents</div><div class="v" id="k-agents">0</div></div>
          <div class="card"><div class="k">Online (&lt;5m)</div><div class="v ok" id="k-online">0</div></div>
          <div class="card"><div class="k">Pending Quorum / Queue</div><div class="v warn" id="k-pending">0</div></div>
          <div class="card"><div class="k">Agent Detections</div><div class="v" id="k-alerts">0</div></div>
          <div class="card"><div class="k">Multi-Channel Shards</div><div class="v" id="k-shards">0</div></div>
          <div class="card"><div class="k">1-of-4 FEC Recoveries</div><div class="v ok" id="k-fec">0</div></div>
        </div>

        <div class="mass-bar">
          <div>
            <strong id="sel-count">0 agents selected</strong>
            <span class="muted"> &mdash; select agents below or target a group pattern (e.g. <code>workstations/*</code> or <code>*</code>)</span>
          </div>
          <div class="row" style="margin:0;">
            <button class="btn danger" data-action="cmd-selected" data-cmd="mass_quarantine">Mass Quarantine</button>
            <button class="btn ok" data-action="cmd-selected" data-cmd="mass_allow">Mass Allow</button>
            <button class="btn warn" data-action="cmd-selected" data-cmd="isolate">Isolate Selected</button>
            <button class="btn sec" data-action="cmd-selected" data-cmd="quarantine">Single Quarantine</button>
          </div>
        </div>

        <div class="toolbar">
          <div class="row" style="margin:0;">
            <input id="f-agent-q" placeholder="Filter by agent ID, hostname, OS, group, IP..." style="min-width:280px;">
            <select id="f-agent-os">
              <option value="">All OS</option>
              <option value="linux">Linux</option>
              <option value="windows">Windows</option>
              <option value="darwin">macOS</option>
              <option value="android">Android</option>
            </select>
          </div>
          <button class="btn sec sm" data-action="toggle-all-agents">Toggle Select All</button>
        </div>

        <table>
          <thead>
            <tr>
              <th style="width:28px;"><input type="checkbox" id="chk-all"></th>
              <th>Agent ID / Hostname</th>
              <th>Platform</th>
              <th>Group</th>
              <th>Carrier / Last IP</th>
              <th>Status / Heartbeat</th>
              <th>Agent Controls (Double-TOTP)</th>
            </tr>
          </thead>
          <tbody id="tb-agents"><tr><td colspan="7" class="muted">Authenticate above to inspect and manage enrolled agents.</td></tr></tbody>
        </table>
      </section>

      <!-- VIEW 2: SERIOUS COMMANDS & DUAL-CONTROL QUORUM -->
      <section id="view-commands" class="view">
        <h1>Response Actions &amp; Dual-Control Quorum Queue</h1>
        <div class="muted">Every serious action (<code>mass_quarantine</code>, <code>mass_allow</code>, <code>quarantine</code>, <code>allow</code>, <code>isolate</code>, <code>kill</code>) requires fresh Double 8-Digit TOTP bound to its exact SHA-256 digest.</div>

        <div class="toolbar" style="margin-top:14px;">
          <div class="row" style="margin:0;">
            <button class="btn danger" data-action="cmd-open" data-cmd="mass_quarantine" data-targets="*">+ New Mass Quarantine</button>
            <button class="btn ok" data-action="cmd-open" data-cmd="mass_allow" data-targets="*">+ New Mass Allow</button>
            <button class="btn warn" data-action="cmd-open" data-cmd="isolate" data-targets="">+ Isolate Agent</button>
            <button class="btn sec" data-action="cmd-open" data-cmd="kill" data-targets="">+ Kill Process</button>
          </div>
        </div>

        <div class="panel">
          <div class="k" style="color:#93c5fd;font-weight:700;font-size:11px;text-transform:uppercase;">Dual-Control Quorum Approval (Second Distinct Admin)</div>
          <div class="row">
            <input id="q-cmdid" placeholder="Pending Command ID (cmd-...)" style="min-width:220px;">
            <input id="q-user" placeholder="Admin #2 Username">
            <input id="q-t1" placeholder="Admin #2 8-digit TOTP #1" maxlength="8" autocomplete="off">
            <input id="q-t2" placeholder="Admin #2 8-digit TOTP #2" maxlength="8" autocomplete="off">
            <button class="btn danger" data-action="approve-cmd">Approve Quorum</button>
          </div>
          <div id="quorum-msg" class="msg"></div>
        </div>

        <table>
          <thead>
            <tr><th>Command ID</th><th>Action</th><th>Target Scope</th><th>Artifact / Reason</th><th>Approvers</th><th>Status &amp; Agent Receipts</th></tr>
          </thead>
          <tbody id="tb-commands"><tr><td colspan="6" class="muted">No commands dispatched yet.</td></tr></tbody>
        </table>
      </section>

      <!-- VIEW 3: AGENT DETECTIONS -->
      <section id="view-alerts" class="view">
        <h1>Incoming Agent Detections</h1>
        <div class="muted">Quantum-encrypted detections delivered from managed agents over 4-channel QUIC-FEC ICMP or Cloudflare Tunnel. Pivot directly to agent or fleet remediation.</div>

        <div class="toolbar" style="margin-top:14px;">
          <div class="row" style="margin:0;">
            <input id="f-alert-q" placeholder="Search rule, host, hash, source IP..." style="min-width:260px;">
            <select id="f-alert-fec">
              <option value="">All Deliveries</option>
              <option value="fec">1-of-4 FEC Recovered Only</option>
            </select>
          </div>
        </div>

        <table>
          <thead>
            <tr><th>ID</th><th>Time (UTC)</th><th>Source / Carrier</th><th>FEC</th><th>Detection Payload</th><th>Quick Remediate</th></tr>
          </thead>
          <tbody id="tb-alerts"><tr><td colspan="6" class="muted">No agent detections received yet.</td></tr></tbody>
        </table>
      </section>

      <!-- VIEW 4: ENROLL REMOTE AGENTS -->
      <section id="view-enroll" class="view">
        <h1>Enroll Remote Agents (Separate Devices &amp; Servers)</h1>
        <div class="muted">Deploy CAU agents onto Linux, Windows, macOS, or Android endpoints over LAN, public Internet, or Cloudflare Tunnel using this board's pinned hybrid post-quantum public key.</div>

        <div class="panel" style="margin-top:14px;">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <div><strong>Pinned Hybrid PQ Public Key SHA-256:</strong> <code id="e-pubhash">-</code></div>
            <a href="/api/v1/pubkey" target="_blank" class="btn sm" style="text-decoration:none;display:inline-block;">Download dashboard.pub</a>
          </div>
        </div>

        <div class="two-col">
          <div class="panel">
            <h2 style="margin-top:0;">Linux (Automated systemd Agent)</h2>
            <div class="codebox"><pre id="e-linux">Authenticate to load live onboarding command...</pre></div>
          </div>
          <div class="panel">
            <h2 style="margin-top:0;">Windows (PowerShell Automated Service)</h2>
            <div class="codebox"><pre id="e-windows">Authenticate to load live onboarding command...</pre></div>
          </div>
          <div class="panel">
            <h2 style="margin-top:0;">macOS (Apple Silicon / Intel)</h2>
            <div class="codebox"><pre id="e-macos">Authenticate to load live onboarding command...</pre></div>
          </div>
          <div class="panel">
            <h2 style="margin-top:0;">Android (ARM64 / Termux)</h2>
            <div class="codebox"><pre id="e-android">Authenticate to load live onboarding command...</pre></div>
          </div>
        </div>
      </section>

      <!-- VIEW 5: ZERO-TRUST ACL & OPERATORS -->
      <section id="view-acl" class="view">
        <h1>Zero-Trust Access Control List (RBAC &amp; Agent Scoping)</h1>
        <div class="muted">Default-deny policy. Every operator uses two independent 8-digit TOTP seeds (no passwords) and is strictly scoped to explicit agent groups and source CIDRs.</div>

        <div class="two-col" style="margin-top:14px;">
          <div class="panel">
            <h2 style="margin-top:0;">Enroll New Passwordless Operator (Requires Admin Double-TOTP)</h2>
            <div class="row">
              <input id="nu-name" placeholder="New Username">
              <select id="nu-role">
                <option value="responder">responder (scoped single-host response)</option>
                <option value="admin">admin (full fleet &amp; mass commands)</option>
                <option value="auditor">auditor (read + audit log)</option>
                <option value="viewer">viewer (read-only)</option>
              </select>
            </div>
            <div class="row">
              <input id="nu-agents" placeholder="Allowed Agents (e.g. workstations/* or *)" style="flex:1;">
              <input id="nu-cidrs" placeholder="Allowed Source CIDRs (optional)" style="flex:1;">
            </div>
            <div class="row">
              <input id="nu-admin" placeholder="Authorizing Admin Username">
              <input id="nu-t1" placeholder="Admin TOTP #1" maxlength="8" autocomplete="off">
              <input id="nu-t2" placeholder="Admin TOTP #2" maxlength="8" autocomplete="off">
              <button class="btn" data-action="enroll-user">Enroll Operator</button>
            </div>
            <div id="nu-msg" class="msg"></div>
            <div id="nu-uris" class="codebox" style="display:none;margin-top:8px;"></div>
          </div>

          <div class="panel">
            <h2 style="margin-top:0;">Revoke Operator Immediately (Requires Admin Double-TOTP)</h2>
            <div class="muted">Disables the operator in <code>acl.json</code> and terminates all active sessions immediately.</div>
            <div class="row">
              <input id="ru-target" placeholder="Username to Revoke">
              <input id="ru-admin" placeholder="Authorizing Admin Username">
            </div>
            <div class="row">
              <input id="ru-t1" placeholder="Admin TOTP #1" maxlength="8" autocomplete="off">
              <input id="ru-t2" placeholder="Admin TOTP #2" maxlength="8" autocomplete="off">
              <button class="btn danger" data-action="revoke-user">Revoke Operator</button>
            </div>
            <div id="ru-msg" class="msg"></div>
          </div>
        </div>

        <table>
          <thead><tr><th>Username</th><th>Role</th><th>Allowed Agent Scopes</th><th>Allowed CIDRs</th><th>Status</th><th>Permissions</th></tr></thead>
          <tbody id="tb-users"><tr><td colspan="6" class="muted">Requires admin Double-TOTP read session.</td></tr></tbody>
        </table>
      </section>

      <!-- VIEW 6: TRANSPORT, CLOUDFLARE TUNNEL & IMMUTABLE AUDIT -->
      <section id="view-network" class="view">
        <h1>Multi-Channel QUIC-FEC Transport, Cloudflare Tunnel &amp; Audit Trail</h1>

        <div class="panel">
          <h2 style="margin-top:0;">Multi-Channel ICMP / HTTPS-FEC Channel Load (4-Packet 3+1 XOR)</h2>
          <div id="chan-grid" class="chan-grid"><div class="muted">Waiting for multi-channel shards...</div></div>
        </div>

        <div class="panel">
          <h2 style="margin-top:0;">Cloudflare Tunnel Configuration (<code>cloudflared-cau.yml</code>)</h2>
          <div class="codebox"><pre id="cf-yml">Authenticate to view live Cloudflare Tunnel ingress YAML...</pre></div>
        </div>

        <h2>Hash-Chained Tamper-Evident Audit Trail</h2>
        <table>
          <thead><tr><th>Seq</th><th>Time (UTC)</th><th>Actor</th><th>Client IP</th><th>Action</th><th>Decision</th><th>Details / Chain Hash</th></tr></thead>
          <tbody id="tb-audit"><tr><td colspan="7" class="muted">Requires auditor or admin Double-TOTP read session.</td></tr></tbody>
        </table>
      </section>
    </div>
  </div>
</div>

<!-- SERIOUS COMMAND ZERO-TRUST MODAL -->
<div class="modal-bg" id="cmd-modal">
  <div class="modal">
    <h3 id="m-title">Authorize Serious Agent Command</h3>
    <div class="muted">True Zero-Trust: active sessions are ignored. Fresh Double 8-Digit TOTP (Device A + Device B) is bound to this exact command's SHA-256 digest. Failing either code burns the challenge.</div>
    <div class="field">
      <label>Action</label>
      <select id="m-action">
        <option value="mass_quarantine">mass_quarantine (Fleet-Wide Quarantine)</option>
        <option value="mass_allow">mass_allow (Fleet-Wide Allowlist)</option>
        <option value="quarantine">quarantine (Single Agent Quarantine)</option>
        <option value="allow">allow (Single Agent Allowlist)</option>
        <option value="isolate">isolate (Network Isolate Agent)</option>
        <option value="kill">kill (Terminate Process on Agent)</option>
      </select>
    </div>
    <div class="field">
      <label>Target Agent IDs or Group Patterns (comma-separated, e.g. workstations/* or *)</label>
      <input id="m-targets" placeholder="workstations/* or agent-id-1, agent-id-2">
    </div>
    <div class="field">
      <label>Artifact (File Path, SHA-256 Hash, PID, or Rule)</label>
      <input id="m-artifact" placeholder="sha256:... or /path/to/file">
    </div>
    <div class="field">
      <label>Audit Reason / Incident Ticket</label>
      <input id="m-reason" placeholder="IR-2026-042">
    </div>
    <div class="row" style="margin-top:12px;">
      <input id="m-user" placeholder="Operator Username" style="flex:1;">
      <input id="m-t1" placeholder="8-digit TOTP #1" maxlength="8" autocomplete="off" style="width:140px;">
      <input id="m-t2" placeholder="8-digit TOTP #2" maxlength="8" autocomplete="off" style="width:140px;">
    </div>
    <div id="m-msg" class="msg"></div>
    <div class="row" style="justify-content:flex-end;margin-top:14px;">
      <button class="btn sec" data-action="close-modal" data-modal="cmd-modal">Cancel</button>
      <button class="btn danger" data-action="submit-cmd">Verify Double-TOTP &amp; Dispatch</button>
    </div>
  </div>
</div>

<!-- AGENT ADMIN MODAL (REGROUP / REVOKE) -->
<div class="modal-bg" id="agent-modal">
  <div class="modal">
    <h3 id="am-title">Manage Agent</h3>
    <div class="muted" id="am-desc">Requires Admin Double 8-Digit TOTP verification.</div>
    <input type="hidden" id="am-mode">
    <div class="field"><label>Agent ID</label><input id="am-id" readonly></div>
    <div class="field"><label id="am-val-lbl">New Group / Reason</label><input id="am-val"></div>
    <div class="row" style="margin-top:12px;">
      <input id="am-user" placeholder="Admin Username" style="flex:1;">
      <input id="am-t1" placeholder="8-digit TOTP #1" maxlength="8" autocomplete="off" style="width:140px;">
      <input id="am-t2" placeholder="8-digit TOTP #2" maxlength="8" autocomplete="off" style="width:140px;">
    </div>
    <div id="am-msg" class="msg"></div>
    <div class="row" style="justify-content:flex-end;margin-top:14px;">
      <button class="btn sec" data-action="close-modal" data-modal="agent-modal">Cancel</button>
      <button class="btn danger" data-action="submit-agent-admin">Verify Double-TOTP &amp; Apply</button>
    </div>
  </div>
</div>

<script src="/dashboard.js"></script>
</body>
</html>
`

const dashboardJS = `
let sessionToken = '';
let sessionUser = '';
let cachedAgents = [];
let cachedAlerts = [];
let selectedSet = new Set();

function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function hdrs(){return sessionToken?{'Authorization':'Bearer '+sessionToken}:{};}
function showView(id, btn){
  document.querySelectorAll('.view').forEach(v=>v.classList.remove('active'));
  document.getElementById('view-'+id).classList.add('active');
  document.querySelectorAll('.nav button').forEach(b=>b.classList.remove('active'));
  if(btn) btn.classList.add('active');
}
function closeModal(id){document.getElementById(id).classList.remove('open');}
function selectedTargets(){return Array.from(selectedSet);}
function updateSelCount(){document.getElementById('sel-count').textContent=selectedSet.size+' agent(s) selected';}
function toggleAgent(id, checked){if(checked) selectedSet.add(id); else selectedSet.delete(id); updateSelCount();}
function toggleAllAgents(force){
  const boxes=document.querySelectorAll('.ag-chk');
  const setTo=(typeof force==='boolean')?force:(selectedSet.size<boxes.length);
  selectedSet.clear();
  boxes.forEach(b=>{b.checked=setTo; if(setTo) selectedSet.add(b.value);});
  document.getElementById('chk-all').checked=setTo;
  updateSelCount();
}

function openCommandModal(action, targets, artifact){
  document.getElementById('m-action').value=action||'mass_quarantine';
  document.getElementById('m-targets').value=(targets&&targets.length)?targets.join(', '):'';
  document.getElementById('m-artifact').value=artifact||'';
  document.getElementById('m-user').value=sessionUser||'';
  document.getElementById('m-t1').value='';
  document.getElementById('m-t2').value='';
  document.getElementById('m-msg').textContent='';
  document.getElementById('cmd-modal').classList.add('open');
}

function openAgentAdmin(mode, agentID, currentGroup){
  document.getElementById('am-mode').value=mode;
  document.getElementById('am-id').value=agentID;
  document.getElementById('am-user').value=sessionUser||'';
  document.getElementById('am-t1').value='';
  document.getElementById('am-t2').value='';
  document.getElementById('am-msg').textContent='';
  if(mode==='group'){
    document.getElementById('am-title').textContent='Reassign Agent Group';
    document.getElementById('am-val-lbl').textContent='New Agent Group';
    document.getElementById('am-val').value=currentGroup||'';
  } else {
    document.getElementById('am-title').textContent='Revoke & Decommission Agent';
    document.getElementById('am-val-lbl').textContent='Revocation Reason';
    document.getElementById('am-val').value='decommissioned';
  }
  document.getElementById('agent-modal').classList.add('open');
}

async function openSession(){
  const u=document.getElementById('u-user').value.trim();
  const t1=document.getElementById('u-t1').value.trim();
  const t2=document.getElementById('u-t2').value.trim();
  const msg=document.getElementById('auth-msg');
  msg.className='msg';
  try{
    const cr=await fetch('/api/v1/auth/challenge',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,action:'session:read'})});
    const ch=await cr.json();
    if(!cr.ok){msg.className='msg err';msg.textContent='Challenge failed: '+(ch.error||cr.status);return;}
    const sr=await fetch('/api/v1/auth/session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge_id:ch.challenge_id,username:u,totp1:t1,totp2:t2})});
    const s=await sr.json();
    document.getElementById('u-t1').value='';
    document.getElementById('u-t2').value='';
    if(!sr.ok){msg.className='msg err';msg.textContent='Denied (challenge burned — restart required): '+(s.error||sr.status);return;}
    sessionToken=s.token;
    sessionUser=s.username;
    document.getElementById('session-pill').className='pill ok';
    document.getElementById('session-pill').textContent=s.username+' ('+s.role+') — read session';
    document.getElementById('btn-logout').style.display='inline-block';
    msg.className='msg ok';
    msg.textContent='Zero-trust read session verified for '+s.username+' ('+s.role+'). Expires '+s.expires_at;
    refreshAll();
  }catch(e){msg.className='msg err';msg.textContent='Network error: '+e;}
}

async function logoutSession(){
  try{await fetch('/api/v1/auth/logout',{method:'POST',headers:hdrs()});}catch(e){}
  sessionToken=''; sessionUser='';
  document.getElementById('session-pill').className='pill warn';
  document.getElementById('session-pill').textContent='Unauthenticated (Zero-Trust Deny)';
  document.getElementById('btn-logout').style.display='none';
  document.getElementById('auth-msg').textContent='Signed out.';
}

async function submitCommandModal(){
  const u=document.getElementById('m-user').value.trim();
  const t1=document.getElementById('m-t1').value.trim();
  const t2=document.getElementById('m-t2').value.trim();
  const action=document.getElementById('m-action').value;
  const targets=document.getElementById('m-targets').value.split(',').map(x=>x.trim()).filter(Boolean);
  const artifact=document.getElementById('m-artifact').value.trim();
  const reason=document.getElementById('m-reason').value.trim();
  const msg=document.getElementById('m-msg');
  msg.className='msg';
  try{
    const cr=await fetch('/api/v1/auth/challenge',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,action:action,targets:targets,artifact:artifact,reason:reason})});
    const ch=await cr.json();
    if(!cr.ok){msg.className='msg err';msg.textContent='Challenge failed: '+(ch.error||cr.status);return;}
    const rr=await fetch('/api/v1/commands',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge_id:ch.challenge_id,username:u,totp1:t1,totp2:t2,action:action,targets:targets,artifact:artifact,reason:reason})});
    const res=await rr.json();
    document.getElementById('m-t1').value='';
    document.getElementById('m-t2').value='';
    if(!rr.ok){msg.className='msg err';msg.textContent='DENIED (challenge burned — fresh codes required): '+(res.error||rr.status);return;}
    msg.className='msg ok';
    msg.textContent='Dispatched '+res.command_id+' -> '+res.status;
    refreshAll();
    setTimeout(()=>closeModal('cmd-modal'),900);
  }catch(e){msg.className='msg err';msg.textContent='Error: '+e;}
}

async function submitAgentAdmin(){
  const mode=document.getElementById('am-mode').value;
  const id=document.getElementById('am-id').value.trim();
  const val=document.getElementById('am-val').value.trim();
  const u=document.getElementById('am-user').value.trim();
  const t1=document.getElementById('am-t1').value.trim();
  const t2=document.getElementById('am-t2').value.trim();
  const msg=document.getElementById('am-msg');
  const artifact=(mode==='group')?val:'revoke-agent';
  const reason=(mode==='group')?'agent:set-group':(val||'agent:revoke');
  const endpoint=(mode==='group')?'/api/v1/agents/group':'/api/v1/agents/revoke';
  try{
    const cr=await fetch('/api/v1/auth/challenge',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,action:'acl:manage',targets:[id],artifact:artifact,reason:reason})});
    const ch=await cr.json();
    if(!cr.ok){msg.className='msg err';msg.textContent=ch.error||cr.status;return;}
    const payload=(mode==='group')?{challenge_id:ch.challenge_id,username:u,totp1:t1,totp2:t2,agent_id:id,group:val}:{challenge_id:ch.challenge_id,username:u,totp1:t1,totp2:t2,agent_id:id,reason:reason};
    const rr=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    const res=await rr.json();
    document.getElementById('am-t1').value=''; document.getElementById('am-t2').value='';
    if(!rr.ok){msg.className='msg err';msg.textContent='DENIED: '+(res.error||rr.status);return;}
    msg.className='msg ok'; msg.textContent='Applied cleanly.';
    refreshAll();
    setTimeout(()=>closeModal('agent-modal'),700);
  }catch(e){msg.className='msg err';msg.textContent='Error: '+e;}
}

async function approveCommand(){
  const cmdID=document.getElementById('q-cmdid').value.trim();
  const u=document.getElementById('q-user').value.trim();
  const t1=document.getElementById('q-t1').value.trim();
  const t2=document.getElementById('q-t2').value.trim();
  const msg=document.getElementById('quorum-msg');
  try{
    const cr=await fetch('/api/v1/auth/challenge',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,action:'command:approve',command_id:cmdID})});
    const ch=await cr.json();
    if(!cr.ok){msg.className='msg err';msg.textContent=ch.error||cr.status;return;}
    const rr=await fetch('/api/v1/commands/approve',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge_id:ch.challenge_id,username:u,totp1:t1,totp2:t2,command_id:cmdID})});
    const res=await rr.json();
    document.getElementById('q-t1').value=''; document.getElementById('q-t2').value='';
    if(!rr.ok){msg.className='msg err';msg.textContent='DENIED: '+(res.error||rr.status);return;}
    msg.className='msg ok'; msg.textContent='Quorum approved '+res.command_id+' -> '+res.status;
    refreshAll();
  }catch(e){msg.className='msg err';msg.textContent='Error: '+e;}
}

async function enrollUser(){
  const newUser=document.getElementById('nu-name').value.trim();
  const role=document.getElementById('nu-role').value;
  const agents=document.getElementById('nu-agents').value.split(',').map(x=>x.trim()).filter(Boolean);
  const cidrs=document.getElementById('nu-cidrs').value.split(',').map(x=>x.trim()).filter(Boolean);
  const admin=document.getElementById('nu-admin').value.trim();
  const t1=document.getElementById('nu-t1').value.trim();
  const t2=document.getElementById('nu-t2').value.trim();
  const msg=document.getElementById('nu-msg');
  const ubox=document.getElementById('nu-uris');
  try{
    const sortedCidrs=[...cidrs].sort().join(',');
    const cr=await fetch('/api/v1/auth/challenge',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:admin,action:'acl:manage',targets:agents,artifact:newUser+':'+role,reason:'acl:add-user|cidrs='+sortedCidrs})});
    const ch=await cr.json();
    if(!cr.ok){msg.className='msg err';msg.textContent=ch.error||cr.status;return;}
    const rr=await fetch('/api/v1/acl/users',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge_id:ch.challenge_id,username:admin,totp1:t1,totp2:t2,new_user:newUser,role:role,allowed_agents:agents,allowed_cidrs:cidrs})});
    const res=await rr.json();
    document.getElementById('nu-t1').value=''; document.getElementById('nu-t2').value='';
    if(!rr.ok){msg.className='msg err';msg.textContent='DENIED: '+(res.error||rr.status);return;}
    msg.className='msg ok'; msg.textContent='Enrolled '+res.username+' ('+res.role+'). Save these URIs onto TWO SEPARATE devices now (shown once):';
    ubox.style.display='block';
    ubox.innerHTML='<pre>Layer 1 (Device A): '+esc(res.layer1_uri)+'\nLayer 2 (Device B): '+esc(res.layer2_uri)+'</pre>';
    refreshAll();
  }catch(e){msg.className='msg err';msg.textContent='Error: '+e;}
}

async function revokeUser(){
  const target=document.getElementById('ru-target').value.trim();
  const admin=document.getElementById('ru-admin').value.trim();
  const t1=document.getElementById('ru-t1').value.trim();
  const t2=document.getElementById('ru-t2').value.trim();
  const msg=document.getElementById('ru-msg');
  try{
    const cr=await fetch('/api/v1/auth/challenge',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:admin,action:'acl:manage',targets:[target],artifact:'revoke-user',reason:'acl:revoke'})});
    const ch=await cr.json();
    if(!cr.ok){msg.className='msg err';msg.textContent=ch.error||cr.status;return;}
    const rr=await fetch('/api/v1/acl/revoke',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge_id:ch.challenge_id,username:admin,totp1:t1,totp2:t2,target_user:target})});
    const res=await rr.json();
    document.getElementById('ru-t1').value=''; document.getElementById('ru-t2').value='';
    if(!rr.ok){msg.className='msg err';msg.textContent='DENIED: '+(res.error||rr.status);return;}
    msg.className='msg ok'; msg.textContent='Revoked '+res.target_user+' and terminated all active sessions.';
    refreshAll();
  }catch(e){msg.className='msg err';msg.textContent='Error: '+e;}
}

function renderAgents(){
  const q=(document.getElementById('f-agent-q').value||'').toLowerCase();
  const osf=(document.getElementById('f-agent-os').value||'').toLowerCase();
  const now=Date.now();
  const rows=cachedAgents.filter(a=>{
    if(osf && (a.os||'').toLowerCase()!==osf) return false;
    if(q && !(a.agent_id+' '+a.hostname+' '+a.os+' '+a.group+' '+a.last_ip+' '+a.transport).toLowerCase().includes(q)) return false;
    return true;
  });
  let online=0;
  cachedAgents.forEach(a=>{if(now-Date.parse(a.last_seen)<300000) online++;});
  document.getElementById('k-online').textContent=online;
  const tb=document.getElementById('tb-agents');
  if(!rows.length){tb.innerHTML='<tr><td colspan="7" class="muted">No matching agents registered. Use "Enroll Agents" to connect Linux, Windows, macOS, or Android hosts.</td></tr>';return;}
  tb.innerHTML=rows.map(a=>{
    const isOnline=(now-Date.parse(a.last_seen))<300000;
    const chk=selectedSet.has(a.agent_id)?'checked':'';
    return '<tr>'+
      '<td><input type="checkbox" class="ag-chk" value="'+esc(a.agent_id)+'" '+chk+'></td>'+
      '<td><strong>'+esc(a.agent_id)+'</strong><br><span class="muted">'+esc(a.hostname)+'</span></td>'+
      '<td><span class="pill">'+esc(a.os)+'/'+esc(a.arch)+'</span></td>'+
      '<td><span class="pill zt">'+esc(a.group||'default')+'</span></td>'+
      '<td><span class="pill">'+esc(a.transport)+'</span><br><span class="muted">'+esc(a.last_ip)+'</span></td>'+
      '<td><span class="pill '+(isOnline?'ok':'warn')+'">'+(isOnline?'ONLINE':'STALE')+'</span><br><span class="muted" style="font-size:11px;">'+esc(a.last_seen)+'</span></td>'+
      '<td><div class="row" style="margin:0;gap:5px;">'+
        '<button class="btn danger sm" data-action="cmd-open" data-cmd="quarantine" data-targets="'+esc(a.agent_id)+'">Quarantine</button>'+
        '<button class="btn ok sm" data-action="cmd-open" data-cmd="allow" data-targets="'+esc(a.agent_id)+'">Allow</button>'+
        '<button class="btn warn sm" data-action="cmd-open" data-cmd="isolate" data-targets="'+esc(a.agent_id)+'">Isolate</button>'+
        '<button class="btn sec sm" data-action="agent-admin" data-mode="group" data-agent-id="'+esc(a.agent_id)+'" data-group="'+esc(a.group||'')+'">Group</button>'+
        '<button class="btn sec sm" data-action="agent-admin" data-mode="revoke" data-agent-id="'+esc(a.agent_id)+'">Revoke</button>'+
      '</div></td></tr>';
  }).join('');
}

function renderAlerts(){
  const q=(document.getElementById('f-alert-q').value||'').toLowerCase();
  const fec=document.getElementById('f-alert-fec').value;
  const rows=cachedAlerts.filter(x=>{
    if(fec==='fec' && !x.recovered_by_fec) return false;
    if(q && !(x.source+' '+x.transport+' '+JSON.stringify(x.payload)).toLowerCase().includes(q)) return false;
    return true;
  });
  const tb=document.getElementById('tb-alerts');
  if(!rows.length){tb.innerHTML='<tr><td colspan="6" class="muted">No matching agent detections.</td></tr>';return;}
  tb.innerHTML=rows.map(x=>{
    const p=x.payload||{};
    const host=p.host||p.endpoint||'*';
    const art=p.sha256||p.file||p.rule||'';
    return '<tr>'+
      '<td>#'+esc(x.id)+'</td>'+
      '<td>'+esc(x.received_at)+'</td>'+
      '<td>'+esc(x.source)+'<br><span class="pill">'+esc(x.transport)+'</span></td>'+
      '<td>'+(x.recovered_by_fec?'<span class="pill ok">1-of-4 FEC</span>':'<span class="pill">Direct</span>')+'</td>'+
      '<td><pre>'+esc(JSON.stringify(p))+'</pre></td>'+
      '<td><div class="row" style="margin:0;gap:5px;">'+
        '<button class="btn danger sm" data-action="cmd-open" data-cmd="mass_quarantine" data-targets="*" data-artifact="'+esc(art)+'">Mass Quarantine</button>'+
        '<button class="btn ok sm" data-action="cmd-open" data-cmd="mass_allow" data-targets="*" data-artifact="'+esc(art)+'">Mass Allow</button>'+
        '<button class="btn sec sm" data-action="cmd-open" data-cmd="quarantine" data-targets="'+esc(host)+'" data-artifact="'+esc(art)+'">Host</button>'+
      '</div></td></tr>';
  }).join('');
}

async function refreshAll(){
  try{
    const [hr,agr,cmr,ar,aur,usr,tr]=await Promise.all([
      fetch('/api/v1/health',{headers:hdrs()}),
      fetch('/api/v1/agents',{headers:hdrs()}),
      fetch('/api/v1/commands',{headers:hdrs()}),
      fetch('/api/v1/alerts?limit=100',{headers:hdrs()}),
      fetch('/api/v1/audit?limit=60',{headers:hdrs()}),
      fetch('/api/v1/acl/users',{headers:hdrs()}),
      fetch('/api/v1/tunnel',{headers:hdrs()})
    ]);
    if(hr.ok){
      const h=await hr.json();
      document.getElementById('k-agents').textContent=h.connected_agents;
      document.getElementById('k-pending').textContent=h.pending_commands;
      document.getElementById('k-alerts').textContent=h.alerts_total;
      document.getElementById('k-shards').textContent=h.reassembly.shards_received;
      document.getElementById('k-fec').textContent=h.reassembly.stripes_recovered_fec;
      document.getElementById('nav-agents').textContent=h.connected_agents;
      document.getElementById('nav-alerts').textContent=h.alerts_total;
      document.getElementById('tb-acl').textContent=h.zero_trust_acl?('Zero-Trust ACL: ON (Quorum '+h.mass_command_quorum+')'):'ACL: OFF (Commands Blocked)';
      document.getElementById('tb-cf').textContent=h.cloudflare_tunnel?('Cloudflare Tunnel: '+(h.cloudflare_hostname||'ON')):'Server: Direct LAN / Internet';
      document.getElementById('tb-audit').textContent='Audit Chain: '+(h.audit_chain_valid?'VALID':'TAMPERED');
      const ch=h.reassembly.channel_shards||{};
      const keys=Object.keys(ch).sort((a,b)=>Number(a)-Number(b));
      const maxS=Math.max(1,...keys.map(k=>ch[k]));
      document.getElementById('chan-grid').innerHTML=keys.length?keys.map(k=>{
        const pct=Math.round((ch[k]/maxS)*100);
        return '<div class="card"><div class="k">Channel '+esc(k)+'</div><div class="v" style="font-size:17px;">'+esc(ch[k])+' shards</div><div class="chan-bar-bg"><div class="chan-bar-fg" style="width:'+pct+'%"></div></div></div>';
      }).join(''):'<div class="muted">No multi-channel shards received yet.</div>';
    }
    if(agr.ok){const g=await agr.json(); cachedAgents=g.agents||[]; renderAgents();}
    if(ar.ok){const a=await ar.json(); cachedAlerts=a.alerts||[]; renderAlerts();}
    if(cmr.ok){
      const c=await cmr.json();
      const list=c.commands||[];
      document.getElementById('nav-cmds').textContent=list.length;
      const tb=document.getElementById('tb-commands');
      tb.innerHTML=!list.length?'<tr><td colspan="6" class="muted">No serious commands dispatched yet.</td></tr>':
        list.map(x=>{
          const rcpts=Object.entries(x.agent_receipts||{}).map(([k,v])=>k+': '+v).join('\n');
          return '<tr>'+
            '<td><code>'+esc(x.command_id)+'</code>'+(x.status==='pending_quorum'?'<br><button class="btn warn sm" style="margin-top:4px;" data-action="prefill-approve" data-command-id="'+esc(x.command_id)+'">Prefill Approve</button>':'')+'</td>'+
            '<td><span class="pill danger">'+esc(x.action)+'</span></td>'+
            '<td><code>'+esc((x.targets||[]).join(', '))+'</code></td>'+
            '<td><code>'+esc(x.artifact)+'</code><br><span class="muted">'+esc(x.reason)+'</span></td>'+
            '<td>'+esc((x.approvers||[]).join(', '))+' ('+(x.approvers||[]).length+'/'+x.required_quorum+')</td>'+
            '<td><span class="pill '+(x.status==='completed'?'ok':(x.status==='pending_quorum'?'warn':''))+'">'+esc(x.status)+'</span>'+(rcpts?'<pre style="margin-top:4px;">'+esc(rcpts)+'</pre>':'')+'</td>'+
          '</tr>';
        }).join('');
    }
    if(usr.ok){
      const u=await usr.json();
      const list=u.users||[];
      document.getElementById('nav-users').textContent=list.length;
      const tb=document.getElementById('tb-users');
      tb.innerHTML=list.map(x=>'<tr>'+
        '<td><strong>'+esc(x.username)+'</strong></td>'+
        '<td><span class="pill zt">'+esc(x.role)+'</span></td>'+
        '<td><code>'+esc((x.allowed_agents||[]).join(', '))+'</code></td>'+
        '<td><code>'+esc((x.allowed_cidrs||[]).join(', ')||'any')+'</code></td>'+
        '<td>'+(x.disabled?'<span class="pill danger">REVOKED</span>':'<span class="pill ok">ACTIVE</span>')+'</td>'+
        '<td><span class="muted" style="font-size:11px;">'+esc((x.permissions||[]).join(', '))+'</span></td>'+
      '</tr>').join('');
    }
    if(aur.ok){
      const u=await aur.json();
      const list=u.entries||[];
      document.getElementById('nav-audit').textContent=list.length;
      const tb=document.getElementById('tb-audit');
      tb.innerHTML=!list.length?'<tr><td colspan="7" class="muted">No audit events yet.</td></tr>':
        list.map(x=>'<tr><td>#'+esc(x.seq)+'</td><td>'+esc(x.timestamp)+'</td><td>'+esc(x.actor)+'</td><td>'+esc(x.client_ip)+'</td><td><code>'+esc(x.action)+'</code></td><td><span class="pill '+(x.decision==='allow'?'ok':'danger')+'">'+esc(x.decision)+'</span></td><td>'+esc(x.reason||'')+'<br><code style="color:#64748b;">'+esc((x.entry_hash||'').slice(0,20))+'...</code></td></tr>').join('');
    }
    if(tr.ok){
      const t=await tr.json();
      document.getElementById('e-pubhash').textContent=t.public_key_sha256||'-';
      document.getElementById('cf-yml').textContent=t.cloudflared_yml||'';
      const ob=t.onboarding||{};
      document.getElementById('e-linux').textContent=ob.linux||'';
      document.getElementById('e-windows').textContent=ob.windows||'';
      document.getElementById('e-macos').textContent=ob.macos||'';
      document.getElementById('e-android').textContent=ob.android||'';
    }
  }catch(e){}
}
document.addEventListener('click', ev => {
  const navBtn = ev.target.closest('[data-view]');
  if (navBtn) {
    showView(navBtn.dataset.view, navBtn);
    return;
  }
  const el = ev.target.closest('[data-action]');
  if (!el) return;
  const action = el.dataset.action;
  switch (action) {
    case 'refresh': refreshAll(); break;
    case 'logout': logoutSession(); break;
    case 'open-session': openSession(); break;
    case 'cmd-selected': openCommandModal(el.dataset.cmd, selectedTargets()); break;
    case 'cmd-open': {
      const t = el.dataset.targets ? [el.dataset.targets] : [];
      openCommandModal(el.dataset.cmd, t, el.dataset.artifact || '');
      break;
    }
    case 'toggle-all-agents': toggleAllAgents(); break;
    case 'approve-cmd': approveCommand(); break;
    case 'enroll-user': enrollUser(); break;
    case 'revoke-user': revokeUser(); break;
    case 'close-modal': closeModal(el.dataset.modal); break;
    case 'submit-cmd': submitCommandModal(); break;
    case 'submit-agent-admin': submitAgentAdmin(); break;
    case 'agent-admin': openAgentAdmin(el.dataset.mode, el.dataset.agentId || '', el.dataset.group || ''); break;
    case 'prefill-approve':
      document.getElementById('q-cmdid').value = el.dataset.commandId || '';
      document.getElementById('q-user').focus();
      break;
  }
});
document.addEventListener('change', ev => {
  const t = ev.target;
  if (t.id === 'chk-all') { toggleAllAgents(t.checked); return; }
  if (t.classList && t.classList.contains('ag-chk')) { toggleAgent(t.value, t.checked); return; }
  if (t.id === 'f-agent-os') { renderAgents(); return; }
  if (t.id === 'f-alert-fec') { renderAlerts(); return; }
});
document.addEventListener('input', ev => {
  if (ev.target.id === 'f-agent-q') renderAgents();
  if (ev.target.id === 'f-alert-q') renderAlerts();
});
refreshAll();
setInterval(refreshAll, 5000);
`
