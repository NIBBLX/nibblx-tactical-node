pub const NIBBLX_LOGO_WHITE_PNG: &[u8] = include_bytes!("../assets/nibblx-logo-white.png");
pub const NIBBLX_ICON_PNG: &[u8] = include_bytes!("../assets/nibblx-icon.png");

pub const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>nibblx-tactical-node v1.3.1</title>
<link rel="icon" type="image/png" href="/assets/nibblx-icon.png">
<style>
  :root {
    --bg: #070b12;
    --panel: #0f1624;
    --panel-border: #1f2b40;
    --text: #e6eefb;
    --muted: #8ea1be;
    --accent: #38bdf8;
    --ok: #22c55e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: radial-gradient(circle at top right, #11223b 0%, var(--bg) 55%);
    color: var(--text);
    min-height: 100vh;
  }
  header {
    display: flex; align-items: center; justify-content: space-between;
    padding: 16px 28px; border-bottom: 1px solid var(--panel-border);
    background: rgba(7, 11, 18, 0.9); flex-wrap: wrap; gap: 12px;
  }
  .brand { display: flex; align-items: center; gap: 14px; }
  .brand img { height: 34px; width: auto; }
  .brand-sub { font-size: 12px; color: var(--muted); letter-spacing: 0.08em; text-transform: uppercase; }
  .badges { display: flex; gap: 8px; flex-wrap: wrap; }
  .badge {
    font-size: 11px; font-weight: 600; padding: 4px 10px; border-radius: 999px;
    border: 1px solid var(--panel-border); background: #131d30; color: var(--accent);
  }
  .badge.ok { color: var(--ok); border-color: rgba(34, 197, 94, 0.35); }
  main { max-width: 1280px; margin: 0 auto; padding: 24px 28px 48px; }
  .kpis {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px; margin-bottom: 24px;
  }
  .card {
    background: var(--panel); border: 1px solid var(--panel-border);
    border-radius: 12px; padding: 16px 18px;
  }
  .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
  .kpi-val { font-size: 26px; font-weight: 700; margin-top: 6px; }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 16px; }
  h2 { margin: 0 0 8px; font-size: 16px; color: #f8fafc; }
  p.desc { margin: 0 0 14px; font-size: 13px; color: var(--muted); line-height: 1.45; }
  .controls { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
  select, input[type="password"], input[type="text"] {
    background: #09101c; border: 1px solid var(--panel-border); color: var(--text);
    padding: 8px 10px; border-radius: 8px; font-size: 13px;
  }
  button {
    background: linear-gradient(135deg, #0284c7, #2563eb); color: #fff; border: none;
    padding: 8px 14px; border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer;
  }
  button.sec { background: #1e293b; border: 1px solid var(--panel-border); }
  button:hover { filter: brightness(1.1); }
  pre.out {
    background: #060a11; border: 1px solid #182336; border-radius: 8px;
    padding: 12px; font-size: 12px; color: #a5f3fc; overflow-x: auto;
    min-height: 76px; max-height: 220px; margin: 0; white-space: pre-wrap; word-break: break-word;
  }
  .auth-bar {
    display: flex; align-items: center; gap: 10px; margin-bottom: 18px; flex-wrap: wrap;
    padding: 10px 14px; background: #0c1422; border: 1px solid var(--panel-border); border-radius: 10px;
  }
  .auth-bar label { font-size: 12px; color: var(--muted); }
  .auth-bar input { flex: 1; max-width: 280px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <img src="/assets/nibblx-logo-white.png" alt="NIBBLX">
    <div>
      <div style="font-weight:700;font-size:15px;">nibblx-tactical-node v1.3.1</div>
      <div class="brand-sub">Full PQC (ML-KEM-1024 + XMSS-SHA3-256) · Air-Gapped Encrypt/Decrypt · PIR · Signed Ternary AI · VM Fabric</div>
    </div>
  </div>
  <div class="badges">
    <span class="badge ok">AIR-GAPPED 0-DEP</span>
    <span class="badge">ML-KEM-1024 KEM</span>
    <span class="badge">XMSS-SHA3-256 SIG</span>
    <span class="badge">CYCLONEDX SBOM</span>
    <span class="badge">TPM 2.0 + MLOCK</span>
  </div>
</header>

<main>
  <div class="auth-bar">
    <label for="token">Bearer Token:</label>
    <input id="token" type="password" placeholder="Leave blank if TACTICAL_AUTH_TOKEN is unset">
    <button onclick="refreshStatus()">Refresh Telemetry</button>
    <button onclick="runPosture()">DRDO Audit Posture</button>
    <button onclick="exportAudit()">Export PQ-Signed Audit</button>
  </div>

  <section class="kpis">
    <div class="card">
      <div class="kpi-label">PQC Envelopes (KEM + XMSS)</div>
      <div class="kpi-val" id="k-crypto">0</div>
      <div class="kpi-sub">ML-KEM-1024 + XMSS-SHA3-256 + SIV</div>
    </div>
    <div class="card">
      <div class="kpi-label">Oblivious PIR Queries</div>
      <div class="kpi-val" id="k-pir">0</div>
      <div class="kpi-sub" id="k-pir-sub">0-bit query leakage · SQ8 rerank</div>
    </div>
    <div class="card">
      <div class="kpi-label">Signed Ternary AI</div>
      <div class="kpi-val" id="k-ai">0</div>
      <div class="kpi-sub" id="k-ai-sub">1.58-bit packed (16.0x vs FP32)</div>
    </div>
    <div class="card">
      <div class="kpi-label">VM Isolation &amp; SIV Auth</div>
      <div class="kpi-val" id="k-vm">0</div>
      <div class="kpi-sub" id="k-vm-sub">Tenant dedup blocks · ZPool hits</div>
    </div>
    <div class="card">
      <div class="kpi-label">BlackBox SHA3-256 Chain</div>
      <div class="kpi-val" id="k-audit" style="color:var(--ok);">VERIFIED</div>
      <div class="kpi-sub" id="k-audit-sub">Hash-chained tamper-evident log</div>
    </div>
  </section>

  <section class="grid">
    <div class="card">
      <h2>1. Air-Gapped PQC Encrypt &amp; Decrypt (ML-KEM-1024 + XMSS)</h2>
      <p class="desc">Sender encrypts with Receiver's persistent ML-KEM-1024 Public Key and signs with XMSS-SHA3-256. Receiver verifies PQ signature and decrypts with mlock-pinned Secret Key.</p>
      <div class="controls">
        <input id="pqc-msg" type="text" value="TOP-SECRET: Sector-7 Tactical Orders" style="flex:1;min-width:200px;">
        <button onclick="encryptEnvelope()">1. Encrypt &amp; PQ-Sign</button>
        <button class="sec" onclick="decryptEnvelope()">2. Verify &amp; Decrypt</button>
      </div>
      <pre class="out" id="out-crypto">Step 1: Click "Encrypt & PQ-Sign" to seal a portable air-gap envelope.</pre>
    </div>

    <div class="card">
      <h2>2. Oblivious PIR Intelligence Search</h2>
      <p class="desc">Queries classified dossiers via 2-shard XOR PIR with strict clearance isolation (FIELD_OPS=1, SECRET=2, TOP_SECRET=3).</p>
      <div class="controls">
        <select id="pir-cluster">
          <option value="0">Cluster 0 (FIELD_OPS)</option>
          <option value="4">Cluster 4 (SECRET)</option>
          <option value="8" selected>Cluster 8 (TOP_SECRET)</option>
        </select>
        <select id="pir-clearance">
          <option value="1">Caller: FIELD_OPS (1)</option>
          <option value="2">Caller: SECRET (2)</option>
          <option value="3" selected>Caller: TOP_SECRET (3)</option>
        </select>
        <button onclick="runPir()">Run Oblivious Search</button>
      </div>
      <pre class="out" id="out-pir">Ready.</pre>
    </div>

    <div class="card">
      <h2>3. Signed 1.58-Bit Ternary Edge-AI (Raw Frame)</h2>
      <p class="desc">Parses structured 64-byte raw sensor/network telemetry frames and classifies via zero-multiply {-1, 0, +1} weights.</p>
      <div class="controls">
        <select id="ai-sensor">
          <option value="0">Raw Frame: NOMINAL</option>
          <option value="1" selected>Raw Frame: DRONE_SWARM_RF</option>
          <option value="2">Raw Frame: JAMMING_EW</option>
          <option value="3">Raw Frame: PERIMETER_INTRUSION</option>
          <option value="4">Raw Frame: CYBER_EXFIL_ANOMALY</option>
        </select>
        <button onclick="runAiFrame()">Classify Raw Sensor Frame</button>
      </div>
      <pre class="out" id="out-ai">Ready.</pre>
    </div>

    <div class="card">
      <h2>4. Multi-Clearance VM Fabric &amp; DRDO Audit</h2>
      <p class="desc">Runs FIELD_OPS / SECRET / TOP_SECRET VM isolation bursts, or displays full NIST KAT, TPM 2.0 &amp; Signed Audit Posture.</p>
      <div class="controls">
        <button onclick="runVmBurst()">Run VM Isolation Burst</button>
        <button onclick="runPosture()">Run Audit Posture</button>
      </div>
      <pre class="out" id="out-vm">Ready.</pre>
    </div>
  </section>
</main>

<script>
let lastEnvelope = null;
function headers() {
  const tok = document.getElementById('token').value.trim();
  const h = {'Content-Type': 'application/json'};
  if (tok) h['Authorization'] = 'Bearer ' + tok;
  return h;
}
async function api(path, method='GET', body=null) {
  const opts = {method, headers: headers()};
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(path, opts);
  const txt = await res.text();
  try { return {status: res.status, data: JSON.parse(txt)}; }
  catch { return {status: res.status, data: txt}; }
}
async function refreshStatus() {
  const r = await api('/api/v1/status');
  if (r.status !== 200) return;
  const d = r.data;
  document.getElementById('k-crypto').textContent = d.crypto_envelopes_processed;
  document.getElementById('k-pir').textContent = d.pir_queries_served;
  document.getElementById('k-pir-sub').textContent = d.pir_total_docs + ' dossiers · ' + d.pir_last_query_us + ' us last';
  document.getElementById('k-ai').textContent = d.ai_total_inferences;
  document.getElementById('k-ai-sub').textContent = d.ai_packed_bytes + ' B packed (' + d.ai_compression_ratio + 'x vs FP32)';
  document.getElementById('k-vm').textContent = d.vm_crypto_auth_verified;
  document.getElementById('k-vm-sub').textContent = d.vm_tenant_blocks + ' tenant blocks · ' + d.vm_zpool_hits + ' ZPool hits';
  document.getElementById('k-audit').textContent = d.audit_verified ? 'VERIFIED' : 'TAMPERED';
  document.getElementById('k-audit-sub').textContent = d.audit_entries + ' SHA3-256 chained entries';
}
async function encryptEnvelope() {
  const plaintext = document.getElementById('pqc-msg').value;
  const r = await api('/api/v1/crypto/encrypt', 'POST', {plaintext, aad: 'CLEARANCE=TOP_SECRET'});
  if (r.status === 200) {
    lastEnvelope = r.data;
    document.getElementById('out-crypto').textContent =
      'SEALED PORTABLE ENVELOPE (Ready for Air-Gap Transfer):\n' +
      JSON.stringify({
        status: r.data.status,
        kem_ct_bytes: r.data.kem_ct_hex.length / 2,
        xmss_sig_bytes: r.data.pq_sig_hex.length / 2,
        siv_tag_hex: r.data.siv_tag_hex.slice(0, 24) + '...',
        ciphertext_hex: r.data.ciphertext_hex,
        latency_us: r.data.latency_us
      }, null, 2);
  } else {
    document.getElementById('out-crypto').textContent = JSON.stringify(r.data, null, 2);
  }
  refreshStatus();
}
async function decryptEnvelope() {
  if (!lastEnvelope) {
    document.getElementById('out-crypto').textContent = 'Run "1. Encrypt & PQ-Sign" first.';
    return;
  }
  const r = await api('/api/v1/crypto/decrypt', 'POST', lastEnvelope);
  document.getElementById('out-crypto').textContent = 'RECEIVER DECRYPTED & VERIFIED:\n' + JSON.stringify(r.data, null, 2);
  refreshStatus();
}
async function runPir() {
  const cluster = parseInt(document.getElementById('pir-cluster').value, 10);
  const clearance = parseInt(document.getElementById('pir-clearance').value, 10);
  const r = await api('/api/v1/pir/search', 'POST', {cluster, clearance});
  document.getElementById('out-pir').textContent = JSON.stringify(r.data, null, 2);
  refreshStatus();
}
async function runAiFrame() {
  const sensor_type = parseInt(document.getElementById('ai-sensor').value, 10);
  const r = await api('/api/v1/ai/classify-frame', 'POST', {sensor_type});
  document.getElementById('out-ai').textContent = JSON.stringify(r.data, null, 2);
  refreshStatus();
}
async function runVmBurst() {
  const r = await api('/api/v1/vm/tier-burst', 'POST', {pages_per_vm: 16});
  document.getElementById('out-vm').textContent = JSON.stringify(r.data, null, 2);
  refreshStatus();
}
async function runPosture() {
  const r = await api('/api/v1/security/posture');
  document.getElementById('out-vm').textContent = JSON.stringify(r.data, null, 2);
  refreshStatus();
}
async function exportAudit() {
  const r = await api('/api/v1/audit/export');
  document.getElementById('out-vm').textContent = JSON.stringify(r.data, null, 2);
  refreshStatus();
}
refreshStatus();
</script>
</body>
</html>
"#;
