#!/usr/bin/env python3
"""
Odoo Security Scanner — Web Dashboard
Run: python3 app.py
Then open: http://localhost:5000
"""

import os
import json
import threading
from datetime import datetime
from flask import Flask, render_template_string, request, jsonify, send_file
from odoo_scanner import OdooSecurityScanner

app = Flask(__name__)
scan_status = {}  # scan_id -> status/result

DASHBOARD_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Odoo Security Scanner — Dashboard</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;600;700;800&display=swap');
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg: #080c14;
    --surface: #0f1623;
    --surface2: #161f2e;
    --border: #1e2d42;
    --text: #d1dde8;
    --dim: #4a5a6e;
    --accent: #00cfff;
    --green: #00d48c;
    --yellow: #f5a623;
    --red: #ff4757;
    --mono: 'JetBrains Mono', monospace;
    --sans: 'Syne', sans-serif;
  }
  body { background: var(--bg); color: var(--text); font-family: var(--sans); min-height: 100vh; }
  .noise {
    position: fixed; inset: 0; opacity: 0.025; pointer-events: none; z-index: 0;
    background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 256 256' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='4'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E");
    background-size: 200px;
  }
  .layout { position: relative; z-index: 1; display: grid; grid-template-columns: 260px 1fr; min-height: 100vh; }
  nav {
    background: var(--surface); border-right: 1px solid var(--border);
    padding: 28px 20px; display: flex; flex-direction: column; gap: 8px; position: sticky; top: 0; height: 100vh;
  }
  .nav-logo { display: flex; align-items: center; gap: 10px; margin-bottom: 24px; }
  .nav-logo .icon { width: 40px; height: 40px; background: linear-gradient(135deg, #00cfff, #7c3aed); border-radius: 10px; display: flex; align-items: center; justify-content: center; font-size: 18px; }
  .nav-logo h1 { font-size: 13px; font-weight: 800; color: var(--accent); line-height: 1.2; }
  .nav-logo p { font-size: 10px; color: var(--dim); font-family: var(--mono); }
  .nav-link { display: flex; align-items: center; gap: 10px; padding: 10px 14px; border-radius: 8px; color: var(--dim); font-size: 13px; font-weight: 600; cursor: pointer; transition: all 0.2s; text-decoration: none; border: none; background: none; width: 100%; text-align: left; }
  .nav-link:hover, .nav-link.active { color: var(--text); background: var(--surface2); }
  .nav-link.active { border-left: 3px solid var(--accent); }
  main { padding: 40px 48px; }
  .page { display: none; }
  .page.active { display: block; }
  h2 { font-size: 26px; font-weight: 800; margin-bottom: 8px; }
  .subtitle { color: var(--dim); font-family: var(--mono); font-size: 12px; margin-bottom: 32px; }
  .scan-card { background: var(--surface); border: 1px solid var(--border); border-radius: 20px; padding: 36px; max-width: 640px; }
  .form-group { margin-bottom: 20px; }
  label { display: block; font-size: 11px; font-family: var(--mono); color: var(--dim); letter-spacing: 1px; text-transform: uppercase; margin-bottom: 8px; }
  input[type="url"], input[type="text"] {
    width: 100%; background: var(--surface2); border: 1px solid var(--border); color: var(--text);
    padding: 12px 16px; border-radius: 10px; font-family: var(--mono); font-size: 14px; outline: none;
    transition: border-color 0.2s;
  }
  input:focus { border-color: var(--accent); }
  .btn {
    display: inline-flex; align-items: center; gap: 8px; padding: 12px 28px;
    border-radius: 10px; font-weight: 700; font-size: 14px; cursor: pointer;
    border: none; transition: all 0.2s; font-family: var(--sans);
  }
  .btn-primary { background: var(--accent); color: #000; }
  .btn-primary:hover { background: #00b8e0; transform: translateY(-1px); }
  .btn-primary:disabled { opacity: 0.5; cursor: not-allowed; transform: none; }
  .progress-wrap { margin-top: 24px; display: none; }
  .progress-bar { height: 4px; background: var(--border); border-radius: 2px; overflow: hidden; margin-bottom: 12px; }
  .progress-fill { height: 100%; background: var(--accent); border-radius: 2px; width: 0; transition: width 0.3s; }
  .status-log { background: var(--surface2); border-radius: 10px; padding: 16px; font-family: var(--mono); font-size: 12px; color: var(--dim); height: 100px; overflow-y: auto; }
  .results-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-top: 32px; }
  .result-card { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 20px; }
  .result-card .val { font-size: 28px; font-weight: 800; margin-top: 4px; }
  .result-card label { font-size: 10px; font-family: var(--mono); color: var(--dim); letter-spacing: 1px; text-transform: uppercase; }
  .history-table { width: 100%; border-collapse: collapse; }
  .history-table th { text-align: left; padding: 12px 16px; font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: var(--dim); border-bottom: 1px solid var(--border); font-family: var(--mono); }
  .history-table td { padding: 12px 16px; border-bottom: 1px solid var(--border)20; font-family: var(--mono); font-size: 13px; }
  .history-table tr:hover td { background: var(--surface2); }
  .badge { display: inline-block; padding: 3px 10px; border-radius: 5px; font-size: 10px; font-weight: 700; letter-spacing: 1px; color: white; font-family: var(--mono); }
  .badge.low { background: var(--green); }
  .badge.medium { background: var(--yellow); color: #000; }
  .badge.high { background: var(--red); }
  .badge.critical { background: #8b0000; }
  .dl-btn { padding: 5px 12px; border-radius: 6px; border: 1px solid var(--border); background: none; color: var(--text); font-family: var(--mono); font-size: 11px; cursor: pointer; transition: all 0.2s; text-decoration: none; display: inline-block; }
  .dl-btn:hover { background: var(--surface2); border-color: var(--accent); }
  .empty-state { text-align: center; padding: 60px 20px; color: var(--dim); font-family: var(--mono); font-size: 13px; }
  .empty-icon { font-size: 48px; margin-bottom: 12px; }
  @media (max-width: 768px) {
    .layout { grid-template-columns: 1fr; }
    nav { height: auto; position: static; flex-direction: row; flex-wrap: wrap; }
    main { padding: 24px 16px; }
  }
</style>
</head>
<body>
<div class="noise"></div>
<div class="layout">
  <nav>
    <div class="nav-logo">
      <div class="icon">🔐</div>
      <div>
        <h1>ODOO<br>SCANNER</h1>
        <p>v2.0</p>
      </div>
    </div>
    <button class="nav-link active" onclick="showPage('scan', this)">🔍 New Scan</button>
    <button class="nav-link" onclick="showPage('history', this)">📋 Scan History</button>
    <button class="nav-link" onclick="showPage('about', this)">ℹ About</button>
  </nav>
  <main>

    <!-- SCAN PAGE -->
    <div class="page active" id="page-scan">
      <h2>New Security Scan</h2>
      <p class="subtitle">Enter an Odoo URL to perform a full security assessment</p>
      <div class="scan-card">
        <div class="form-group">
          <label>Target URL</label>
          <input type="url" id="targetUrl" placeholder="https://demo.odoo.com" value="https://demo.odoo.com">
        </div>
        <button class="btn btn-primary" id="scanBtn" onclick="startScan()">
          <span>🚀</span> Start Scan
        </button>
        <div class="progress-wrap" id="progressWrap">
          <div style="height:16px"></div>
          <div class="progress-bar"><div class="progress-fill" id="progressFill"></div></div>
          <div class="status-log" id="statusLog">Initializing scan...</div>
        </div>
      </div>
      <div class="results-grid" id="scanResults" style="display:none"></div>
    </div>

    <!-- HISTORY PAGE -->
    <div class="page" id="page-history">
      <h2>Scan History</h2>
      <p class="subtitle">All previous scans and their reports</p>
      <div id="historyContent">
        <div class="empty-state"><div class="empty-icon">📭</div>No scans yet. Run a scan to see history.</div>
      </div>
    </div>

    <!-- ABOUT PAGE -->
    <div class="page" id="page-about">
      <h2>About</h2>
      <p class="subtitle">Odoo Security Scanner v2.0</p>
      <div class="scan-card">
        <p style="line-height:1.8;font-size:14px;margin-bottom:20px">
          An advanced automated security scanner specifically designed for <strong>Odoo ERP</strong> deployments.
          Performs comprehensive security assessments including port scanning, SSL/TLS analysis, HTTP header inspection,
          Odoo-specific vulnerability checks, and CVE matching.
        </p>
        <div style="font-family:var(--mono);font-size:12px;color:var(--dim);line-height:2">
          <div>Author: Muhammad Hussain</div>
          <div>GitHub: github.com/mhussainx94</div>
          <div>Version: 2.0.0</div>
          <div>License: MIT</div>
        </div>
        <div style="margin-top:24px;padding-top:24px;border-top:1px solid var(--border);font-size:12px;color:var(--red)">
          ⚠ For authorized security testing only. Do not scan systems without permission.
        </div>
      </div>
    </div>

  </main>
</div>

<script>
const scans = [];
let currentScanId = null;
let pollInterval = null;

function showPage(name, el) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
  document.getElementById('page-' + name).classList.add('active');
  el.classList.add('active');
  if (name === 'history') renderHistory();
}

async function startScan() {
  const url = document.getElementById('targetUrl').value.trim();
  if (!url) { alert('Please enter a target URL'); return; }
  const btn = document.getElementById('scanBtn');
  btn.disabled = true;
  btn.textContent = '⏳ Scanning...';
  document.getElementById('progressWrap').style.display = 'block';
  document.getElementById('scanResults').style.display = 'none';
  document.getElementById('statusLog').textContent = 'Starting scan...';
  document.getElementById('progressFill').style.width = '5%';

  try {
    const resp = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({url})
    });
    const data = await resp.json();
    currentScanId = data.scan_id;
    pollResults();
  } catch(e) {
    logStatus('Error: ' + e.message);
    btn.disabled = false;
    btn.innerHTML = '<span>🚀</span> Start Scan';
  }
}

function logStatus(msg) {
  const log = document.getElementById('statusLog');
  log.textContent += '\n' + msg;
  log.scrollTop = log.scrollHeight;
}

function pollResults() {
  let progress = 10;
  const steps = ['Resolving target...','Scanning ports...','Checking SSL/TLS...','Analyzing headers...','Detecting Odoo...','Looking up CVEs...','Checking availability...','Generating reports...'];
  let stepIdx = 0;

  pollInterval = setInterval(async () => {
    try {
      const resp = await fetch('/api/scan/' + currentScanId);
      const data = await resp.json();

      if (stepIdx < steps.length) {
        logStatus(steps[stepIdx++]);
        progress = Math.min(progress + 11, 88);
        document.getElementById('progressFill').style.width = progress + '%';
      }

      if (data.status === 'done') {
        clearInterval(pollInterval);
        document.getElementById('progressFill').style.width = '100%';
        logStatus('✓ Scan complete!');
        showResults(data.result);
        scans.unshift({id: currentScanId, url: data.result.target_url, result: data.result, time: new Date().toLocaleString()});
        document.getElementById('scanBtn').disabled = false;
        document.getElementById('scanBtn').innerHTML = '<span>🚀</span> Start Scan';
      } else if (data.status === 'error') {
        clearInterval(pollInterval);
        logStatus('✗ Error: ' + data.error);
        document.getElementById('scanBtn').disabled = false;
        document.getElementById('scanBtn').innerHTML = '<span>🚀</span> Start Scan';
      }
    } catch(e) {
      clearInterval(pollInterval);
      logStatus('Polling error: ' + e.message);
    }
  }, 2000);
}

function showResults(r) {
  const level = r.risk_level || 'UNKNOWN';
  const color = {LOW:'#00d48c', MEDIUM:'#f5a623', HIGH:'#ff4757', CRITICAL:'#8b0000'}[level] || '#666';
  const grid = document.getElementById('scanResults');
  grid.innerHTML = `
    <div class="result-card" style="border-color:${color}">
      <label>Risk Level</label>
      <div class="val" style="color:${color}">${level}</div>
    </div>
    <div class="result-card">
      <label>Total Score</label>
      <div class="val" style="color:${color}">${r.total_score}/10</div>
    </div>
    <div class="result-card">
      <label>Open Ports</label>
      <div class="val">${(r.ports?.open_ports || []).length}</div>
    </div>
    <div class="result-card">
      <label>CVEs Found</label>
      <div class="val" style="color:${(r.cves?.cves||[]).length > 0 ? '#ff4757' : '#00d48c'}">${(r.cves?.cves||[]).length}</div>
    </div>
    <div class="result-card">
      <label>SSL Status</label>
      <div class="val" style="font-size:16px;margin-top:8px">${r.ssl?.configured ? '✓ Configured' : '✗ Missing'}</div>
    </div>
    <div class="result-card">
      <label>DB Manager</label>
      <div class="val" style="font-size:16px;margin-top:8px;color:${r.odoo?.db_manager_exposed ? '#ff4757':'#00d48c'}">${r.odoo?.db_manager_exposed ? '✗ Exposed':'✓ Protected'}</div>
    </div>
  `;
  grid.style.display = 'grid';

  // Add download buttons
  const dl = document.createElement('div');
  dl.style.cssText = 'margin-top:16px;display:flex;gap:10px;flex-wrap:wrap';
  dl.innerHTML = `
    <a class="dl-btn" href="/api/report/${currentScanId}/html" download>📄 Download HTML Report</a>
    <a class="dl-btn" href="/api/report/${currentScanId}/json" download>📊 Download JSON</a>
    <a class="dl-btn" href="/api/report/${currentScanId}/txt" download>📝 Download TXT</a>
  `;
  grid.parentNode.insertBefore(dl, grid.nextSibling);
}

function renderHistory() {
  const el = document.getElementById('historyContent');
  if (!scans.length) {
    el.innerHTML = '<div class="empty-state"><div class="empty-icon">📭</div>No scans yet.</div>';
    return;
  }
  const rows = scans.map(s => {
    const level = s.result?.risk_level || 'N/A';
    const cls = level.toLowerCase();
    return `<tr>
      <td>${s.time}</td>
      <td style="font-family:var(--mono)">${s.url}</td>
      <td><span class="badge ${cls}">${level}</span></td>
      <td>${s.result?.total_score || 'N/A'}/10</td>
      <td>
        <a class="dl-btn" href="/api/report/${s.id}/html" download>HTML</a>
        <a class="dl-btn" href="/api/report/${s.id}/json" download>JSON</a>
      </td>
    </tr>`;
  }).join('');
  el.innerHTML = `<table class="history-table">
    <thead><tr><th>Time</th><th>Target</th><th>Risk</th><th>Score</th><th>Reports</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}
</script>
</body>
</html>'''


@app.route('/')
def index():
    return render_template_string(DASHBOARD_HTML)


@app.route('/api/scan', methods=['POST'])
def start_scan():
    data = request.json
    url = data.get('url', '').strip()
    if not url:
        return jsonify({'error': 'No URL provided'}), 400

    import uuid
    scan_id = str(uuid.uuid4())[:8]
    scan_status[scan_id] = {'status': 'running', 'result': None, 'reports': {}}

    def run_scan():
        try:
            output_dir = os.path.join('reports', scan_id)
            scanner = OdooSecurityScanner(url, output_dir=output_dir, quiet=True)
            scanner.run()
            full_data = {
                'target_url': scanner.target_url,
                'domain': scanner.domain,
                'ip': scanner.ip,
                'scan_timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                **scanner.scan_data
            }
            # Generate reports
            from modules.report_generator import generate_json, generate_txt, generate_html
            jpath = generate_json(full_data, output_dir)
            tpath = generate_txt(full_data, output_dir)
            hpath = generate_html(full_data, output_dir)
            scan_status[scan_id] = {
                'status': 'done',
                'result': full_data,
                'reports': {'json': jpath, 'txt': tpath, 'html': hpath}
            }
        except Exception as e:
            scan_status[scan_id] = {'status': 'error', 'error': str(e), 'result': None}

    t = threading.Thread(target=run_scan)
    t.daemon = True
    t.start()
    return jsonify({'scan_id': scan_id})


@app.route('/api/scan/<scan_id>')
def get_scan(scan_id):
    return jsonify(scan_status.get(scan_id, {'status': 'not_found'}))


@app.route('/api/report/<scan_id>/<fmt>')
def download_report(scan_id, fmt):
    entry = scan_status.get(scan_id)
    if not entry or not entry.get('reports'):
        return jsonify({'error': 'Not found'}), 404
    path = entry['reports'].get(fmt)
    if not path or not os.path.exists(path):
        return jsonify({'error': 'Report not found'}), 404
    return send_file(path, as_attachment=True)


if __name__ == '__main__':
    print("\n  🔐 Odoo Security Scanner — Web Dashboard")
    print("  ─────────────────────────────────────────")
    print("  Open: http://localhost:5000\n")
    app.run(debug=False, host='0.0.0.0', port=5000)
