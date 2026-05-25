"""Report Generator Module - JSON, TXT, HTML"""
import json
import os
from datetime import datetime

def generate_json(data, output_dir='reports'):
    os.makedirs(output_dir, exist_ok=True)
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    path = os.path.join(output_dir, f"odoo_scan_{ts}.json")
    with open(path, 'w') as f:
        json.dump(data, f, indent=2, default=str)
    return path

def generate_txt(data, output_dir='reports'):
    os.makedirs(output_dir, exist_ok=True)
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    path = os.path.join(output_dir, f"odoo_scan_{ts}.txt")
    scores = data.get('scores', {})
    total = data.get('total_score', 0)
    level = data.get('risk_level', 'UNKNOWN')
    odoo = data.get('odoo', {})
    ssl = data.get('ssl', {})
    ports = data.get('ports', {})
    headers = data.get('headers', {})
    cves = data.get('cves', {})

    with open(path, 'w') as f:
        f.write("=" * 65 + "\n")
        f.write("       ODOO SECURITY SCANNER v2.0 - FULL REPORT\n")
        f.write("=" * 65 + "\n\n")
        f.write(f"Target:        {data.get('target_url')}\n")
        f.write(f"Domain:        {data.get('domain')}\n")
        f.write(f"IP Address:    {data.get('ip')}\n")
        f.write(f"Scan Date:     {data.get('scan_timestamp')}\n\n")
        f.write("-" * 65 + "\n")
        f.write("RISK SUMMARY\n")
        f.write("-" * 65 + "\n")
        f.write(f"Overall Risk:  {level}\n")
        f.write(f"Total Score:   {total:.2f}/10\n\n")
        f.write("Category Scores:\n")
        for k, v in scores.items():
            f.write(f"  {k.replace('_',' ').title():30} {v}/10\n")
        f.write("\n")
        f.write("-" * 65 + "\n")
        f.write("FINDINGS\n")
        f.write("-" * 65 + "\n")
        f.write(f"Open Ports:        {ports.get('open_ports', [])}\n")
        f.write(f"SSL Configured:    {ssl.get('configured', False)}\n")
        f.write(f"SSL Version:       {ssl.get('tls_version', 'N/A')}\n")
        f.write(f"Odoo Version:      {odoo.get('version', 'Not detected')}\n")
        f.write(f"DB Manager Open:   {odoo.get('db_manager_exposed', False)}\n")
        f.write(f"DB List Exposed:   {odoo.get('db_list_exposed', False)}\n")
        f.write(f"XML-RPC Exposed:   {odoo.get('xmlrpc_exposed', False)}\n")
        f.write(f"Rate Limiting:     {'Yes' if odoo.get('rate_limited') else 'No'}\n\n")
        f.write("Missing Security Headers:\n")
        for h in headers.get('missing', []):
            f.write(f"  - {h['name']}: {h['description']}\n")
        f.write("\n")
        if cves.get('cves'):
            f.write("-" * 65 + "\n")
            f.write("KNOWN CVEs\n")
            f.write("-" * 65 + "\n")
            for cve in cves['cves']:
                f.write(f"  [{cve['severity']}] {cve['id']} (CVSS: {cve['cvss']}) - {cve['description']}\n")
            f.write("\n")
        f.write("-" * 65 + "\n")
        f.write("RECOMMENDATIONS\n")
        f.write("-" * 65 + "\n")
        for rec in data.get('recommendations', []):
            f.write(f"  {rec}\n")
        f.write("\n" + "=" * 65 + "\n")
        f.write("End of Report - Odoo Security Scanner v2.0\n")
        f.write("=" * 65 + "\n")
    return path

def generate_html(data, output_dir='reports'):
    os.makedirs(output_dir, exist_ok=True)
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    path = os.path.join(output_dir, f"odoo_scan_{ts}.html")

    scores = data.get('scores', {})
    total = data.get('total_score', 0)
    level = data.get('risk_level', 'UNKNOWN')
    odoo = data.get('odoo', {})
    ssl_data = data.get('ssl', {})
    ports = data.get('ports', {})
    headers = data.get('headers', {})
    cves = data.get('cves', {})
    recs = data.get('recommendations', [])

    level_color = {'LOW': '#00c896', 'MEDIUM': '#f59e0b', 'HIGH': '#ef4444', 'CRITICAL': '#dc2626'}.get(level, '#6b7280')

    def score_color(s):
        if s <= 3: return '#00c896'
        if s <= 6: return '#f59e0b'
        return '#ef4444'

    def gauge_html(name, score):
        color = score_color(score)
        pct = score * 10
        return f"""
        <div class="gauge-item">
          <div class="gauge-label">{name}</div>
          <div class="gauge-bar">
            <div class="gauge-fill" style="width:{pct}%;background:{color}"></div>
          </div>
          <div class="gauge-score" style="color:{color}">{score}/10</div>
        </div>"""

    cve_rows = ''
    for cve in cves.get('cves', []):
        sev_color = {'CRITICAL': '#dc2626', 'HIGH': '#ef4444', 'MEDIUM': '#f59e0b', 'LOW': '#00c896'}.get(cve['severity'], '#6b7280')
        cve_rows += f"""<tr>
          <td><span class="badge" style="background:{sev_color}">{cve['severity']}</span></td>
          <td><code>{cve['id']}</code></td>
          <td>{cve['cvss']}</td>
          <td>{cve['description']}</td>
        </tr>"""

    endpoint_rows = ''
    for ep in odoo.get('accessible_endpoints', []):
        sev_color = {'CRITICAL': '#dc2626', 'HIGH': '#ef4444', 'MEDIUM': '#f59e0b', 'INFO': '#6b7280'}.get(ep['severity'], '#6b7280')
        endpoint_rows += f"""<tr>
          <td><code>{ep['path']}</code></td>
          <td>{ep['name']}</td>
          <td><span class="badge" style="background:{sev_color}">{ep['severity']}</span></td>
          <td>HTTP {ep['status']}</td>
        </tr>"""

    missing_headers = ''
    for h in headers.get('missing', []):
        missing_headers += f"""<div class="finding-item red">
          <span class="finding-icon">✗</span>
          <div><strong>{h['name']}</strong> — {h['description']}<br>
          <code class="fix">{h['fix']}</code></div>
        </div>"""

    present_headers = ''
    for h in headers.get('present', []):
        present_headers += f"""<div class="finding-item green">
          <span class="finding-icon">✓</span>
          <div><strong>{h['name']}</strong> — {h['description']}</div>
        </div>"""

    rec_items = ''
    for rec in recs:
        priority = 'CRITICAL' if '[CRITICAL]' in rec else 'IMPORTANT' if '[IMPORTANT]' in rec else 'RECOMMENDED'
        p_color = {'CRITICAL': '#dc2626', 'IMPORTANT': '#f59e0b', 'RECOMMENDED': '#3b82f6'}.get(priority, '#6b7280')
        clean = rec.replace('[CRITICAL]', '').replace('[IMPORTANT]', '').replace('[RECOMMENDED]', '').strip()
        rec_items += f"""<div class="rec-item">
          <span class="badge" style="background:{p_color}">{priority}</span>
          <span>{clean}</span>
        </div>"""

    open_ports_html = ''
    for p in ports.get('open_ports', []):
        dangerous = {22: 'SSH', 3306: 'MySQL', 5432: 'PostgreSQL', 5984: 'CouchDB'}
        color = '#ef4444' if p in dangerous else '#00c896'
        label = dangerous.get(p, 'Open')
        open_ports_html += f'<span class="port-badge" style="background:{color}">{p} <small>{label}</small></span>'

    gauges = ''
    score_labels = {
        'port': '🔌 Port Security', 'ssl': '🔒 SSL/TLS',
        'headers': '🛡 HTTP Headers', 'odoo': '🔍 Odoo Services',
        'cve': '⚠ CVE Risk', 'response': '⚡ Availability'
    }
    for k, label in score_labels.items():
        gauges += gauge_html(label, scores.get(k, 0))

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Odoo Security Scan Report — {data.get('domain')}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;600;700;800&display=swap');
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
  :root {{
    --bg: #0a0e17;
    --surface: #111827;
    --surface2: #1a2332;
    --border: #1f2d40;
    --text: #e2e8f0;
    --text-dim: #64748b;
    --accent: #00d4ff;
    --mono: 'JetBrains Mono', monospace;
    --display: 'Syne', sans-serif;
  }}
  body {{ background: var(--bg); color: var(--text); font-family: var(--display); min-height: 100vh; }}
  .noise {{
    position: fixed; inset: 0; opacity: 0.03; pointer-events: none; z-index: 0;
    background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 200 200' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='4'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E");
    background-size: 200px;
  }}
  .container {{ position: relative; z-index: 1; max-width: 1100px; margin: 0 auto; padding: 40px 24px; }}
  header {{ margin-bottom: 40px; border-bottom: 1px solid var(--border); padding-bottom: 32px; }}
  .header-top {{ display: flex; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; gap: 16px; }}
  .logo {{ display: flex; align-items: center; gap: 12px; }}
  .logo-icon {{ width: 48px; height: 48px; background: linear-gradient(135deg, #00d4ff, #7c3aed); border-radius: 12px; display: flex; align-items: center; justify-content: center; font-size: 24px; }}
  .logo-text h1 {{ font-size: 22px; font-weight: 800; color: var(--accent); letter-spacing: -0.5px; }}
  .logo-text p {{ font-size: 12px; color: var(--text-dim); font-family: var(--mono); }}
  .risk-badge {{
    padding: 12px 24px; border-radius: 8px; font-size: 14px; font-weight: 700;
    font-family: var(--mono); letter-spacing: 2px; border: 2px solid currentColor;
    background: transparent;
  }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-top: 24px; }}
  .meta-item {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 12px 16px; }}
  .meta-item label {{ font-size: 10px; font-family: var(--mono); color: var(--text-dim); letter-spacing: 1px; text-transform: uppercase; display: block; margin-bottom: 4px; }}
  .meta-item value {{ font-size: 14px; color: var(--text); font-family: var(--mono); word-break: break-all; }}
  .score-hero {{ background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 32px; margin-bottom: 32px; display: flex; align-items: center; gap: 32px; flex-wrap: wrap; }}
  .score-circle {{ width: 120px; height: 120px; border-radius: 50%; border: 4px solid {level_color}; display: flex; flex-direction: column; align-items: center; justify-content: center; flex-shrink: 0; box-shadow: 0 0 30px {level_color}33; }}
  .score-circle .number {{ font-size: 36px; font-weight: 800; color: {level_color}; line-height: 1; }}
  .score-circle .denom {{ font-size: 12px; color: var(--text-dim); font-family: var(--mono); }}
  .score-details {{ flex: 1; min-width: 280px; }}
  .score-details h2 {{ font-size: 18px; font-weight: 700; margin-bottom: 16px; }}
  .gauge-item {{ display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }}
  .gauge-label {{ width: 160px; font-size: 12px; color: var(--text-dim); flex-shrink: 0; }}
  .gauge-bar {{ flex: 1; height: 6px; background: var(--border); border-radius: 3px; overflow: hidden; }}
  .gauge-fill {{ height: 100%; border-radius: 3px; transition: width 0.8s ease; }}
  .gauge-score {{ width: 40px; font-size: 12px; font-family: var(--mono); text-align: right; flex-shrink: 0; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(480px, 1fr)); gap: 24px; margin-bottom: 24px; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 24px; }}
  .card h3 {{ font-size: 14px; font-weight: 700; margin-bottom: 18px; display: flex; align-items: center; gap: 8px; color: var(--accent); letter-spacing: 0.5px; text-transform: uppercase; }}
  .finding-item {{ display: flex; align-items: flex-start; gap: 10px; padding: 10px 12px; border-radius: 8px; margin-bottom: 8px; font-size: 13px; }}
  .finding-item.red {{ background: #ef444410; border-left: 3px solid #ef4444; }}
  .finding-item.green {{ background: #00c89610; border-left: 3px solid #00c896; }}
  .finding-icon {{ font-size: 14px; flex-shrink: 0; margin-top: 1px; }}
  code.fix {{ display: block; margin-top: 4px; font-family: var(--mono); font-size: 11px; color: var(--text-dim); }}
  .status-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }}
  .status-item {{ background: var(--surface2); border-radius: 8px; padding: 10px 14px; }}
  .status-item label {{ font-size: 10px; color: var(--text-dim); font-family: var(--mono); display: block; margin-bottom: 4px; }}
  .status-item .val {{ font-size: 13px; font-family: var(--mono); }}
  .val.good {{ color: #00c896; }}
  .val.bad {{ color: #ef4444; }}
  .val.warn {{ color: #f59e0b; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; padding: 10px 12px; font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: var(--text-dim); border-bottom: 1px solid var(--border); font-family: var(--mono); }}
  td {{ padding: 10px 12px; border-bottom: 1px solid var(--border)10; font-family: var(--mono); vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: var(--surface2); }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 10px; font-weight: 700; letter-spacing: 1px; color: white; font-family: var(--mono); }}
  .port-badge {{ display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px; border-radius: 6px; color: white; font-family: var(--mono); font-size: 13px; margin: 4px; }}
  .port-badge small {{ font-size: 10px; opacity: 0.8; }}
  .rec-item {{ display: flex; align-items: center; gap: 12px; padding: 12px; background: var(--surface2); border-radius: 8px; margin-bottom: 8px; font-size: 13px; }}
  .full-width {{ margin-bottom: 24px; }}
  .empty-state {{ color: var(--text-dim); font-size: 13px; font-family: var(--mono); padding: 12px; }}
  footer {{ margin-top: 48px; text-align: center; color: var(--text-dim); font-size: 12px; font-family: var(--mono); border-top: 1px solid var(--border); padding-top: 24px; }}
  @media (max-width: 600px) {{
    .grid-2 {{ grid-template-columns: 1fr; }}
    .score-hero {{ flex-direction: column; }}
  }}
</style>
</head>
<body>
<div class="noise"></div>
<div class="container">
  <header>
    <div class="header-top">
      <div class="logo">
        <div class="logo-icon">🔐</div>
        <div class="logo-text">
          <h1>ODOO SECURITY SCANNER</h1>
          <p>v2.0 — Automated Security Framework</p>
        </div>
      </div>
      <div class="risk-badge" style="color:{level_color};border-color:{level_color}">
        {level} RISK
      </div>
    </div>
    <div class="meta-grid">
      <div class="meta-item"><label>Target URL</label><value>{data.get('target_url')}</value></div>
      <div class="meta-item"><label>Domain</label><value>{data.get('domain')}</value></div>
      <div class="meta-item"><label>IP Address</label><value>{data.get('ip', 'N/A')}</value></div>
      <div class="meta-item"><label>Scan Timestamp</label><value>{data.get('scan_timestamp')}</value></div>
      <div class="meta-item"><label>Odoo Version</label><value>{odoo.get('version', 'Not detected')}</value></div>
      <div class="meta-item"><label>HTTP Status</label><value>{headers.get('status_code', 'N/A')}</value></div>
    </div>
  </header>

  <div class="score-hero">
    <div class="score-circle">
      <span class="number">{total:.1f}</span>
      <span class="denom">/10</span>
    </div>
    <div class="score-details">
      <h2>Security Risk Breakdown</h2>
      {gauges}
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <h3>🔌 Port Exposure</h3>
      <div>{''.join([open_ports_html]) if open_ports_html else '<p class="empty-state">No open ports detected</p>'}</div>
    </div>
    <div class="card">
      <h3>🔒 SSL / TLS Status</h3>
      <div class="status-grid">
        <div class="status-item"><label>SSL Configured</label><span class="val {'good' if ssl_data.get('configured') else 'bad'}">{('Yes ✓' if ssl_data.get('configured') else 'No ✗')}</span></div>
        <div class="status-item"><label>TLS Version</label><span class="val {'good' if ssl_data.get('tls_version') else 'warn'}">{ssl_data.get('tls_version', 'N/A')}</span></div>
        <div class="status-item"><label>Self-Signed</label><span class="val {'bad' if ssl_data.get('self_signed') else 'good'}">{('Yes ✗' if ssl_data.get('self_signed') else 'No ✓')}</span></div>
        <div class="status-item"><label>Days Remaining</label><span class="val {'good' if (ssl_data.get('days_remaining') or 0) > 30 else 'bad'}">{ssl_data.get('days_remaining', 'N/A')}</span></div>
        <div class="status-item"><label>Issuer</label><span class="val">{ssl_data.get('issuer', 'N/A')}</span></div>
        <div class="status-item"><label>Expired</label><span class="val {'bad' if ssl_data.get('expired') else 'good'}">{('Yes ✗' if ssl_data.get('expired') else 'No ✓')}</span></div>
      </div>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <h3>🛡 Missing Security Headers</h3>
      {missing_headers if missing_headers else '<p class="empty-state">✓ All security headers present!</p>'}
    </div>
    <div class="card">
      <h3>✅ Present Security Headers</h3>
      {present_headers if present_headers else '<p class="empty-state">No security headers detected.</p>'}
    </div>
  </div>

  <div class="card full-width">
    <h3>🔍 Odoo-Specific Findings</h3>
    <div class="status-grid" style="margin-bottom:16px">
      <div class="status-item"><label>DB Manager Exposed</label><span class="val {'bad' if odoo.get('db_manager_exposed') else 'good'}">{('YES — CRITICAL ✗' if odoo.get('db_manager_exposed') else 'Protected ✓')}</span></div>
      <div class="status-item"><label>DB List Exposed</label><span class="val {'bad' if odoo.get('db_list_exposed') else 'good'}">{('YES ✗' if odoo.get('db_list_exposed') else 'Hidden ✓')}</span></div>
      <div class="status-item"><label>XML-RPC Exposed</label><span class="val {'warn' if odoo.get('xmlrpc_exposed') else 'good'}">{('Accessible ⚠' if odoo.get('xmlrpc_exposed') else 'Protected ✓')}</span></div>
      <div class="status-item"><label>Rate Limiting</label><span class="val {'good' if odoo.get('rate_limited') else 'bad'}">{('Enabled ✓' if odoo.get('rate_limited') else 'Not detected ✗')}</span></div>
      <div class="status-item"><label>Version Exposed</label><span class="val {'warn' if odoo.get('version_exposed') else 'good'}">{('Yes ⚠' if odoo.get('version_exposed') else 'Hidden ✓')}</span></div>
      <div class="status-item"><label>Installed Apps</label><span class="val">{', '.join(odoo.get('installed_apps', [])) or 'None detected'}</span></div>
    </div>
    {f'<h4 style="font-size:12px;color:var(--text-dim);margin-bottom:10px;font-family:var(--mono)">ACCESSIBLE ENDPOINTS</h4><table><thead><tr><th>Path</th><th>Name</th><th>Severity</th><th>Status</th></tr></thead><tbody>{endpoint_rows}</tbody></table>' if endpoint_rows else ''}
  </div>

  {f'<div class="card full-width"><h3>⚠ Known CVE Vulnerabilities</h3><p style="font-size:12px;color:var(--text-dim);margin-bottom:16px;font-family:var(--mono)">Found {len(cves.get("cves",[]))} known CVEs for Odoo {odoo.get("version","Unknown")}</p><table><thead><tr><th>Severity</th><th>CVE ID</th><th>CVSS</th><th>Description</th></tr></thead><tbody>' + cve_rows + '</tbody></table></div>' if cves.get('cves') else ''}

  <div class="card full-width">
    <h3>💡 Recommendations</h3>
    {rec_items if rec_items else '<p class="empty-state">✓ No critical issues found!</p>'}
  </div>

  <footer>
    Generated by Odoo Security Scanner v2.0 — {data.get('scan_timestamp')} — For authorized testing only
  </footer>
</div>
</body>
</html>"""

    with open(path, 'w') as f:
        f.write(html)
    return path
