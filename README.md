# 🔐 Odoo Security Scanner v2.0

> Advanced automated security framework for Odoo ERP deployments

[![Python](https://img.shields.io/badge/Python-3.8+-blue)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Author](https://img.shields.io/badge/Author-Muhammad%20Hussain-purple)](https://github.com/mhussainx94)

---

## ✨ Features

| Module | What it does |
|--------|-------------|
| 🔌 **Port Scanner** | Detects all exposed ports with nmap/socket fallback |
| 🔒 **SSL/TLS Analyzer** | Checks TLS version, cipher suites, expiry, self-signed |
| 🛡 **Security Headers** | 7 headers checked + cookie flag audit |
| 🔍 **Odoo Detector** | Version detection, DB manager, XML-RPC, rate limiting |
| ⚠ **CVE Lookup** | Matches detected version against known CVE database |
| 📊 **HTML Reports** | Professional styled reports with risk scoring |
| 🌐 **Web Dashboard** | Flask UI for running scans and downloading reports |
| 📦 **Batch Scanning** | Scan multiple targets from a file |

---

## 📦 Installation

```bash
git clone https://github.com/mhussainx94/odoo-security-scanner.git
cd odoo-security-scanner
pip install -r requirements.txt
```

---

## 🚀 Usage

### CLI — Single Target
```bash
python3 odoo_scanner.py https://demo.odoo.com
```

### CLI — Custom Output Directory
```bash
python3 odoo_scanner.py https://myodoo.com --output /tmp/reports
```

### CLI — Quiet Mode (no console output)
```bash
python3 odoo_scanner.py https://myodoo.com --quiet
```

### CLI — Batch Scan (multiple targets)
```bash
python3 odoo_scanner.py --targets targets_example.txt --output results/
```

### Web Dashboard
```bash
python3 app.py
# Open http://localhost:5000
```

---

## 📁 Project Structure

```
odoo-security-scanner/
├── odoo_scanner.py          # Main CLI scanner
├── app.py                   # Flask web dashboard
├── requirements.txt
├── targets_example.txt      # Example batch scan file
├── modules/
│   ├── colors.py            # Terminal colors
│   ├── port_scanner.py      # Port scanning
│   ├── ssl_checker.py       # SSL/TLS analysis
│   ├── header_checker.py    # HTTP security headers
│   ├── odoo_detector.py     # Odoo-specific checks
│   ├── cve_lookup.py        # CVE database matching
│   └── report_generator.py  # JSON / TXT / HTML reports
├── data/
│   └── odoo_cves.json       # Local CVE database
└── reports/                 # Auto-generated scan reports
```

---

## 📊 What Gets Checked

### Security Headers (7 checked)
- `X-Frame-Options` — Clickjacking protection
- `X-Content-Type-Options` — MIME sniffing protection
- `Strict-Transport-Security` — Force HTTPS (HSTS)
- `Content-Security-Policy` — XSS & injection protection
- `X-XSS-Protection` — Legacy XSS filter
- `Referrer-Policy` — Referrer data control
- `Permissions-Policy` — Browser feature control

### Odoo-Specific Checks
- `/web/database/manager` — public access detection
- `/web/database/list` — database enumeration
- `/xmlrpc/2/common` and `/xmlrpc/2/object` — XML-RPC exposure
- Login rate limiting detection
- Odoo version fingerprinting
- Installed app enumeration (eCommerce, Blog, etc.)
- `robots.txt` and `sitemap.xml` analysis

### SSL/TLS
- Certificate validity and expiry
- Self-signed detection
- Deprecated protocol detection (TLS 1.0/1.1)
- Weak cipher suite detection
- Issuer verification

---

## 📄 Report Formats

Each scan generates three report formats in `reports/`:
- `odoo_scan_TIMESTAMP.html` — Full styled HTML report
- `odoo_scan_TIMESTAMP.json` — Machine-readable JSON
- `odoo_scan_TIMESTAMP.txt` — Plain text summary

---

## ⚠️ Disclaimer

This tool is intended **for authorized security testing and educational purposes only**.
Do not scan systems you do not own or have explicit written permission to test.
The author is not responsible for any misuse of this tool.

---

## 👤 Author

**Muhammad Hussain** — Cybersecurity Student  
GitHub: [github.com/mhussainx94](https://github.com/mhussainx94)

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.
