# 🔐 Odoo Security Scanner v2.0

> **Automated security assessment framework for Odoo web applications**  
> Modular · Fast · Multi-format Reports · CVE-Aware

---

## 📌 Overview

Odoo Security Scanner v2.0 is a professional-grade security auditing tool built specifically for Odoo ERP deployments. It performs deep reconnaissance across network exposure, SSL/TLS configuration, HTTP security headers, Odoo-specific endpoint risks, authentication hardening, and known CVE vulnerabilities — then generates actionable reports in JSON, TXT, and HTML formats.

Built for **security researchers**, **penetration testers**, **system administrators**, and **Odoo developers** who need a fast, reliable way to assess the security posture of an Odoo instance.

> ⚠️ **Authorized use only.** Do not scan systems without explicit permission.

---

## ✨ Features

### 🔌 Port Scanner
- Scans common ports (22, 80, 443, 3306, 5432, 8069, 8072, etc.)
- Flags dangerous exposed services (SSH, MySQL, PostgreSQL)
- Risk-scores each finding

### 🔒 SSL / TLS Analysis
- Detects SSL configuration, TLS version in use
- Checks for expired, self-signed, or misconfigured certificates
- Reports certificate issuer and days remaining

### 🛡 HTTP Security Headers
- Detects presence/absence of critical headers (HSTS, CSP, X-Frame-Options, etc.)
- Checks for server version leakage via `Server` and `X-Powered-By` headers
- Audits cookie security flags (Secure, HttpOnly, SameSite)
- Provides specific fix recommendations per missing header

### 🔍 Odoo-Specific Security Checks
- Detects Odoo installation and version (from HTML, API, and response patterns)
- Checks if **Database Manager** (`/web/database/manager`) is publicly accessible
- Checks if **Database List API** is exposing database names
- Tests **XML-RPC** endpoint accessibility
- Detects **rate limiting** on the login endpoint
- Scans 12+ sensitive Odoo endpoints with severity ratings
- Detects installed apps (eCommerce, Blog/CMS)
- Parses `robots.txt` for sensitive path disclosures

### 🔑 Authentication Security
- Tests login page for CAPTCHA protection
- Simulates 5 rapid failed login attempts to detect rate limiting
- Checks for account lockout policy
- Tests 5 common default credential pairs (admin:admin, etc.)
- Reports found credentials with masked output

### ⚠️ CVE Vulnerability Lookup
- Matches detected Odoo version against a local CVE database
- Reports CVE ID, CVSS score, severity, description, and fix version
- Supports CRITICAL, HIGH, MEDIUM, and LOW severity classifications

### ⚡ Availability & Response Check
- Measures response time and classifies performance
- Detects non-200 HTTP responses

### 📊 Risk Analysis & Recommendations
- Calculates per-category risk scores (0–10 scale)
- Computes weighted overall risk score
- Classifies risk level: 🟢 LOW / 🟡 MEDIUM / 🔴 HIGH / 🚨 CRITICAL
- Generates prioritized recommendations (CRITICAL → IMPORTANT → RECOMMENDED)

### 💾 Multi-Format Report Generation
| Format | Contents |
|--------|----------|
| **JSON** | Full structured scan data for integration/automation |
| **TXT**  | Clean human-readable summary report |
| **HTML** | Professional dark-themed interactive report with gauges, tables, and CVE listings |

---

## 📁 Project Structure

```
odoo-security-scanner/
│
├── app.py                      # Web UI entry point (Flask)
├── odoo_scanner.py             # CLI entry point
│
├── modules/
│   ├── __init__.py
│   ├── base.py                 # Base module with shared utilities
│   ├── colors.py               # Terminal color constants
│   ├── port_scanner.py         # Port scanning module
│   ├── ssl_checker.py          # SSL/TLS analysis module
│   ├── header_checker.py       # HTTP security headers module
│   ├── odoo_detector.py        # Odoo-specific detection module
│   ├── auth_checker.py         # Authentication security module
│   ├── cve_lookup.py           # CVE database lookup module
│   └── report_generator.py     # JSON / TXT / HTML report generator
│
├── data/
│   └── odoo_cves.json          # Local CVE database for Odoo versions
│
├── templates/                  # Flask HTML templates (web UI)
├── static/                     # Static assets for web UI
├── reports/                    # Generated scan reports (auto-created)
├── screenshots/                # Tool screenshots
│
├── targets_example.txt         # Example batch targets file
├── requirements.txt            # Python dependencies
├── .gitignore
└── README.md
```

---

## ⚙️ Installation

**Clone the repository:**
```bash
git clone https://github.com/mhussainx94/odoo-security-scanner.git
cd odoo-security-scanner
```

**Install dependencies:**
```bash
pip install -r requirements.txt
```

> Requires **Python 3.8+**

---

## 🚀 Usage

### Single Target Scan
```bash
python3 odoo_scanner.py https://demo.odoo.com
```

### Scan with Custom Output Directory
```bash
python3 odoo_scanner.py http://192.168.1.100:8069 --output /tmp/reports
```

### Quiet Mode (no console output)
```bash
python3 odoo_scanner.py https://myodoo.com --quiet
```

### Hide Fix Suggestions
```bash
python3 odoo_scanner.py https://myodoo.com --no-verbose
```

### Batch Scan (Multiple Targets)
```bash
python3 odoo_scanner.py --targets targets_example.txt --output results/
```

**targets_example.txt format:**
```
# One target per line, lines starting with # are ignored
https://odoo1.example.com
https://odoo2.example.com
http://192.168.1.100:8069
```

---

## 📤 Output

After each scan, three report files are saved to the output directory:

```
reports/
├── odoo_scan_20260525_143000.json   # Full structured data
├── odoo_scan_20260525_143000.txt    # Human-readable summary
└── odoo_scan_20260525_143000.html   # Interactive visual report
```

The HTML report includes:
- Overall risk score with visual gauge
- Per-category score breakdowns
- Port exposure map
- SSL/TLS certificate details
- Missing/present security headers with fix hints
- Odoo endpoint exposure table
- CVE vulnerability table with CVSS scores
- Prioritized recommendations

---

## 📊 Risk Scoring

Each category is scored from **0 (safe) to 10 (critical)**. The overall score is the average across all categories:

| Score Range | Risk Level |
|-------------|------------|
| 0.0 – 2.5   | 🟢 LOW      |
| 2.6 – 5.0   | 🟡 MEDIUM   |
| 5.1 – 7.5   | 🔴 HIGH     |
| 7.6 – 10.0  | 🚨 CRITICAL |

---

## 🛡 Security Disclaimer

This tool is intended **for educational purposes and authorized security testing only**.

- Only scan systems you own or have explicit written permission to test.
- The author is not responsible for any misuse of this tool.
- Default credential testing and rate-limit probing are invasive — use responsibly.

---

## 👤 Author

**Muhammad Hussain**  
Cybersecurity Student  
GitHub: [github.com/mhussainx94](https://github.com/mhussainx94)

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
