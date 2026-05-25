#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════╗
║         ODOO SECURITY SCANNER v2.0                       ║
║         Advanced Security Framework for Odoo             ║
║         Author: Muhammad Hussain                         ║
║         GitHub: github.com/mhussainx94                  ║
╚═══════════════════════════════════════════════════════════╝

Usage:
  python3 odoo_scanner.py <target_url> [options]

Examples:
  python3 odoo_scanner.py https://demo.odoo.com
  python3 odoo_scanner.py http://192.168.1.100:8069
  python3 odoo_scanner.py https://myodoo.com --output /tmp/reports
  python3 odoo_scanner.py https://myodoo.com --quiet
  python3 odoo_scanner.py --targets targets.txt
"""

import sys
import os
import socket
import json
import argparse
import warnings
from datetime import datetime
from urllib.parse import urlparse

warnings.filterwarnings('ignore', message='Unverified HTTPS request')

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.colors import Colors
from modules.port_scanner import scan_ports, DANGEROUS_PORTS
from modules.ssl_checker import check_ssl
from modules.header_checker import check_headers
from modules.odoo_detector import detect_odoo
from modules.cve_lookup import lookup_cves
from modules.report_generator import generate_json, generate_txt, generate_html


class OdooSecurityScanner:
    def __init__(self, target_url, output_dir='reports', verbose=True, quiet=False):
        self.target_url = target_url.rstrip('/')
        if not self.target_url.startswith(('http://', 'https://')):
            self.target_url = 'http://' + self.target_url
        self.parsed = urlparse(self.target_url)
        self.domain = self.parsed.netloc.split(':')[0]
        self.port = self.parsed.port or (443 if self.parsed.scheme == 'https' else 80)
        self.ip = None
        self.output_dir = output_dir
        self.verbose = verbose
        self.quiet = quiet
        self.scan_data = {}
        self.scores = {}

    # ─────────────── PRINT HELPERS ───────────────

    def p(self, msg, color='', end='\n'):
        if not self.quiet:
            print(f"{color}{msg}{Colors.NC}", end=end)

    def section(self, title):
        if not self.quiet:
            print(f"\n{Colors.BLUE}{Colors.BOLD}{'━'*62}{Colors.NC}")
            print(f"{Colors.BLUE}{Colors.BOLD}  {title}{Colors.NC}")
            print(f"{Colors.BLUE}{Colors.BOLD}{'━'*62}{Colors.NC}\n")

    def ok(self, msg):  self.p(f"  {Colors.GREEN}✓{Colors.NC} {msg}")
    def warn(self, msg): self.p(f"  {Colors.YELLOW}⚠{Colors.NC} {msg}")
    def err(self, msg):  self.p(f"  {Colors.RED}✗{Colors.NC} {msg}")
    def info(self, msg): self.p(f"  {Colors.CYAN}ℹ{Colors.NC} {msg}")

    # ─────────────── BANNER ───────────────

    def banner(self):
        if self.quiet:
            return
        print(f"{Colors.BLUE}{Colors.BOLD}")
        print("╔═══════════════════════════════════════════════════════════════╗")
        print("║                                                               ║")
        print("║   ██████╗ ██████╗  ██████╗  ██████╗   ██████╗ ███████╗      ║")
        print("║  ██╔═══██╗██╔══██╗██╔═══██╗██╔═══██╗ ██╔═══██╗╚════██║      ║")
        print("║  ██║   ██║██║  ██║██║   ██║██║   ██║ ██║   ██║    ██╔╝      ║")
        print("║  ██║   ██║██║  ██║██║   ██║██║   ██║ ██║   ██║   ██╔╝       ║")
        print("║  ╚██████╔╝██████╔╝╚██████╔╝╚██████╔╝ ╚██████╔╝  ██║         ║")
        print("║   ╚═════╝ ╚═════╝  ╚═════╝  ╚═════╝   ╚═════╝   ╚═╝         ║")
        print("║                                                               ║")
        print("║        ADVANCED SECURITY SCANNER v2.0                        ║")
        print("║        github.com/mhussainx94/odoo-security-scanner          ║")
        print("║                                                               ║")
        print("╚═══════════════════════════════════════════════════════════════╝")
        print(f"{Colors.NC}\n")

    # ─────────────── RESOLVE IP ───────────────

    def resolve_ip(self):
        try:
            self.ip = socket.gethostbyname(self.domain)
            self.ok(f"Resolved {self.domain} → {Colors.CYAN}{self.ip}{Colors.NC}")
            return True
        except socket.gaierror:
            self.err(f"Could not resolve domain: {self.domain}")
            return False

    # ─────────────── PORTS ───────────────

    def run_port_scan(self):
        self.section("🔌  PORT SCANNING")
        self.p(f"  Scanning {len([80,443,8069,8070,8071,8072,22,3306,5432,5984,8080,8443])} common ports on {self.ip}...\n")

        open_ports, port_details = scan_ports(self.ip)

        if open_ports:
            self.ok(f"Open ports: {Colors.CYAN}{', '.join(map(str, open_ports))}{Colors.NC}")
            for p in open_ports:
                if p in DANGEROUS_PORTS:
                    self.warn(f"Port {Colors.BOLD}{p}{Colors.NC} — {DANGEROUS_PORTS[p]}")
                else:
                    self.info(f"Port {p} — {port_details.get(p, 'open')}")
        else:
            self.warn("No open ports detected (host may be filtering scans)")

        dangerous_count = sum(1 for p in open_ports if p in DANGEROUS_PORTS)
        if dangerous_count >= 3:
            score = min(6 + dangerous_count, 10)
        elif dangerous_count > 0:
            score = 4 + dangerous_count
        elif len(open_ports) <= 2:
            score = 2
        else:
            score = 3

        self.scores['port'] = score
        self.scan_data['ports'] = {'open_ports': open_ports, 'port_details': port_details, 'score': score}
        self.p(f"\n  {Colors.BOLD}Port Risk Score:{Colors.NC} {self._score_str(score)}")

    # ─────────────── SSL ───────────────

    def run_ssl_check(self):
        self.section("🔒  SSL / TLS ANALYSIS")
        result = check_ssl(self.domain, self.port, self.parsed.scheme)

        if self.parsed.scheme != 'https':
            self.err("HTTPS not configured — site is using plain HTTP (all traffic unencrypted)")
        elif result.get('configured'):
            self.ok(f"SSL Certificate found — Issuer: {Colors.CYAN}{result.get('issuer', 'Unknown')}{Colors.NC}")
            self.info(f"TLS Version: {result.get('tls_version', 'Unknown')}")
            self.info(f"Cipher: {result.get('cipher', 'Unknown')}")
            days = result.get('days_remaining')
            if result.get('expired'):
                self.err("Certificate is EXPIRED!")
            elif days is not None and days < 7:
                self.err(f"Certificate expires in {days} days — URGENT renewal needed!")
            elif days is not None and days < 30:
                self.warn(f"Certificate expires in {days} days")
            else:
                self.ok(f"Certificate valid for {days} days")
            if result.get('self_signed'):
                self.warn("Self-signed certificate detected (not trusted by browsers)")
            if result.get('deprecated_protocol'):
                self.warn(f"Deprecated TLS protocol in use: {result.get('tls_version')}")
            if result.get('weak_ciphers'):
                self.warn(f"Weak cipher suites detected: {', '.join(result['weak_ciphers'])}")
        else:
            self.err(f"SSL error: {result.get('error', 'Unknown error')}")

        self.scores['ssl'] = result['score']
        self.scan_data['ssl'] = result
        self.p(f"\n  {Colors.BOLD}SSL Risk Score:{Colors.NC} {self._score_str(result['score'])}")

    # ─────────────── HEADERS ───────────────

    def run_header_check(self):
        self.section("🛡  HTTP SECURITY HEADERS")
        result = check_headers(self.target_url)

        if result.get('present'):
            self.p(f"  {Colors.GREEN}Present headers ({len(result['present'])}):{Colors.NC}")
            for h in result['present']:
                self.ok(f"{h['name']}")

        if result.get('missing'):
            self.p(f"\n  {Colors.RED}Missing headers ({len(result['missing'])}):{Colors.NC}")
            for h in result['missing']:
                self.err(f"{h['name']} — {h['description']}")
                if self.verbose:
                    self.p(f"       Fix: {Colors.DIM}{h['fix']}{Colors.NC}")

        if result.get('server_exposed'):
            self.warn(f"Server header leaks version info: {Colors.YELLOW}{result['server_exposed']}{Colors.NC}")
        if result.get('x_powered_by'):
            self.warn(f"X-Powered-By header exposed: {result['x_powered_by']}")

        if result.get('cookies'):
            self.p(f"\n  {Colors.BOLD}Cookie Security:{Colors.NC}")
            for cookie in result['cookies']:
                if cookie.get('issues'):
                    self.warn(f"Cookie '{cookie['name']}': {', '.join(cookie['issues'])}")
                else:
                    self.ok(f"Cookie '{cookie['name']}' — secure flags set")

        self.scores['headers'] = result['score']
        self.scan_data['headers'] = result
        self.p(f"\n  {Colors.BOLD}Headers Risk Score:{Colors.NC} {self._score_str(result['score'])}")

    # ─────────────── ODOO DETECTION ───────────────

    def run_odoo_detection(self):
        self.section("🔍  ODOO-SPECIFIC SECURITY CHECKS")

        result = detect_odoo(self.target_url)

        if result.get('is_odoo'):
            self.ok("Odoo installation confirmed")
        else:
            self.warn("Could not confirm Odoo installation")

        if result.get('version'):
            self.info(f"Detected Version: {Colors.CYAN}{result['version']}{Colors.NC}")
            v = result['version']
            try:
                major = int(v.split('.')[0])
                if major >= 17:
                    self.ok("Running recent Odoo version (17+)")
                elif major == 16:
                    self.warn("Odoo 16 — update to 17 recommended")
                else:
                    self.err(f"Outdated version {v} — multiple known vulnerabilities exist")
            except Exception:
                pass
        else:
            self.ok("Version not exposed (good security practice)")

        # Critical checks
        self.p(f"\n  {Colors.BOLD}Critical Endpoint Checks:{Colors.NC}")
        if result.get('db_manager_exposed'):
            self.err("Database Manager (/web/database/manager) is PUBLICLY ACCESSIBLE")
            self.p(f"       {Colors.DIM}→ Restrict access via Nginx/Apache or set db_filter in odoo.conf{Colors.NC}")
        else:
            self.ok("Database Manager is protected")

        if result.get('db_list_exposed'):
            self.err("Database list API exposed — database names are enumerable")
        else:
            self.ok("Database list API is protected")

        if result.get('xmlrpc_exposed'):
            self.warn("XML-RPC endpoints accessible (/xmlrpc/2/common, /xmlrpc/2/object)")
            self.p(f"       {Colors.DIM}→ Restrict to internal IPs if external XML-RPC not needed{Colors.NC}")
        else:
            self.ok("XML-RPC endpoints are restricted")

        if result.get('rate_limited') is False:
            self.warn("No rate limiting detected on /web/login — brute-force attacks possible")
        elif result.get('rate_limited'):
            self.ok("Rate limiting is active on login endpoint")

        # Accessible endpoints
        if result.get('accessible_endpoints'):
            self.p(f"\n  {Colors.BOLD}Accessible Endpoints:{Colors.NC}")
            for ep in result['accessible_endpoints']:
                if ep['severity'] == 'CRITICAL':
                    self.err(f"[{ep['severity']}] {ep['path']} — {ep['name']}")
                elif ep['severity'] == 'HIGH':
                    self.warn(f"[{ep['severity']}] {ep['path']} — {ep['name']}")
                else:
                    self.info(f"[{ep['severity']}] {ep['path']} — {ep['name']}")

        if result.get('robots_txt'):
            self.info("robots.txt found — review for sensitive path disclosures")
            if self.verbose:
                self.p(f"       {Colors.DIM}{result['robots_txt'][:200]}{Colors.NC}")

        if result.get('installed_apps'):
            self.info(f"Detected installed apps: {', '.join(result['installed_apps'])}")

        self.scores['odoo'] = result['score']
        self.scan_data['odoo'] = result
        self.p(f"\n  {Colors.BOLD}Odoo Risk Score:{Colors.NC} {self._score_str(result['score'])}")

    # ─────────────── CVE LOOKUP ───────────────

    def run_cve_lookup(self):
        self.section("⚠  CVE VULNERABILITY LOOKUP")
        version = self.scan_data.get('odoo', {}).get('version')

        if not version:
            self.warn("Version not detected — skipping CVE lookup")
            self.scores['cve'] = 0
            self.scan_data['cves'] = {'cves': [], 'score': 0}
            return

        result = lookup_cves(version)
        cves = result.get('cves', [])

        if not cves:
            self.ok(f"No known CVEs found for Odoo {version} in local database")
        else:
            self.err(f"Found {len(cves)} known CVE(s) for Odoo {version}:")
            for cve in cves:
                sev = cve['severity']
                color = Colors.RED if sev in ('CRITICAL', 'HIGH') else Colors.YELLOW
                self.p(f"    {color}[{sev}]{Colors.NC} {Colors.BOLD}{cve['id']}{Colors.NC} "
                       f"(CVSS: {cve['cvss']}) — {cve['description']}")
                self.p(f"           Fix in: {cve.get('fix_version', 'N/A')}")

        self.scores['cve'] = result['score']
        self.scan_data['cves'] = result
        self.p(f"\n  {Colors.BOLD}CVE Risk Score:{Colors.NC} {self._score_str(result['score'])}")

    # ─────────────── AVAILABILITY ───────────────

    def run_availability_check(self):
        self.section("⚡  AVAILABILITY & RESPONSE")
        import requests
        from requests.exceptions import RequestException
        try:
            start = datetime.now()
            resp = requests.get(self.target_url, timeout=10, verify=False)
            ms = int((datetime.now() - start).total_seconds() * 1000)
            self.ok(f"Site reachable — HTTP {resp.status_code}")
            self.info(f"Response time: {ms}ms")
            if ms < 500:
                self.ok("Response time is excellent")
            elif ms < 2000:
                self.warn(f"Response time is moderate ({ms}ms)")
            else:
                self.warn(f"Response time is slow ({ms}ms) — possible performance issue")
            score = 1 if resp.status_code in [200, 303, 302] else 3
            self.scan_data['availability'] = {'status_code': resp.status_code, 'response_ms': ms, 'score': score}
            self.scores['response'] = score
        except RequestException as e:
            self.err(f"Site not responding: {e}")
            self.scores['response'] = 8
            self.scan_data['availability'] = {'score': 8, 'error': str(e)}
        self.p(f"\n  {Colors.BOLD}Availability Score:{Colors.NC} {self._score_str(self.scores['response'])}")

    # ─────────────── FINAL ANALYSIS ───────────────

    def analyze_and_recommend(self):
        self.section("📊  RISK ANALYSIS & RECOMMENDATIONS")

        total = sum(self.scores.values()) / len(self.scores)
        if total <= 2.5:
            level, color, emoji = 'LOW', Colors.GREEN, '🟢'
        elif total <= 5.0:
            level, color, emoji = 'MEDIUM', Colors.YELLOW, '🟡'
        elif total <= 7.5:
            level, color, emoji = 'HIGH', Colors.RED, '🔴'
        else:
            level, color, emoji = 'CRITICAL', Colors.RED, '🚨'

        self.scan_data['total_score'] = round(total, 2)
        self.scan_data['risk_level'] = level

        # Individual scores
        labels = {
            'port': '🔌 Port Security',
            'ssl': '🔒 SSL/TLS',
            'headers': '🛡 HTTP Headers',
            'odoo': '🔍 Odoo Services',
            'cve': '⚠ CVE Risk',
            'response': '⚡ Availability'
        }
        for k, label in labels.items():
            s = self.scores.get(k, 0)
            bar_fill = '█' * s + '░' * (10 - s)
            bar_color = Colors.GREEN if s <= 3 else Colors.YELLOW if s <= 6 else Colors.RED
            self.p(f"  {label:30} {bar_color}{bar_fill}{Colors.NC} {s}/10")

        self.p(f"\n{'═'*65}")
        self.p(f"  {Colors.BOLD}OVERALL RISK SCORE:{Colors.NC} {color}{Colors.BOLD}{total:.2f}/10{Colors.NC}")
        self.p(f"  {Colors.BOLD}SECURITY LEVEL:    {Colors.NC} {color}{Colors.BOLD}{emoji}  {level} RISK{Colors.NC}")
        self.p(f"{'═'*65}")

        # Recommendations
        recs = []
        odoo = self.scan_data.get('odoo', {})
        ssl = self.scan_data.get('ssl', {})
        ports = self.scan_data.get('ports', {})
        headers = self.scan_data.get('headers', {})
        cves = self.scan_data.get('cves', {})

        if odoo.get('db_manager_exposed'):
            recs.append('[CRITICAL] Restrict /web/database/manager — disable or IP-whitelist immediately')
        if odoo.get('db_list_exposed'):
            recs.append('[CRITICAL] Disable database list API — add list_db = False in odoo.conf')
        if ssl.get('score', 0) >= 6 or not ssl.get('configured'):
            recs.append('[CRITICAL] Configure a valid SSL/TLS certificate (use Let\'s Encrypt)')
        if ssl.get('expired'):
            recs.append('[CRITICAL] Renew expired SSL certificate immediately')
        if any(p in ports.get('open_ports', []) for p in [3306, 5432, 5984]):
            recs.append('[CRITICAL] Close database ports (3306/5432/5984) from public internet')
        if 22 in ports.get('open_ports', []):
            recs.append('[IMPORTANT] SSH (port 22) is exposed — restrict to VPN/IP-whitelist or change port')
        if odoo.get('rate_limited') is False:
            recs.append('[IMPORTANT] Implement login rate limiting — use fail2ban or Odoo\'s brute-force protection')
        if odoo.get('xmlrpc_exposed'):
            recs.append('[IMPORTANT] Restrict XML-RPC access to internal IPs only')
        if headers.get('score', 0) >= 4:
            recs.append('[IMPORTANT] Add missing security headers: HSTS, CSP, X-Frame-Options')
        if cves.get('cves'):
            recs.append(f'[IMPORTANT] Update Odoo — {len(cves["cves"])} CVEs found for current version')
        if ssl.get('self_signed'):
            recs.append('[RECOMMENDED] Replace self-signed certificate with a CA-signed certificate')
        if ssl.get('deprecated_protocol'):
            recs.append('[RECOMMENDED] Disable deprecated TLS versions (TLS 1.0/1.1)')
        if odoo.get('version_exposed'):
            recs.append('[RECOMMENDED] Hide Odoo version from HTTP responses')

        if recs:
            self.p(f"\n  {Colors.BOLD}Priority Recommendations:{Colors.NC}\n")
            for i, rec in enumerate(recs, 1):
                priority = 'CRITICAL' if '[CRITICAL]' in rec else 'IMPORTANT' if '[IMPORTANT]' in rec else 'RECOMMENDED'
                c = Colors.RED if priority == 'CRITICAL' else Colors.YELLOW if priority == 'IMPORTANT' else Colors.CYAN
                clean = rec.replace('[CRITICAL]', '').replace('[IMPORTANT]', '').replace('[RECOMMENDED]', '').strip()
                self.p(f"  {i:2}. {c}[{priority}]{Colors.NC} {clean}")
        else:
            self.ok("No critical issues found. Security posture is good!")

        self.scan_data['recommendations'] = recs
        self.scan_data['scores'] = self.scores

    # ─────────────── SAVE REPORTS ───────────────

    def save_reports(self):
        self.section("💾  SAVING REPORTS")
        full_data = {
            'target_url': self.target_url,
            'domain': self.domain,
            'ip': self.ip,
            'scan_timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            **self.scan_data
        }

        os.makedirs(self.output_dir, exist_ok=True)
        json_path = generate_json(full_data, self.output_dir)
        txt_path = generate_txt(full_data, self.output_dir)
        html_path = generate_html(full_data, self.output_dir)

        self.ok(f"JSON Report: {Colors.CYAN}{json_path}{Colors.NC}")
        self.ok(f"Text Report: {Colors.CYAN}{txt_path}{Colors.NC}")
        self.ok(f"HTML Report: {Colors.CYAN}{html_path}{Colors.NC}")

        return json_path, txt_path, html_path

    # ─────────────── SCORE HELPER ───────────────

    def _score_str(self, score):
        color = Colors.GREEN if score <= 3 else Colors.YELLOW if score <= 6 else Colors.RED
        return f"{color}{Colors.BOLD}{score}/10{Colors.NC}"

    # ─────────────── MAIN SCAN ───────────────

    def run(self):
        self.banner()
        self.p(f"  {Colors.BOLD}Target:{Colors.NC}      {self.target_url}")
        self.p(f"  {Colors.BOLD}Scan Start:{Colors.NC}  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        self.section("🌐  TARGET RESOLUTION")
        if not self.resolve_ip():
            return False

        self.run_port_scan()
        self.run_ssl_check()
        self.run_header_check()
        self.run_odoo_detection()
        self.run_cve_lookup()
        self.run_availability_check()
        self.analyze_and_recommend()
        self.save_reports()

        self.p(f"\n{Colors.GREEN}{Colors.BOLD}  ✓ Scan complete!{Colors.NC}")
        self.p(f"  {Colors.DIM}Odoo Security Scanner v2.0 — github.com/mhussainx94{Colors.NC}\n")
        return True


# ─────────────── BATCH SCAN ───────────────

def batch_scan(targets_file, output_dir, verbose, quiet):
    try:
        with open(targets_file) as f:
            targets = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    except FileNotFoundError:
        print(f"{Colors.RED}Error: targets file not found: {targets_file}{Colors.NC}")
        sys.exit(1)

    print(f"\n{Colors.CYAN}{Colors.BOLD}Batch Scan — {len(targets)} targets{Colors.NC}\n")
    results = []
    for i, target in enumerate(targets, 1):
        print(f"\n{Colors.BOLD}[{i}/{len(targets)}] Scanning: {target}{Colors.NC}")
        s = OdooSecurityScanner(target, output_dir=output_dir, verbose=verbose, quiet=quiet)
        s.run()
        results.append({
            'target': target,
            'score': s.scan_data.get('total_score', 'N/A'),
            'level': s.scan_data.get('risk_level', 'N/A')
        })

    print(f"\n{Colors.BLUE}{Colors.BOLD}{'═'*50}")
    print("BATCH SCAN SUMMARY")
    print(f"{'═'*50}{Colors.NC}")
    for r in results:
        level = r['level']
        c = Colors.GREEN if level == 'LOW' else Colors.YELLOW if level == 'MEDIUM' else Colors.RED
        print(f"  {r['target']:40} {c}{level}{Colors.NC} ({r['score']}/10)")


# ─────────────── ENTRY POINT ───────────────

def main():
    parser = argparse.ArgumentParser(
        description='Odoo Security Scanner v2.0',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 odoo_scanner.py https://demo.odoo.com
  python3 odoo_scanner.py http://192.168.1.100:8069 --output /tmp/reports
  python3 odoo_scanner.py https://myodoo.com --quiet
  python3 odoo_scanner.py --targets targets.txt --output results/
        """
    )
    parser.add_argument('target', nargs='?', help='Target Odoo URL (e.g. https://demo.odoo.com)')
    parser.add_argument('--targets', metavar='FILE', help='File with list of targets (one per line)')
    parser.add_argument('--output', default='reports', metavar='DIR', help='Output directory for reports (default: reports/)')
    parser.add_argument('--quiet', action='store_true', help='Suppress console output')
    parser.add_argument('--no-verbose', action='store_true', help='Hide fix suggestions')

    args = parser.parse_args()

    if args.targets:
        batch_scan(args.targets, args.output, not args.no_verbose, args.quiet)
    elif args.target:
        scanner = OdooSecurityScanner(
            args.target,
            output_dir=args.output,
            verbose=not args.no_verbose,
            quiet=args.quiet
        )
        scanner.run()
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == '__main__':
    main()
