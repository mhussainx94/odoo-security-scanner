#!/usr/bin/env python3
"""
Auth Checker Module - Odoo Security Scanner
Tests authentication security: rate limiting, default credentials, lockout policies
"""

import time
import requests
from requests.exceptions import RequestException
from .base import BaseModule, Colors


class AuthChecker(BaseModule):
    """Checks authentication and brute-force protection"""

    COMMON_CREDENTIALS = [
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", "123456"),
        ("admin", "odoo"),
        ("administrator", "admin"),
    ]

    def run(self):
        self.print_section("🔑 AUTHENTICATION SECURITY TEST")

        results = {
            "login_accessible": False,
            "rate_limiting": None,
            "account_lockout": None,
            "default_creds_found": False,
            "found_credentials": None,
            "captcha_detected": False,
            "score": 0
        }

        score = 0

        # Check if login page is accessible
        print(f"  {Colors.BOLD}Login Page Analysis:{Colors.NC}\n")
        try:
            resp = requests.get(
                f"{self.target_url}/web/login",
                timeout=10, verify=False
            )

            if resp.status_code != 200:
                self.warn(f"Login page returned HTTP {resp.status_code}")
                results["score"] = 3
                self.print_score("Auth Risk", 3)
                return results

            results["login_accessible"] = True
            self.info(f"Login page accessible (HTTP {resp.status_code})")

            # Check for CAPTCHA
            if any(x in resp.text.lower() for x in ['captcha', 'recaptcha', 'hcaptcha', 'turnstile']):
                self.success("CAPTCHA detected — brute-force protection present")
                results["captcha_detected"] = True
            else:
                self.warn("No CAPTCHA detected on login page")
                score += 1

        except RequestException as e:
            self.danger(f"Could not reach login page: {str(e)}")
            results["score"] = 2
            self.print_score("Auth Risk", 2)
            return results

        # --- Rate Limiting Test ---
        print(f"\n  {Colors.BOLD}Rate Limiting Test:{Colors.NC}\n")
        print(f"  {Colors.DIM}Sending 5 rapid failed login attempts...{Colors.NC}\n")

        response_times = []
        status_codes = []
        blocked = False

        for i in range(5):
            try:
                start = time.time()
                resp = requests.post(
                    f"{self.target_url}/web/login",
                    data={
                        "login": f"testuser_scan_{i}",
                        "password": "wrongpassword_scan",
                        "db": ""
                    },
                    timeout=10, verify=False, allow_redirects=True
                )
                elapsed = time.time() - start
                response_times.append(elapsed)
                status_codes.append(resp.status_code)

                if resp.status_code == 429:
                    blocked = True
                    break
                if 'too many' in resp.text.lower() or 'blocked' in resp.text.lower():
                    blocked = True
                    break
                if 'locked' in resp.text.lower():
                    results["account_lockout"] = True

                time.sleep(0.3)
            except Exception:
                break

        if blocked or 429 in status_codes:
            self.success("Rate limiting detected — blocked after repeated attempts")
            results["rate_limiting"] = True
        elif results.get("captcha_detected"):
            self.success("CAPTCHA provides brute-force protection")
            results["rate_limiting"] = True
        else:
            self.danger("No rate limiting detected — vulnerable to brute-force attacks!")
            results["rate_limiting"] = False
            score += 4

        if results.get("account_lockout"):
            self.success("Account lockout policy detected")
        else:
            self.warn("Account lockout policy not confirmed")
            score += 1

        # --- Default Credentials Test ---
        print(f"\n  {Colors.BOLD}Default Credentials Check:{Colors.NC}\n")
        print(f"  {Colors.DIM}Testing common default credentials (educational only)...{Colors.NC}\n")

        for username, password in self.COMMON_CREDENTIALS:
            try:
                resp = requests.post(
                    f"{self.target_url}/web/login",
                    data={"login": username, "password": password, "db": ""},
                    timeout=10, verify=False, allow_redirects=True
                )

                # If redirected to /web or /odoo — login succeeded
                if '/web' in resp.url and '/login' not in resp.url:
                    self.danger(f"DEFAULT CREDENTIALS WORK: {username}:{password} — CRITICAL!")
                    results["default_creds_found"] = True
                    results["found_credentials"] = {"username": username, "password": "***"}
                    score += 5
                    break
                else:
                    self.success(f"Credentials {username}:{password[:3]}*** — Rejected")

                time.sleep(0.5)
            except Exception:
                pass

        if not results["default_creds_found"]:
            self.success("No default credentials accepted")

        results["score"] = min(score, 10)
        self.print_score("Auth Risk", results["score"])
        return results
