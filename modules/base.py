#!/usr/bin/env python3
"""
Base Module - Odoo Security Scanner
Shared base class and utilities for all scanner modules
"""


class Colors:
    RED     = '\033[0;31m'
    YELLOW  = '\033[1;33m'
    GREEN   = '\033[0;32m'
    BLUE    = '\033[0;34m'
    CYAN    = '\033[0;36m'
    MAGENTA = '\033[0;35m'
    BOLD    = '\033[1m'
    DIM     = '\033[2m'
    NC      = '\033[0m'


class BaseModule:
    """Base class for all scanner modules"""

    def __init__(self, target_url, domain, ip, port, parsed_url, verbose=False):
        self.target_url = target_url
        self.domain = domain
        self.ip = ip
        self.port = port
        self.parsed_url = parsed_url
        self.verbose = verbose

    def print_section(self, title):
        print(f"\n{Colors.BLUE}{Colors.BOLD}{'━'*62}{Colors.NC}")
        print(f"{Colors.BLUE}{Colors.BOLD}  {title}{Colors.NC}")
        print(f"{Colors.BLUE}{Colors.BOLD}{'━'*62}{Colors.NC}\n")

    def success(self, msg):
        print(f"  {Colors.GREEN}✓ {msg}{Colors.NC}")

    def warn(self, msg):
        print(f"  {Colors.YELLOW}⚠ {msg}{Colors.NC}")

    def danger(self, msg):
        print(f"  {Colors.RED}✗ {msg}{Colors.NC}")

    def info(self, msg):
        print(f"  {Colors.CYAN}ℹ {msg}{Colors.NC}")

    def print_score(self, label, score):
        if score <= 3:
            color = Colors.GREEN
        elif score <= 6:
            color = Colors.YELLOW
        else:
            color = Colors.RED
        print(f"\n  {Colors.BOLD}{label} Score:{Colors.NC} {color}{Colors.BOLD}{score}/10{Colors.NC}")

    def run(self):
        raise NotImplementedError("Each module must implement run()")
