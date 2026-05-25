"""HTTP Security Headers Checker"""
import requests
from requests.exceptions import RequestException

SECURITY_HEADERS = {
    'X-Frame-Options': ('Clickjacking protection', 2, 'Add: X-Frame-Options: SAMEORIGIN'),
    'X-Content-Type-Options': ('MIME sniffing protection', 1, 'Add: X-Content-Type-Options: nosniff'),
    'Strict-Transport-Security': ('Force HTTPS (HSTS)', 2, 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains'),
    'Content-Security-Policy': ('XSS & injection protection', 2, "Add: Content-Security-Policy: default-src 'self'"),
    'X-XSS-Protection': ('Legacy XSS filter', 1, 'Add: X-XSS-Protection: 1; mode=block'),
    'Referrer-Policy': ('Referrer data protection', 1, 'Add: Referrer-Policy: strict-origin-when-cross-origin'),
    'Permissions-Policy': ('Browser feature control', 1, 'Add: Permissions-Policy: geolocation=(), microphone=()'),
}

def check_headers(url):
    result = {
        'present': [],
        'missing': [],
        'server_exposed': None,
        'x_powered_by': None,
        'cookies': [],
        'score': 0,
        'all_headers': {}
    }

    try:
        response = requests.get(url, timeout=10, verify=False, allow_redirects=True)
        headers = response.headers
        result['all_headers'] = dict(headers)
        result['status_code'] = response.status_code

        score = 0
        for header, (desc, weight, fix) in SECURITY_HEADERS.items():
            if header in headers:
                result['present'].append({'name': header, 'value': headers[header], 'description': desc})
            else:
                result['missing'].append({'name': header, 'description': desc, 'fix': fix, 'weight': weight})
                score += weight

        if 'Server' in headers:
            result['server_exposed'] = headers['Server']
            score += 1

        if 'X-Powered-By' in headers:
            result['x_powered_by'] = headers['X-Powered-By']
            score += 1

        # Cookie security
        for cookie in response.cookies:
            issues = []
            if not cookie.secure:
                issues.append('Missing Secure flag')
            if not cookie.has_nonstandard_attr('HttpOnly'):
                issues.append('Missing HttpOnly flag')
            if not cookie.has_nonstandard_attr('SameSite'):
                issues.append('Missing SameSite attribute')
            result['cookies'].append({
                'name': cookie.name,
                'secure': cookie.secure,
                'issues': issues
            })
            if issues:
                score += 1

        result['score'] = min(score, 10)

    except RequestException as e:
        result['score'] = 5
        result['error'] = str(e)

    return result
