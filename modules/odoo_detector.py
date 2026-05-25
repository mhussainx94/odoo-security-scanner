"""Odoo-Specific Detection Module"""
import re
import json
import requests
from requests.exceptions import RequestException

ODOO_ENDPOINTS = [
    ('/web/database/manager', 'Database Manager', 'CRITICAL'),
    ('/web/login', 'Login Page', 'INFO'),
    ('/web/webclient/version_info', 'Version Info API', 'HIGH'),
    ('/xmlrpc/2/common', 'XML-RPC Common API', 'HIGH'),
    ('/xmlrpc/2/object', 'XML-RPC Object API', 'HIGH'),
    ('/api', 'REST API', 'MEDIUM'),
    ('/web#action=base_setup.action_general_configuration', 'Settings', 'HIGH'),
    ('/odoo/settings', 'Settings (v17)', 'HIGH'),
    ('/robots.txt', 'Robots.txt', 'INFO'),
    ('/sitemap.xml', 'Sitemap', 'INFO'),
    ('/shop', 'eCommerce Shop', 'INFO'),
    ('/blog', 'Blog', 'INFO'),
]

VERSION_PATTERNS = [
    r'data-oe-version=["\x27]([0-9]+\.[0-9]+)',
    r'"server_version":\s*"([0-9]+\.[0-9]+)',
    r'odoo[- /]([0-9]{2}\.[0-9])',
    r'"version":\s*"([0-9]+\.[0-9]+\.[0-9]+)',
    r'release\s+([0-9]+\.[0-9]+)',
]

def detect_odoo(base_url):
    result = {
        'is_odoo': False,
        'version': None,
        'version_exposed': False,
        'accessible_endpoints': [],
        'db_manager_exposed': False,
        'db_list_exposed': False,
        'xmlrpc_exposed': False,
        'robots_txt': None,
        'sitemap': None,
        'installed_apps': [],
        'rate_limited': None,
        'score': 5
    }

    try:
        response = requests.get(base_url, timeout=10, verify=False)
        content = response.text

        if 'odoo' in content.lower() or 'web/webclient' in content.lower():
            result['is_odoo'] = True

        # Version detection
        for pattern in VERSION_PATTERNS:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                result['version'] = match.group(1)
                result['version_exposed'] = True
                break

        # Try version_info endpoint
        if not result['version']:
            try:
                vi_resp = requests.post(
                    f"{base_url}/web/webclient/version_info",
                    json={}, timeout=5, verify=False
                )
                if vi_resp.status_code == 200:
                    data = vi_resp.json()
                    if 'server_version' in data:
                        result['version'] = data['server_version']
                        result['version_exposed'] = True
            except Exception:
                pass

    except RequestException as e:
        result['error'] = str(e)
        return result

    # Check endpoints
    score = 0
    for endpoint, name, severity in ODOO_ENDPOINTS:
        try:
            resp = requests.get(f"{base_url}{endpoint}", timeout=5, verify=False, allow_redirects=False)
            if resp.status_code in [200, 303, 302]:
                result['accessible_endpoints'].append({
                    'path': endpoint, 'name': name,
                    'status': resp.status_code, 'severity': severity
                })
                if endpoint == '/web/database/manager':
                    result['db_manager_exposed'] = True
                    score += 3
                elif endpoint in ['/xmlrpc/2/common', '/xmlrpc/2/object']:
                    result['xmlrpc_exposed'] = True
                    score += 2
                elif endpoint == '/robots.txt':
                    result['robots_txt'] = resp.text[:500]
                elif endpoint == '/sitemap.xml':
                    result['sitemap'] = resp.text[:300]
                elif severity == 'HIGH':
                    score += 1
                # Detect installed apps
                app_map = {'/shop': 'eCommerce', '/blog': 'Blog/CMS'}
                if endpoint in app_map:
                    result['installed_apps'].append(app_map[endpoint])
        except Exception:
            pass

    # Check DB list exposure
    try:
        db_resp = requests.post(
            f"{base_url}/web/database/list",
            json={}, timeout=5, verify=False
        )
        if db_resp.status_code == 200:
            try:
                dbs = db_resp.json()
                if isinstance(dbs, list) and len(dbs) > 0:
                    result['db_list_exposed'] = True
                    result['databases'] = dbs
                    score += 3
            except Exception:
                pass
    except Exception:
        pass

    # Rate limiting check on login
    try:
        failed_attempts = 0
        for _ in range(3):
            lr = requests.post(
                f"{base_url}/web/login",
                data={'login': 'admin', 'password': 'wrongpassword123!@#'},
                timeout=5, verify=False, allow_redirects=False
            )
            if lr.status_code == 429:
                result['rate_limited'] = True
                break
            failed_attempts += 1
        if result['rate_limited'] is None:
            result['rate_limited'] = False
            score += 2
    except Exception:
        pass

    result['score'] = min(score, 10)
    return result
