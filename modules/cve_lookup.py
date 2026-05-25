"""CVE Lookup Module"""
import json
import os

CVE_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', 'odoo_cves.json')

def lookup_cves(version):
    result = {'cves': [], 'critical_count': 0, 'high_count': 0, 'score': 0}
    if not version:
        return result
    try:
        major_minor = '.'.join(version.split('.')[:2])
        with open(CVE_DB_PATH) as f:
            db = json.load(f)
        for cve in db.get('cves', []):
            if major_minor in cve.get('affects_versions', []):
                result['cves'].append(cve)
                if cve['severity'] == 'CRITICAL':
                    result['critical_count'] += 1
                elif cve['severity'] == 'HIGH':
                    result['high_count'] += 1
        score = min(result['critical_count'] * 3 + result['high_count'] * 2, 10)
        result['score'] = score
    except Exception as e:
        result['error'] = str(e)
    return result
