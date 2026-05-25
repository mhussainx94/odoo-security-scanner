"""SSL/TLS Checker Module"""
import ssl
import socket
from datetime import datetime
from .colors import Colors

WEAK_CIPHERS = ['RC4', 'DES', 'MD5', 'NULL', 'EXPORT', 'anon']
DEPRECATED_PROTOCOLS = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']

def check_ssl(domain, port, scheme):
    result = {
        'configured': False,
        'self_signed': False,
        'expired': False,
        'days_remaining': None,
        'issuer': None,
        'tls_version': None,
        'weak_ciphers': [],
        'deprecated_protocol': False,
        'cert_subject': None,
        'score': 0
    }

    if scheme != 'https':
        result['score'] = 10
        return result

    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                result['configured'] = True
                result['tls_version'] = ssock.version()
                result['cipher'] = ssock.cipher()[0] if ssock.cipher() else None

                # Check expiry
                not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days = (not_after - datetime.now()).days
                result['days_remaining'] = days
                result['expiry_date'] = cert['notAfter']

                if days < 0:
                    result['expired'] = True

                # Check self-signed
                issuer = dict(x[0] for x in cert['issuer'])
                subject = dict(x[0] for x in cert['subject'])
                result['issuer'] = issuer.get('organizationName', issuer.get('commonName', 'Unknown'))
                result['cert_subject'] = subject.get('commonName', 'Unknown')

                if issuer.get('commonName') == subject.get('commonName'):
                    result['self_signed'] = True

                # Check deprecated TLS
                if result['tls_version'] in DEPRECATED_PROTOCOLS:
                    result['deprecated_protocol'] = True

                # Check weak ciphers
                cipher_name = result.get('cipher', '') or ''
                for weak in WEAK_CIPHERS:
                    if weak in cipher_name:
                        result['weak_ciphers'].append(weak)

                # Score
                score = 0
                if result['expired']:
                    score = 10
                elif result['self_signed']:
                    score = 7
                elif days < 7:
                    score = 8
                elif days < 30:
                    score = 5
                else:
                    score = 2
                if result['deprecated_protocol']:
                    score = min(score + 2, 10)
                if result['weak_ciphers']:
                    score = min(score + 2, 10)
                result['score'] = score

    except ssl.SSLCertVerificationError:
        result['score'] = 9
        result['error'] = 'Certificate verification failed'
    except Exception as e:
        result['score'] = 8
        result['error'] = str(e)

    return result
