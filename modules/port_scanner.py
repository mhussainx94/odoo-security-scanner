"""Port Scanner Module"""
import socket
import subprocess
from .colors import Colors

COMMON_PORTS = [80, 443, 8069, 8070, 8071, 8072, 22, 3306, 5432, 5984, 8080, 8443]
DANGEROUS_PORTS = {
    22: "SSH - Remote access risk",
    3306: "MySQL - Database exposed",
    5432: "PostgreSQL - Database exposed",
    5984: "CouchDB - NoSQL database exposed",
    8080: "HTTP Alt - Potential admin panel"
}

def scan_ports(ip):
    open_ports = []
    port_details = {}

    try:
        nmap_cmd = f"nmap -Pn -p {','.join(map(str, COMMON_PORTS))} --open {ip}"
        result = subprocess.run(nmap_cmd.split(), capture_output=True, text=True, timeout=30)
        for line in result.stdout.split('\n'):
            if '/tcp' in line and 'open' in line:
                port = int(line.split('/')[0].strip())
                service = line.split()[-1] if len(line.split()) > 2 else 'unknown'
                open_ports.append(port)
                port_details[port] = service
    except (subprocess.TimeoutExpired, FileNotFoundError):
        print(f"  {Colors.YELLOW}nmap not available, using socket scan...{Colors.NC}")
        for port in COMMON_PORTS:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports.append(port)
                    port_details[port] = 'open'
                sock.close()
            except Exception:
                pass

    return open_ports, port_details
