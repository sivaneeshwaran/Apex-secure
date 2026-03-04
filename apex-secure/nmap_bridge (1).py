"""
APEX SECURE — Nmap Bridge Server
=================================
Run this script to enable LIVE Nmap scanning in wifi.html.

Requirements:
  pip install flask flask-cors python-nmap

Usage:
  python nmap_bridge.py              (runs on http://localhost:7474)

The browser will auto-detect this server and use real Nmap data
instead of simulated results. Nmap must be installed on your system:

  Windows: https://nmap.org/download.html
  Linux:   sudo apt install nmap
  macOS:   brew install nmap

IMPORTANT: Run with elevated privileges for SYN (-sS) and OS (-O) scans:
  Windows: Run as Administrator
  Linux:   sudo python nmap_bridge.py
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import nmap
import json
import logging

app = Flask(__name__)
CORS(app, origins=['null', 'file://', 'http://127.0.0.1:*', 'http://localhost:*'])

logging.basicConfig(level=logging.INFO)
log = logging.getLogger('nmap-bridge')

nm = nmap.PortScanner()

# ── Allowed scan flags (safety whitelist) ──
ALLOWED_FLAGS = {
    '-sS', '-sT', '-sU', '-sV', '-O', '-sn', '-sX',
    '-A', '--script vuln', '-sS -sV', '-sV -O'
}

def is_safe_target(target: str) -> bool:
    """Only allow private/link-local ranges for safety."""
    import ipaddress
    try:
        net = ipaddress.ip_network(target.split()[0], strict=False)
        return net.is_private or net.is_link_local or net.is_loopback
    except ValueError:
        return False

@app.route('/ping')
def ping():
    return jsonify({'status': 'ok', 'nmap_version': nm.nmap_version()})

@app.route('/scan', methods=['POST'])
def scan():
    data    = request.json or {}
    target  = data.get('target', '').strip()
    flags   = data.get('flags', '-sV').strip()
    ports   = data.get('ports', '1-1024').strip()

    if not target:
        return jsonify({'error': 'No target specified'}), 400

    if not is_safe_target(target):
        return jsonify({'error': 'Only private IP ranges allowed (192.168.x.x, 10.x.x.x, 172.16-31.x.x)'}), 403

    if flags not in ALLOWED_FLAGS:
        return jsonify({'error': f'Scan flag "{flags}" not in allowed list'}), 403

    try:
        log.info(f'Scanning {target} with flags={flags} ports={ports}')

        # Build arguments
        args = f'{flags} -T4 --open'
        if '-sn' not in flags:
            args += f' -p {ports}'

        nm.scan(hosts=target, arguments=args)

        # Parse results
        result_ports = []
        hosts_up = 0

        for host in nm.all_hosts():
            if nm[host].state() == 'up':
                hosts_up += 1
            for proto in nm[host].all_protocols():
                for port in sorted(nm[host][proto].keys()):
                    info = nm[host][proto][port]
                    result_ports.append({
                        'port':    port,
                        'proto':   proto,
                        'state':   info.get('state', 'unknown'),
                        'service': info.get('name', ''),
                        'version': (info.get('product','') + ' ' + info.get('version','')).strip()
                    })

        return jsonify({
            'live':       True,
            'hosts_up':   hosts_up,
            'hosts_total':len(nm.all_hosts()),
            'ports':      result_ports,
            'command':    nm.command_line(),
            'scan_stats': nm.scanstats(),
        })

    except nmap.PortScannerError as e:
        log.error(f'Nmap error: {e}')
        return jsonify({'error': str(e), 'hint': 'Try running as Administrator/sudo for SYN scans'}), 500
    except Exception as e:
        log.error(f'Unexpected error: {e}')
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print('\n' + '='*55)
    print('  APEX SECURE — Nmap Bridge Server')
    print('  Listening on http://localhost:7474')
    print('  Open wifi.html — it will auto-detect this server')
    print('='*55 + '\n')
    app.run(host='127.0.0.1', port=7474, debug=False)
