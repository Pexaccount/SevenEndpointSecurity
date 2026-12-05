"""Mock of the SevenEndPoint LocalHost console -- development harness for Infrasonic/UI.

Serves the UI module statically at /ui/* (same way SevenEndPoint.py does) and answers
the console API with rich sample data so the WebView UI can be verified end-to-end
without starting the real (elevated) protection service.

Run:  python _mock_console.py [port]        (default 26081)
Stop: Ctrl+C
"""
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 26081
CTS = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon',
    '.woff2': 'font/woff2',
}

T0 = time.time()
SETTINGS = {
    'scan_model': 'seven-v3-flash',
    'DefenseMode': False, 'high_sensitivity': True, 'auto_handle': False,
    'enhanced_mode': True, 'realtime_protect': True, 'process_protect': True,
    'file_protect': True, 'file_modify_monitor': False, 'cloud_scan': True,
    'menu_scan': True, 'etw_telemetry': True, 'privacy_enabled': False,
    'edr_protect': True, 'dll_sideload_protect': True, 'policy_autorepair': True,
    'autostart_enabled': True,
}

def ts(offset=0):
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(time.time() - offset))

NOTIFICATIONS = [
    {'title': 'Threat Blocked', 'body': 'Ransomware behavior chain terminated (score 110).',
     'time': ts(40), 'name': 'invoice.exe', 'pid': 4242,
     'path': r'C:\Users\Public\invoice.exe', 'action': 'quarantined'},
    {'title': 'Suspicious Process', 'body': 'Unsigned binary launched from a user-writable path.',
     'time': ts(180), 'name': 'updater.exe', 'pid': 6100,
     'path': r'C:\Users\Administrator\AppData\Local\Temp\updater.exe'},
    {'title': 'DLL Sideload Intercepted', 'body': 'System DLL replica loaded by a non-system process.',
     'time': ts(600), 'name': 'rundll32.exe', 'pid': 3312,
     'path': r'C:\Windows\System32\rundll32.exe', 'action': 'quarantined'},
]
EVENTS = [
    {'time': ts(20), 'source': 'agent', 'action': 'blocked', 'blocked': True,
     'event': 'Process chain terminated', 'detail': 'cmd /c powershell -enc ...', 'pid': 4242, 'score': 110},
    {'time': ts(60), 'source': 'guard', 'action': 'released', 'blocked': False,
     'event': 'File dropped', 'detail': r'C:\Users\Public\notes.txt', 'pid': 6100, 'score': 10},
    {'time': ts(120), 'source': 'agent', 'action': 'reported', 'blocked': False,
     'event': 'Behavior rule matched', 'detail': 'Suspicious DLL load pattern', 'pid': 3312, 'score': 35},
]
INTERCEPTIONS = [
    {'time_str': ts(30), 'type': 'Process Terminate', 'name': 'invoice.exe',
     'path': r'C:\Users\Public\invoice.exe', 'threat_type': 'Ransomware', 'confidence': '98%',
     'action': 'terminated'},
    {'time_str': ts(300), 'type': 'File Quarantine', 'name': 'loader.dll',
     'path': r'C:\Users\Public\loader.dll', 'threat_type': 'Trojan', 'confidence': '91%',
     'action': 'quarantined'},
]
THREATS = [
    {'path': r'C:\Users\Public\dropper.exe', 'tag': 'Threat Tagged', 'time_str': ts(400),
     'alive': False, 'exempt': False},
    {'path': r'C:\Windows\Temp\payload.exe', 'tag': 'Behavior Blocked', 'time_str': ts(900),
     'alive': True, 'exempt': False},
]
CHAINS = [
    {'file': 'chain_4242_20261204_195001.html', 'mtime': ts(500)},
    {'file': 'chain_6100_20261204_194512.html', 'mtime': ts(1400)},
]
LOGS = [
    '[防护] SevenAgent ready (ETW)',
    '[文件] realtime monitor active: C:\\ D:\\',
    '[引擎] model seven-v3-flash loaded',
    '[规则] behavior rules loaded: 1346',
    '[控制台] localhost:26081 (mock harness)',
]


def state():
    return {
        'ok': True,
        'settings': dict(SETTINGS),
        'notifications': NOTIFICATIONS,
        'interceptions': INTERCEPTIONS,
        'events': EVENTS,
        'threats': THREATS,
        'chains': CHAINS,
        'logs': LOGS,
        'ui': {'registered': os.getpid(), 'show_ts': 0, 'module': True, 'port': PORT},
        'stats': {
            'uptime_sec': int(time.time() - T0),
            'notification_count': len(NOTIFICATIONS),
            'interception_count': len(INTERCEPTIONS),
            'event_count': len(EVENTS),
            'released_count': 1,
            'blocked_count': 1,
            'defense_mode': False,
            'protection': {'agent_ready': True, 'agent_pid': 1, 'agent_mode': 'ETW',
                           'native_ok': True, 'realtime': 'active',
                           'file_monitor_alive': True, 'file_protect': 'active'},
            'product': 'SevenEndpointSecurity',
        },
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write('%s %s\n' % (time.strftime('%H:%M:%S'), fmt % args))

    def _json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Access-Control-Allow-Origin', self.headers.get('Origin') or 'null')
        self.send_header('Vary', 'Origin')
        self.end_headers()
        self.wfile.write(data)

    def _file(self, name):
        ext = os.path.splitext(name)[1].lower()
        path = os.path.join(ROOT, name)
        if ext not in CTS or not os.path.isfile(path) or os.path.basename(name) != name:
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        data = open(path, 'rb').read()
        self.send_response(200)
        self.send_header('Content-Type', CTS[ext])
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split('?')[0]
        if p.startswith('/ui/'):
            self._file(os.path.basename(p[4:]))
        elif p.startswith('/icon/'):
            name = os.path.basename(p[6:])
            ext = os.path.splitext(name)[1].lower()
            path = os.path.join(ROOT, '..', '..', 'Icon', name)
            if ext in CTS and os.path.isfile(path):
                data = open(path, 'rb').read()
                self.send_response(200)
                self.send_header('Content-Type', CTS[ext])
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.end_headers()
        elif p == '/api/state':
            self._json(state())
        elif p.startswith('/api/proc'):            self._json({'pid': 4242, 'alive': False, 'name': 'invoice.exe',
                        'path': r'C:\Users\Public\invoice.exe',
                        'cmdline': 'invoice.exe /silent', 'net': []})
        elif p.startswith('/api/chains'):
            self._json({'ok': True, 'pid': 4242, 'chains': CHAINS[:1]})
        elif p == '/':
            self.send_response(302)
            self.send_header('Location', '/ui/index.html')
            self.send_header('Content-Length', '0')
            self.end_headers()
        else:
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header('Access-Control-Allow-Origin', self.headers.get('Origin') or 'null')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.send_header('Vary', 'Origin')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(n) if n else b'{}'
        p = self.path.split('?')[0]
        try:
            data = json.loads(body.decode('utf-8', 'replace') or '{}')
        except Exception:
            data = {}
        if p.startswith('/api/ui/register'):
            sys.stderr.write('[mock] UI register: pid=%s\n' % data.get('pid'))
            self._json({'ok': True, 'pid': data.get('pid')})
        elif p.startswith('/api/settings'):
            for k, v in (data or {}).items():
                if k == 'scan_model':
                    SETTINGS['scan_model'] = v
                elif isinstance(v, bool) and k in SETTINGS:
                    SETTINGS[k] = v
            self._json({'ok': True, 'applied': data})
        else:
            self._json({'ok': True})


if __name__ == '__main__':
    import socket as _s
    _probe = _s.socket(_s.AF_INET, _s.SOCK_STREAM)
    try:
        _probe.bind(('127.0.0.1', PORT))
    except OSError:
        print('port %d already in use -- refusing to start a second mock' % PORT)
        raise SystemExit(2)
    finally:
        _probe.close()
    srv = ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    print('mock console on http://127.0.0.1:%d/ui/index.html' % PORT, flush=True)
    srv.serve_forever()
