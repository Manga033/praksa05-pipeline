"""Jednokratni demo staging bez objavljivanja porta."""
import json
import secrets
import sys
import threading
import urllib.request

sys.path.insert(0, '/lab')
from web_lab import LabServer

with LabServer(('127.0.0.1', 8080), sys.argv[1], secrets.token_urlsafe()) as srv:
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=4) as res:
        if res.status != 200 or json.load(res) != {'ok': True} or not res.headers.get('Content-Security-Policy'):
            raise RuntimeError('Neuspješna provjera rada')
        print('Demo staging: /health 200, ok, CSP prisutan')
    srv.shutdown()
