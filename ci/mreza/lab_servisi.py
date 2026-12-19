#!/usr/bin/env python3
"""Dva mala HTTP servisa, vezana isključivo za 127.0.0.1."""
import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    server_version='PraksaLab/1.0'
    def do_GET(self):
        allowed=self.path in ('/','/health','/info')
        body=json.dumps({'lab':'sedmica-02','port':self.server.server_port,'ok':allowed}).encode()
        self.send_response(200 if allowed else 404)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers();self.wfile.write(body)
    def log_message(self,fmt,*args):
        print(self.server.server_port,fmt%args,flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dodatni',action='store_true',help='Dodaj drugi servis na 18081.')
    args=p.parse_args();servers=[]
    try:
        for port in ([18080,18081] if args.dodatni else [18080]):
            server=ThreadingHTTPServer(('127.0.0.1',port),Handler)
            servers.append(server)
        for server in servers:
            threading.Thread(target=server.serve_forever,daemon=True).start()
            print('TESTNI SERVIS http://127.0.0.1:'+str(server.server_port),flush=True)
        print('Prekid: Ctrl+C. Samo lokalna laboratorija.',flush=True)
        threading.Event().wait()
    except KeyboardInterrupt:pass
    finally:
        for server in servers:server.shutdown();server.server_close()
