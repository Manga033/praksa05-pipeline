#!/usr/bin/env python3
"""Namjerno slab TLS profil isključivo za loopback nastavnu laboratoriju."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import subprocess


def pripremi(folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=False)
    folder.chmod(0o700)
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '7',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
                    '-keyout', str(folder/'key.pem'), '-out', str(folder/'cert.pem')],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (folder/'key.pem').chmod(0o600)
    print('Kreiran sedmodnevni testni sertifikat. Privatni ključ ostaje u rad/.')


def context(folder, profil):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if profil == 'prije':
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers('ALL:@SECLEVEL=0')
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(Path(folder)/'cert.pem'), str(Path(folder)/'key.pem'))
    return ctx


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'Praksa 03 - TLS laboratorija\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_): pass


def server(folder, profil, port=18443):
    srv = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    try:
        srv.socket = context(folder, profil).wrap_socket(srv.socket, server_side=True)
    except Exception:
        srv.server_close()
        raise
    return srv


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['init', 'prije', 'poslije'])
    p.add_argument('folder', type=Path)
    args = p.parse_args()
    if args.action == 'init': pripremi(args.folder); return
    srv = server(args.folder, args.action)
    print('TLS profil ' + args.action + ' na 127.0.0.1:18443. CTRL+C za prekid.', flush=True)
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    finally: srv.server_close()


if __name__ == '__main__': main()
