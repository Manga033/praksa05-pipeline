"""Ponovi vježbe 02 i 03 u jednokratnom kontejneru bez mrežnog priključka."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

from mreza import lab_servisi, tls_lab

OUT = Path('/dokazi')


def main():
    active = {p.parent.name for p in Path('/sys/class/net').glob('*/flags') if int(p.read_text(), 16) & 1}
    if active != {'lo'} or not OUT.is_dir():
        raise SystemExit("Potreban je izdvojeni nastavni kontejner sa samo loopback interfejsom.")
    config = json.loads(Path('/profil.json').read_text())
    ports = config['servisi']
    if ports not in [[18080], [18081], [18080, 18081]]:
        raise ValueError('Nepoznat laboratorijski profil.')
    servers = []
    with tempfile.TemporaryDirectory() as tmp:
        cert = Path(tmp)/'tls'
        tls_lab.pripremi(cert)
        try:
            for port in ports:
                servers.append(lab_servisi.ThreadingHTTPServer(('127.0.0.1', port), lab_servisi.Handler))
            servers.append(tls_lab.server(cert, 'poslije'))
            for server in servers:
                threading.Thread(target=server.serve_forever, daemon=True).start()
            subprocess.run([sys.executable, 'mreza/skeniraj.py', 'lab', '--izlaz', OUT/'mreza'],
                           check=True, timeout=65)
            tool = shutil.which('testssl') or shutil.which('testssl.sh')
            if not tool:
                raise RuntimeError('Nedostaje testssl.sh')
            result = subprocess.run([tool, '--protocols', '--warnings', 'batch', '--jsonfile',
                                     OUT/'tls.json', 'https://127.0.0.1:18443'], timeout=120)
            version = subprocess.check_output(['dpkg-query', '-W', 'testssl.sh'], text=True)
            (OUT/'tls-meta.json').write_text(json.dumps({'kod': result.returncode, 'verzija': version.strip()}))
            result.check_returncode()
        finally:
            for server in servers:
                server.server_close()


if __name__ == '__main__':
    main()
