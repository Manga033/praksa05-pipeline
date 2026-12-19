"""Integracija tri fiksne nastavne vježbe. Nema parametra za adresu cilja."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from mreza.xml_podaci import ucitaj

BASE = Path(__file__).resolve().parent
WEB = BASE/'web'


def read(file):
    return json.loads(file.read_text())


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def odluka(required, opened, tls, zap):
    if (required not in (18080, 18081) or required not in opened or
            not zap.get('coverage_ok') or not zap.get('reports_valid') or
            zap.get('raw_code') not in (0, 1, 2) or zap.get('scenario') != 'normal' or
            any(not tls.get(key, '').startswith(('offered', 'not offered'))
                for key in ['TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3'])):
        return 3, ['Nepotpun obuhvat ili nedostupan servis']
    findings = []
    if set(opened) != {required}:
        findings.append('Neočekivan servis')
    if (tls['TLS1'].startswith('offered') or tls['TLS1_1'].startswith('offered')
            or not tls['TLS1_2'].startswith('offered')):
        findings.append('Odstupanje od TLS profila')
    if zap['raw_code'] == 1:
        findings.append('ZAP FAIL')
    return (1, findings) if findings else (0, ['Pregledaj WARN'] if zap['raw_code'] == 2 else [])


def main(out, scenario):
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    info = {'vrijeme': datetime.now(timezone.utc).isoformat(), 'scenario': scenario,
            'commit': os.getenv('GITHUB_SHA', 'lokalna kopija'), 'run': os.getenv('GITHUB_RUN_ID'),
            'staging': 'BLOKIRAN', 'kod': 3}

    def run(*args, timeout=30, allowed=(0,)):
        with (out/'tok.log').open('ab') as log:
            result = subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
        if result.returncode not in allowed:
            raise RuntimeError(f'{args[0]} {args[1]} (kod {result.returncode})')
        return result.returncode

    try:
        profile = read(WEB/'app-config.json')['profile']
        image = read(WEB/'zap/image.json')['image']
        info.update(web_sha256=digest(WEB/'web_lab.py'), profil=profile, slika=image,
                    pravila_sha256=digest(WEB/'zap/rules.conf'), lab=read(BASE/'profil.json'))
        run('docker', 'image', 'inspect', '--format', '{{.Id}}', image)
        run('docker', 'build', '--iidfile', out/'slika.txt', BASE, timeout=420)
        run('docker', 'run', '--rm', '--network', 'none', '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges', '--user', f'{os.getuid()}:{os.getgid()}',
            '-v', f'{BASE}/profil.json:/profil.json:ro', '-v', f'{out}:/dokazi',
            (out/'slika.txt').read_text().strip(), timeout=230)
        xml, = (out/'mreza').glob('*/nmap.xml')
        inventory = ucitaj(xml)
        if inventory['sinteticki_primjer'] or read(xml.with_name('meta.json'))['status'] != 'zavrseno':
            raise ValueError('Obavezno je završeno lokalno izvršavanje.')
        tls = {r['id']: r['finding'] for r in read(out/'tls.json') if r['port'] == '18443'}
        info.update(portovi=inventory['otvoreni'], tls=tls)
        code = run(sys.executable, WEB/'zap_lab.py', 'baseline', '--output', out/'zap',
                   '--scenario', scenario, timeout=780, allowed=(0, 1, 3))
        zap = read(out/'zap/meta.json')
        info.update(zap_raw=zap['raw_code'], zap_kod=code)
        if (zap['wrapper_exit_code'] != code or zap['image'] != image or zap['profile'] != profile or
                digest(WEB/'web_lab.py') != info['web_sha256'] or
                digest(WEB/'zap/rules.conf') != info['pravila_sha256']):
            raise ValueError('Ulaz je izmijenjen tokom provjere.')
        status, info['razlozi'] = odluka(info['lab']['obavezni'], info['portovi'], tls, zap)
        if status == 0:
            info['staging'] = 'GREŠKA'
            run('docker', 'run', '--rm', '--network', 'none', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges', '-v', f'{WEB}:/lab:ro',
                '-v', f'{BASE}/demo.py:/demo.py:ro', '--entrypoint', 'python3',
                image, '/demo.py', profile)
            info['staging'] = 'HEALTH_200'
        info['kod'] = status
    except Exception as error:
        info['greska'] = str(error)
    finally:
        info['sekunde'] = round(time.monotonic()-started, 1)
        info['odluka'] = {0: 'PROLAZ', 1: 'NALAZ', 3: 'OPERATIVNA_GRESKA'}[info['kod']]
        report = json.dumps(info, indent=2, ensure_ascii=False)
        (out/'odluka.json').write_text(report+'\n')
        print(report)
    return info['kod']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('izlaz', type=Path, help='Novi direktorijum')
    parser.add_argument('--scenario', choices=['normal', 'unavailable'], default='normal')
    args = parser.parse_args()
    raise SystemExit(main(args.izlaz, args.scenario))
