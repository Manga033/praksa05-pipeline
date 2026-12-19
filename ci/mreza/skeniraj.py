#!/usr/bin/env python3
"""Ograničeni Nmap wrapper. Ne prihvata proizvoljne adrese ili opcije."""
import argparse
from datetime import datetime,timezone
import ipaddress
import json
from pathlib import Path
import shutil
import subprocess
import uuid
from xml_podaci import ucitaj

def profil(config,ime):
    targets=json.loads(Path(config).read_text())
    if ime not in targets:raise ValueError('Cilj nije na dozvoljenoj listi.')
    p=targets[ime]
    address=str(ipaddress.IPv4Address(p['adresa']))
    if address!='127.0.0.1':raise ValueError('Ovaj školski profil dozvoljava samo 127.0.0.1.')
    ports=p['portovi']
    if len(ports)!=2 or any(type(x) is not int for x in ports) or set(ports)!={18080,18081}:
        raise ValueError('Dozvoljeni su samo TCP portovi 18080 i 18081.')
    return address,sorted(ports)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('cilj');p.add_argument('--config',default=str(Path(__file__).with_name('ciljevi.json')))
    p.add_argument('--izlaz',default='izvjestaji');p.add_argument('--plan',action='store_true')
    args=p.parse_args()
    address,ports=profil(args.config,args.cilj)
    flags=['-sT','-sV','--version-light','-Pn','-n','--max-rate','30','--max-retries','1','--host-timeout','25s','-p',','.join(map(str,ports))]
    if args.plan:
        print(json.dumps({'program':'nmap','argumenti':flags+['-oX','NOVI_XML',address],'timeout_s':45},indent=2));return 0
    binary=shutil.which('nmap')
    if not binary:raise ValueError('Nmap nije dostupan. Provjera nije izvršena.')
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8]
    folder=Path(args.izlaz)/stamp;folder.mkdir(parents=True,exist_ok=False)
    xml=folder/'nmap.xml';meta={'cilj':args.cilj,'adresa':address,'portovi':ports,'vrijeme_utc':stamp,'status':'nepotpuno'}
    try:
        version=subprocess.run([binary,'--version'],capture_output=True,text=True,timeout=5,check=True)
        meta['verzija']=version.stdout.splitlines()[0]
        command=[binary,*flags,'-oX',str(xml),address];meta['komanda']=command
        result=subprocess.run(command,capture_output=True,text=True,timeout=45)
        (folder/'stdout.txt').write_text(result.stdout);(folder/'stderr.txt').write_text(result.stderr)
        meta['izlazni_kod']=result.returncode
        if result.returncode!=0:raise ValueError('Nmap je prijavio operativnu grešku.')
        inventory=ucitaj(xml)
        if inventory['adresa']!=address or inventory['portovi_profila']!=ports:
            raise ValueError('XML ne odgovara dozvoljenom cilju i obuhvatu.')
        meta['status']='zavrseno';meta['inventar']=inventory
        print(folder.resolve());return 0
    except subprocess.TimeoutExpired:
        meta['greska']='Isteklo je vrijeme za pokretanje ili izvršavanje.'
        print('NEPOTPUNA PROVJERA:',folder.resolve());return 3
    except (ValueError,OSError,subprocess.CalledProcessError) as e:
        meta['greska']=str(e);print('NEPOTPUNA PROVJERA:',folder.resolve(),str(e));return 3
    finally:(folder/'meta.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2)+'\n')

if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,KeyError,TypeError) as e:print('NIJE IZVRŠENO:',e);raise SystemExit(3)
