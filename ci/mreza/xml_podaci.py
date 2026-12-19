"""Čitanje dovršenog XML inventara za isti mali školski scan profil."""
from pathlib import Path
import xml.etree.ElementTree as ET

def ucitaj(path):
    data=Path(path).read_bytes()
    if len(data)>2_000_000:raise ValueError('XML je prevelik za školsku vježbu.')
    if b'<!ENTITY' in data.upper():raise ValueError('XML entiteti nisu dozvoljeni.')
    try:root=ET.fromstring(data)
    except ET.ParseError as e:raise ValueError('Neispravan ili nepotpun XML.') from e
    if root.tag!='nmaprun':raise ValueError('Očekuje se Nmap XML.')
    end=root.find('runstats/finished')
    if end is None or end.get('exit')!='success':raise ValueError('XML nema uspješan završetak.')
    scan=root.find('scaninfo')
    if scan is None or scan.get('protocol')!='tcp':raise ValueError('Nedostaje TCP obuhvat.')
    ports=set()
    for item in scan.get('services','').split(','):
        values=item.split('-')
        try:
            lo=int(values[0]);hi=int(values[-1])
            if not (18080<=lo<=hi<=18081):raise ValueError
            ports.update(range(lo,hi+1))
        except ValueError:raise ValueError('Neočekivan obuhvat portova.')
    if ports!={18080,18081}:raise ValueError('Potrebna su oba odobrena porta.')
    hosts=root.findall('host')
    if len(hosts)!=1:raise ValueError('Očekuje se tačno jedan dovršeni laboratorijski host.')
    host=hosts[0]
    if host.get('timedout')=='true':raise ValueError('Host provjera je istekla.')
    status=host.find('status');address=host.find('address[@addrtype="ipv4"]')
    if status is None or status.get('state')!='up' or address is None:raise ValueError('Nema potvrđenog dostupnog hosta.')
    if address.get('addr')!='127.0.0.1':raise ValueError('Adresa nije iz lokalnog školskog profila.')
    opened=[]
    for port in host.findall('ports/port'):
        state=port.find('state')
        if port.get('protocol')=='tcp' and state is not None and state.get('state')=='open':
            n=int(port.get('portid'))
            if n not in ports:raise ValueError('Port izvan scan profila.')
            opened.append(n)
    return {'adresa':address.get('addr'),'portovi_profila':sorted(ports),'otvoreni':sorted(set(opened)),
            'sinteticki_primjer':root.get('fixture')=='synthetic'}
