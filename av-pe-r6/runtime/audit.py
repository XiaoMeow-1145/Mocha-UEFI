#!/usr/bin/python3
"""Read-only audit of pinned ARM 15035 sources; no mounted WIM, drivers or network."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
from xml.etree import ElementTree as ET
from zipfile import ZipFile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'windows-desktop'))
from deploy_media import WIM_USR, hashes, hive_node, hive_value, hivex_module, program, run

MEDIA = ROOT / '.deps/windows-media/15035-arm32'
SOURCES = {
    'original': (MEDIA/'sources/boot.wim', '88648199847b7972591d6e16e5a8d267661c056ad83f077f1f7edde89083a8ec'),
    'r6': (ROOT/'build/windows-touch-15035-0.2.1.0-r6/serviced/boot-r6.wim', 'c40746ec7567dddfeafeddf2c19f0cf9356f38039b06323a79f709a49c1fdad4'),
    'winre': (MEDIA/'recovery/winre.wim', '8739bb021e28e00d3069192eb37385c9475d3d9153718c187f90f3a48d3adbf1'),
    'enterprise': (MEDIA/'sources/install.wim', '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178'),
    'delta': (ROOT/'build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip', 'c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886'),
}
GROUPS = {
    'wlan': ('System32/wlanapi.dll System32/wlansvc.dll System32/wlansvcpal.dll System32/wlanext.exe '
             'System32/drivers/nwifi.sys System32/drivers/vwifibus.sys System32/drivers/vwififlt.sys INF/netnwifi.inf').split(),
    'audio': ('System32/MMDevAPI.dll System32/AudioSes.dll System32/audiosrv.dll System32/AudioEndpointBuilder.dll '
              'System32/audiodg.exe System32/avrt.dll System32/drivers/portcls.sys System32/drivers/ks.sys '
              'System32/drivers/drmk.sys System32/drivers/swenum.sys System32/ksuser.dll System32/winmm.dll '
              'System32/wdmaud.drv INF/wdmaudio.inf INF/ks.inf').split(),
    'cli': 'System32/net.exe System32/sc.exe System32/wpeinit.exe System32/wpeutil.exe System32/drvload.exe System32/dism.exe'.split(),
}
PKG = ('WinPE-WiFi-Package', 'WinPE-OneCoreUAP-WiFi-Package', 'WinPE-AudioCore-Package', 'WinPE-AudioDrivers-Package')
DESKTOP = 'Microsoft-Windows-Desktop-Shared-Drivers-onecoreuap-Package'
PACKDIR = '/Windows/servicing/Packages/'
CATROOT = '/Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/'
CBS = r'Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
MMDEV = r'Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}\InprocServer32'
LIMIT = 160 << 20                         # only one unnamed hive at a time
INCLUDED = '/Windows/System32/Recovery/Winre.wim'
PE = runpy.run_path(str(ROOT/'desktop/build.py'))['PE']
APIS = {
    'wlanapi.dll': 'WlanOpenHandle WlanCloseHandle WlanEnumInterfaces WlanRegisterNotification WlanScan WlanGetNetworkBssList WlanQueryInterface WlanConnect WlanDisconnect WlanFreeMemory',
    'iphlpapi.dll': 'GetAdaptersAddresses IcmpCreateFile IcmpSendEcho2Ex IcmpCloseHandle',
    'mmdevapi.dll': 'DllGetClassObject', 'ole32.dll': 'CoInitializeEx CoCreateInstance',
    'winmm.dll': 'waveOutGetDevCapsW waveOutOpen waveOutPrepareHeader waveOutWrite waveOutClose',
    'ksuser.dll': 'KsCreatePin',
    'setupapi.dll': 'SetupDiGetClassDevsW SetupDiEnumDeviceInterfaces SetupDiGetDeviceInterfaceDetailW',
}


def package(name, lang=''):
    return f'{name}~31bf3856ad364e35~arm~{lang}~10.0.15035.0'


def member(wim, index, name):
    return run('wimlib-imagex', 'extract', wim, index, name, '--to-stdout').stdout


def copy_stream(wim, index, name, consume, limit):
    env = dict(os.environ, LC_ALL='C.UTF-8')
    env['LD_LIBRARY_PATH'] = ':'.join(filter(None, [str(WIM_USR / 'lib/x86_64-linux-gnu'), env.get('LD_LIBRARY_PATH')]))
    cmd = [program('wimlib-imagex'), 'extract', str(wim), str(index), name, '--to-stdout']
    size = 0
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, env=env) as child:
        with child.stdout:
            for buf in iter(lambda: child.stdout.read(1 << 20), b''):
                size += len(buf)
                if size > limit:
                    raise ValueError('oversized pinned WIM member: ' + name)
                consume(buf)
        if child.wait() != 0:
            raise ValueError('failed to extract pinned WIM member: ' + name)
    return size


def exports(wim, index, ns, tmp):
    result = {}
    for dll, names in APIS.items():
        key = '/windows/system32/'+dll
        if key not in ns:
            result[dll] = None
            continue
        with tempfile.TemporaryFile(dir=tmp) as f:
            copy_stream(wim, index, ns[key], f.write, LIMIT)
            f.flush()
            image = PE('/proc/self/fd/'+str(f.fileno()))
            found = image.exports()
            result[dll] = {'machine': hex(image.machine), 'missing': sorted(set(names.split())-found)}
    return result


def installed(ns, name):
    ans = {}
    for lang in ('', 'en-US'):
        stem = package(name, lang)
        ans[lang or 'neutral'] = [tag for tag, path in (
            ('mum', PACKDIR+stem+'.mum'), ('cat', PACKDIR+stem+'.cat'), ('catroot', CATROOT+stem+'.cat')) if path.casefold() in ns]
    return ans


def registry(wim, index, tmp):
    result = {}
    for which in ('SYSTEM', 'SOFTWARE'):
        with tempfile.TemporaryFile(dir=tmp) as f:
            copy_stream(wim, index, '/Windows/System32/config/'+which, f.write, LIMIT)
            f.flush(); f.seek(0)
            h = hivex_module().Hivex('/proc/self/fd/'+str(f.fileno()), write=False)
            if which == 'SYSTEM':
                active = hive_value(h, 'Select', 'Current')
                if not isinstance(active, int):
                    raise ValueError('no selected offline control set')
                cs = f'ControlSet{active:03d}'
                result['selected'] = cs
                svc = result['services'] = {}
                for n in ('WlanSvc', 'NativeWifiP', 'Ndisuio', 'Wcmsvc', 'RpcSs', 'Dhcp', 'AudioEndpointBuilder', 'Audiosrv'):
                    path = cs+'\\Services\\'+n
                    if hive_node(h, path) is None:
                        svc[n] = None
                        continue
                    deps = hive_value(h, path, 'DependOnService', b'')
                    svc[n] = {'Start': hive_value(h, path, 'Start'),
                              'DependOnService': [s for s in deps.decode('utf-16le').split('\0') if s],
                              'ServiceDll': hive_value(h, path+r'\Parameters', 'ServiceDll')}
            else:
                result['mmdevice_enumerator_inproc'] = hive_value(h, MMDEV, '')
                result['CBS_CurrentState_neutral_enUS'] = {n: [hive_value(h, CBS+'\\'+package(n, lang), 'CurrentState')
                                                               for lang in ('', 'en-US')] for n in (*PKG, DESKTOP)}
            del h
    return result


def inf_text(blob):
    return blob.decode('utf-16' if blob.startswith(b'\xff\xfe') else 'cp1252')


def inf_fields(text):
    return [s.strip() for s in text.splitlines() if re.match(r'^(DriverVer|CatalogFile(?:\.[^=]+)?|Include|Needs)\s*=', s, re.I)]


def audit():
    report = {'scope': 'Pinned local sources, offline inventory only; no Windows, board or licensing/trust validation.',
              'members_relative_to_Windows': GROUPS, 'requested_api_exports': APIS, 'inputs': {}, 'images': {}}
    for alias, (path, expected) in SOURCES.items():
        if not path.is_file():
            raise ValueError('missing regular input: '+str(path))
        actual = hashes(path)['sha256']
        if actual != expected:
            raise ValueError(f'{alias}: SHA-256 {actual} != {expected}')
        report['inputs'][alias] = {'path': str(path.relative_to(ROOT)), 'bytes': path.stat().st_size, 'sha256': actual}
    nested = hashlib.sha256()
    size = copy_stream(SOURCES['enterprise'][0], 1, INCLUDED, nested.update, SOURCES['winre'][0].stat().st_size)
    if size != SOURCES['winre'][0].stat().st_size or nested.hexdigest() != SOURCES['winre'][1]:
        raise ValueError('Enterprise nested WinRE is not the standalone pinned image')
    report['nested_winre'] = {'member_in_enterprise_index_1': INCLUDED, 'bytes': size, 'sha256': nested.hexdigest()}
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='mocha-runtime-') as tmp:
        for label, alias, index in [('pe','original',1), ('setup','original',2), ('r6','r6',1), ('winre','winre',1), ('enterprise','enterprise',1)]:
            w = SOURCES[alias][0]
            image = ET.fromstring(run('wimlib-imagex','info',w,'--xml').stdout).find(f"IMAGE[@INDEX='{index}']")
            full = run('wimlib-imagex','dir',w,index).stdout.decode().splitlines()
            ns = {s.casefold(): s for s in full}
            row = report['images'][label] = {
                'input': alias, 'index': index, 'name': image.findtext('NAME'), 'arch': image.findtext('WINDOWS/ARCH'),
                'version': '.'.join(image.findtext('WINDOWS/VERSION/'+k) for k in ('MAJOR','MINOR','BUILD','SPBUILD')),
                'language': image.findtext('WINDOWS/LANGUAGES/DEFAULT'), 'path_count': len(full),
                'servicing_mum_count': sum(s.startswith(PACKDIR.casefold()) and s.endswith('.mum') for s in ns),
                'missing_members': {g: [n for n in group if ('/Windows/'+n).casefold() not in ns] for g,group in GROUPS.items()},
                'packages': {n: installed(ns,n) for n in (*PKG,DESKTOP)},
                'cab_msu_all': sorted(p for p in full if p.casefold().endswith(('.cab','.msu'))),
                'winrewifi_named_paths': sorted(p for p in full if 'winrewifi' in p.casefold()),
                'ks_inf_all_paths': sorted(p for p in full if p.casefold().endswith(('/ks.inf','/ks.pnf','/ks.cat'))),
                'wdmaudio_registration': bool(re.search(r'(?im)^\[WDMAUDIO\.Registration\]\s*$', inf_text(member(w,index,'/Windows/INF/wdmaudio.inf')))),
            }
            if label in ('r6','winre','enterprise'):
                row['registry'] = registry(w,index,tmp)
                row['api_exports'] = exports(w,index,ns,tmp)
            if label == 'enterprise':
                mum = PACKDIR+package(DESKTOP)+'.mum'
                item = ET.fromstring(member(w,index,mum)).find(".//{*}update//{*}assemblyIdentity[@name='ks.inf']")
                if item is None:
                    raise ValueError('KS assembly not found in pinned desktop package')
                ks = inf_text(member(w,index,'/Windows/INF/ks.inf'))
                section = re.search(r'(?ims)^\[KS\.Registration\].*?(?=^\[)',ks).group().strip()
                row['ks_component'] = {'mum': mum, 'identity': item.attrib, 'inf_catalog_directives': [f for f in inf_fields(ks) if f.lower().startswith('catalogfile')],
                                       'registration_section': section.splitlines()}
    with ZipFile(SOURCES['delta'][0]) as z:
        names = ('drivers/audio/MochaAud.inf','rollback/audio/MochaAud.inf')
        report['delta_audio_infs'] = {p: {'sha256': hashlib.sha256(z.read(p)).hexdigest(), 'fields': inf_fields(inf_text(z.read(p)))} for p in names}
    return report


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--check', action='store_true', help='compare against the adjacent offline receipt')
    args = ap.parse_args()
    current = audit()
    if args.check:
        if current != json.loads((HERE/'inventory.json').read_text()):
            raise SystemExit('FAIL: offline inventory differs')
        print('OK: 5 pinned WIM indices; nested WinRE, package catalogs, offline hives and R6 INF dependencies match.')
    else:
        print(json.dumps(current, indent=2, ensure_ascii=False))
