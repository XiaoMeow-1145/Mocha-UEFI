#!/usr/bin/python3
"""Resolve the driver's named imports and inspect inbox/OEM audio support in the original WIMs."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile

import pefile
from build import ROOT, OUT, STEM, digest
sys.path.insert(0, str(ROOT/'windows-desktop'))
from deploy_media import hashes, hive_value, hivex_module, run

MEDIA = ROOT/'.deps/windows-media'
CLIENT = MEDIA/'15035-arm32/sources/install.wim'
CLIENT_HASH = '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178'
SURFACE = MEDIA/'surface-rt-80-cn/sources/Install.wim'
PORTCLS = ('PcAddAdapterDevice', 'PcDispatchIrp', 'PcInitializeAdapterDriver', 'PcNewPort',
           'PcRegisterAdapterPowerManagement', 'PcRegisterPhysicalConnection', 'PcRegisterSubdevice',
           'PcUnregisterAdapterPowerManagement')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    return data.decode('utf-16' if data.startswith(b'\xff\xfe') else 'cp1252')


def sections(raw):
    table = {}
    section = ''
    for line in decode(raw).splitlines():
        text = line.partition(';')[0].strip()
        if text.startswith('[') and text.endswith(']'):
            section = text[1:-1].casefold()
            table.setdefault(section, [])
        elif section and text:
            table[section].append(text)
    return table


class Image:
    def __init__(self, wim):
        self.wim = wim
        names = run('wimlib-imagex', 'dir', wim, 1, '--path=/Windows').stdout.decode().splitlines()
        self.paths = {name.casefold(): name for name in names}

    def read(self, name):
        return run('wimlib-imagex', 'extract', self.wim, 1, self.paths[name.casefold()], '--to-stdout').stdout

    def binary(self, filename):
        return self.read('/Windows/System32/'+('drivers/' if filename.endswith('.sys') else '')+filename)


def inspect(image=None):
    if hashes(CLIENT)['sha256'] != CLIENT_HASH:
        raise ValueError('Not the original 15035 ARM32 install.wim')
    client = Image(CLIENT)
    report = {'wim': str(CLIENT.relative_to(ROOT)), 'index': 1, 'sha256': CLIENT_HASH}
    imported = {'portcls.sys': list(PORTCLS)}
    if image:
        driver = pefile.PE(str(image))
        if (driver.FILE_HEADER.Machine, driver.OPTIONAL_HEADER.Magic, driver.OPTIONAL_HEADER.Subsystem) != (0x1c4, 0x10b, 1):
            raise ValueError('Expected an ARMNT PE32 native driver')
        if not driver.verify_checksum() or not driver.OPTIONAL_HEADER.AddressOfEntryPoint:
            raise ValueError('Invalid SYS checksum or entry point')
        imported = {d.dll.decode('ascii').lower(): [s.name.decode('ascii') if s.name else '#'+str(s.ordinal) for s in d.imports]
                    for d in driver.DIRECTORY_ENTRY_IMPORT}
        if not set(PORTCLS) <= set(imported.get('portcls.sys', ())):
            raise ValueError('Missing PortCls adapter, miniport or physical registration imports')
        report['driver'] = {'filename': image.name, 'sha256': digest(image), 'bytes': image.stat().st_size,
                            'machine': 'ARMNT', 'subsystem': 'native', 'entry_rva': hex(driver.OPTIONAL_HEADER.AddressOfEntryPoint)}
    report['imports'] = imported
    report['import_count'] = sum(map(len, imported.values()))
    versions, modules, exports = {}, {}, {}
    def module(name):
        if name not in modules:
            raw = client.binary(name)
            pe = pefile.PE(data=raw, fast_load=False)
            version = pe.VS_FIXEDFILEINFO[0]
            ver = [version.FileVersionMS >> 16, version.FileVersionMS & 0xffff,
                   version.FileVersionLS >> 16, version.FileVersionLS & 0xffff]
            if pe.FILE_HEADER.Machine != 0x1c4 or ver[2] != 15035:
                raise ValueError('Unexpected target architecture or build: '+name)
            versions[name] = '.'.join(map(str, ver))
            modules[name] = sha(raw)
            table = {}
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                for entry in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    target = entry.forwarder.decode('ascii') if entry.forwarder else ''
                    table['#'+str(entry.ordinal)] = target
                    if entry.name:
                        table[entry.name.decode('ascii')] = target
            exports[name] = table
        return exports[name]
    def resolve(module_name, symbol, seen=()):
        key = module_name+'!'+symbol
        table = module(module_name)
        if symbol not in table or key in seen:
            raise ValueError('Unresolved target import '+key)
        forward = table[symbol]
        if not forward:
            return list(seen)+( [key] )
        target, member = forward.rsplit('.', 1)
        target = target.lower()
        if '.' not in target:
            target += '.exe' if target == 'ntoskrnl' else '.dll'
        return resolve(target, member, (*seen, key))
    report['forwarders'] = {m+'!'+s: chain for m, names in imported.items() for s in names
                            if len(chain := resolve(m, s)) > 1}
    for name in ('portcls.sys', 'ks.sys', 'wdmaud.drv', 'audiodg.exe', 'audiosrv.dll', 'audioendpointbuilder.dll', 'mmdevapi.dll'):
        module(name)
    report.update(target_component_sha256=modules, target_component_versions=versions)
    included = {'ks.inf': 'ks.registration', 'wdmaudio.inf': 'wdmaudio.registration'}
    for name, needed in included.items():
        raw = client.read('/Windows/INF/'+name)
        if needed not in sections(raw):
            raise ValueError(f'{name} lacks [{needed}]')
    report['included_sections'] = included
    with tempfile.TemporaryDirectory(prefix='mocha-audio-capabilities-') as tmp:
        system = Path(tmp)/'SYSTEM'
        system.write_bytes(client.read('/Windows/System32/config/SYSTEM'))
        hive = hivex_module().Hivex(str(system))
        control = 'ControlSet%03d' % hive_value(hive, 'Select', 'Default', 1)
        services = {}
        for name in ('AudioEndpointBuilder', 'Audiosrv'):
            key = control+'\\Services\\'+name
            services[name] = {k:hive_value(hive, key, k) for k in ('Start', 'ImagePath')}
            services[name]['ServiceDll'] = hive_value(hive, key+'\\Parameters', 'ServiceDll')
        report['services'] = services
        # Scan actual model declarations across every original published INF.
        run('wimlib-imagex', 'extract', CLIENT, 1, '/Windows/INF/*.inf', '--dest-dir='+tmp, '--no-acls')
        infs = list(Path(tmp).rglob('*.inf'))
        if not infs:
            raise ValueError('No original target INFs extracted')
        ids = []
        for f in infs:
            raw = f.read_bytes()
            if re.search(r'ACPI\\(?:MOCH0002|VEN_MOCH&DEV_0002)\b', decode(raw), re.I): ids.append(f.name)
        report['target_inf_inventory'] = {'scanned': len(infs), 'matching_Mocha_audio_ID': ids}
        if ids:
            raise ValueError('Investigate newly discovered target INF match: '+','.join(ids))
    repo = '/windows/system32/driverstore/filerepository/'
    report['target_audio_packages'] = sorted({p.split('/')[5] for p in client.paths if p.startswith(repo) and
        re.search(r'/(audioendpoint|hdaudio|usbaudio2|wdmaudio|wdma_bt|wdma_usb)\.inf_', p)})
    surface = Image(SURFACE)
    oem = {}
    for name in ('nvawave.inf', 'nvatopo.inf', 'nvavstrm.inf'):
        choices = [p for p in surface.paths if p.startswith(repo+name+'_') and p.endswith('/'+name)]
        if len(choices) != 1:
            raise ValueError('Missing/ambiguous OEM INF '+name)
        raw = surface.read(choices[0]); sec = sections(raw)
        ids = sorted({item.strip().upper() for lines in sec.values() for line in lines if '=' in line and not line.startswith('HK')
                      for item in line.split(',')[1:] if re.match(r'^(ACPI|VIDEO)\\', item.strip(), re.I)})
        oem[name] = dict(path=surface.paths[choices[0]], sha256=sha(raw), ids=ids,
                         version=[v for v in sec['version'] if v.casefold().startswith('driverver')])
    report['surface_rt_oem'] = dict(wim=str(SURFACE.relative_to(ROOT)), index=1,
                                    sha256=hashes(SURFACE)['sha256'], packages=oem)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capabilities-only', action='store_true')
    parser.add_argument('--driver', type=Path, default=OUT/'unsigned'/(STEM+'.sys'))
    parser.add_argument('--report', required=True, type=Path, help='new JSON report; never overwrite existing evidence')
    args = parser.parse_args()
    output = args.report.resolve()
    if output.exists() or (ROOT/'build/windows-avwifi-15035').resolve() in output.parents:
        parser.error('select a new report outside the integration tree')
    result = inspect(None if args.capabilities_only else args.driver)
    with output.open('x') as f: f.write(json.dumps(result, indent=2)+'\n')
    print(output, result['import_count'], 'imports resolved;', result['target_inf_inventory'])
