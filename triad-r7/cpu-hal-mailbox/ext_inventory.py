#!/usr/bin/python3 -B
"""Inventory HAL-extension registrations in the 12/9 field WIM, without running Windows."""
import configparser
import csv
from dataclasses import dataclass
from hashlib import file_digest
import json
import os
from pathlib import PurePosixPath
import re
import struct
import subprocess
import sys

import pefile

sys.dont_write_bytecode = True
from wake_field import BOOT, BOOT_SHA, IMAGE_SHA, ROOT, TRIAD, WIM_SHA, media, q
from deploy_media import hive_node, hivex_module

need = q.need
SYSTEM = 'Windows/System32/config/SYSTEM'
SYSTEM_SHA = 'de48d8407daeff55e7faeccf2e3694df47d089d73ca463d708e2c68f4341dd0d'
OSEDB = r'Control\OSExtensionDatabase'


@dataclass(frozen=True)
class Package:
    name: str
    acpi: str
    section: str
    description: str
    pe_description: str
    inf_sha: str
    dll_sha: str

    @property
    def vendor_key(self):
        return f'VEN_{self.acpi[:4]}&DEV_{self.acpi[4:]}'

    @property
    def dll(self):
        return f'HalExt{self.name}.dll'


PACKAGES = (
    Package('PL080', 'INTL0010', 'INTEL_PL080_DMA_BNH', 'Intel(R) PL080 DMA Controller',
            'HAL Extension for PL080 DMA Controller',
            '7ffea6aa41c240abdf4e39eede6e20f9025aa7a814b089bdb36547b0d9047774',
            'fa5e15edca97c8dd896c7876204f1ac9479ef5806fff16bde6ab01f17b8747b5'),
    Package('PL310', 'ARMH0310', 'PL310_CACHE', 'PL310 Cache Controller',
            'HAL Extension for PL310 Cache',
            'b98b936bf31024f7f171f5aac6cb6963ac4fa26d520eb4c60c7fbd2e41faac9a',
            'de4c4fd21bf17e01cdf88d0a2edefec594265d3cf72cf374f3ee46fac2ba97e2'),
)


def fields(line):
    return [s.strip() for s in next(csv.reader([line], skipinitialspace=True, strict=True))]


def inf_info(data, spec):
    # These two pinned Windows INFs use both key=value and bare comma-separated directives.
    inf = configparser.ConfigParser(interpolation=None, allow_no_value=True, delimiters=('=',),
                                    inline_comment_prefixes=(';',))
    inf.optionxform = str
    inf.read_string(data.decode('utf-16'))
    models, arch = fields(inf['Manufacturer']['%MFGNAME%'])
    need(arch.casefold() == 'ntarm', 'INF not for ARM')
    (token, match), = inf[f'{models}.{arch}'].items()
    section, device = fields(match)
    description, = fields(inf['Strings'][token.strip('%')])
    need((section, device, description) == (spec.section, 'ACPI\\' + spec.acpi, spec.description),
         f'{spec.name}: different INF device match')
    addreg, = inf[inf[section]['AddReg']]
    root, subkey, value, flags, target = fields(addreg)
    database, = fields(inf['Strings']['OSEDB'])
    need((root, database, subkey, value, flags, target) == ('HKLM', 'SYSTEM\\CurrentControlSet\\' + OSEDB,
         '%OSEDB%\\' + spec.vendor_key, 'HALExtension', '', spec.dll), f'{spec.name}: different INF registration')
    copy, = inf[inf[section]['CopyFiles']]
    version = inf['Version']
    need(fields(copy) == [spec.dll, '', '', '0x00001000'] and inf['DestinationDirs']['DefaultDestDir'] == '11'
         and fields(inf[section + '.Services']['AddService']) == ['', '%SPSVCINST_ASSOCSERVICE%']
         and inf['Strings']['SPSVCINST_ASSOCSERVICE'] == '0x00000002' and version['Class'] == 'Computer'
         and version['DriverVer'] == '06/21/2006,10.0.15035.0', f'{spec.name}: different INF install section')
    return dict(architecture=arch, device_id=device, configuration=section, description=description,
                driver_version=version['DriverVer'], device_class=version['Class'], service_name='',
                add_reg=dict(root=root, key=subkey.replace('%OSEDB%', database), value=value, data=target))


def pe_info(data, spec):
    with pefile.PE(data=data) as pe:
        table, = [t.entries for block in pe.FileInfo for info in block if info.Key == b'StringFileInfo'
                  for t in info.StringTable]
        desc = table[b'FileDescription'].decode()
        version = table[b'FileVersion'].decode()
        need(pe.FILE_HEADER.Machine == 0x1c4 and desc == spec.pe_description and
             version == '10.0.15035.0 (rs2_release.170209-1535)', f'{spec.name}: different PE version resource')
        return dict(machine=hex(pe.FILE_HEADER.Machine), file_description=desc, file_version=version)


def copies(paths, extract, primary, expected):
    leaf = primary.rsplit('/', 1)[1].casefold()
    aliases = sorted(p for p in paths if p.rsplit('/', 1)[-1].casefold() == leaf and p != primary)
    store = [p for p in aliases if p.startswith('Windows/System32/DriverStore/FileRepository/')]
    need(primary in paths and len(aliases) == 2 and len(store) == 1 and
         any(p.startswith('Windows/WinSxS/') for p in aliases), f'{primary}: unexpected WIM copies')
    data = extract(primary)
    digest = media.digest(data)
    need(digest == expected and all(extract(p) == data for p in aliases), f'{primary}: different bytes')
    return data, dict(path=primary, bytes=len(data), sha256=digest, identical_copies=aliases), PurePosixPath(store[0]).parent.name


def hive_info(data, package_records):
    with os.fdopen(os.memfd_create('mocha-field-system'), 'w+b') as f:
        f.write(data)
        f.flush()
        hive = hivex_module().Hivex(f'/proc/self/fd/{f.fileno()}')  # Read-only, no log replay.
        def children(node):
            return sorted(hive.node_name(c) for c in hive.node_children(node))

        def values(path):
            node = hive_node(hive, path)
            need(bool(node), f'Missing SYSTEM key: {path}')
            return {hive.value_key(v): hive.value_value(v) for v in hive.node_values(node)}

        def reg_sz(path, name):
            kind, raw = values(path)[name]
            need(kind == 1, f'Not REG_SZ: {path} {name}')
            return raw.decode('utf-16le').rstrip('\0')

        sets = [n for n in children(hive.root()) if re.fullmatch(r'ControlSet\d+', n, re.I)]
        select = {}
        for k, (kind, raw) in values('Select').items():
            need(kind == 4 and len(raw) == 4, f'Not REG_DWORD: Select {k}')
            select[k] = int.from_bytes(raw, 'little')
        need(sets == ['ControlSet001'] and select == dict(Current=1, Default=1, Failed=0, LastKnownGood=1),
             'Different offline control-set selection')
        base = sets[0] + '\\' + OSEDB
        keys = children(hive_node(hive, base))
        need(keys == sorted(p.vendor_key for p in PACKAGES) and not values(base), 'Different OSExtensionDatabase')
        registered = {}
        for spec in PACKAGES:
            path = base + '\\' + spec.vendor_key
            dll = reg_sz(path, 'HALExtension')
            need(dll == '\\SystemRoot\\System32\\' + spec.dll and set(values(path)) == {'HALExtension'}
                 and not children(hive_node(hive, path)), f'{path}: different HAL extension registration')
            registered[spec.vendor_key] = dict(name='HALExtension', type='REG_SZ', data=dll)
            record = package_records[spec.name]
            inf = PurePosixPath(record['inf']['path']).name
            active = reg_sz(r'DriverDatabase\DriverInfFiles' + '\\' + inf, 'Active')
            package = r'DriverDatabase\DriverPackages' + '\\' + active
            cfg = reg_sz(package + r'\Descriptors\ACPI' + '\\' + spec.acpi, 'Configuration')
            need(active == record['driver_store_package'] and cfg == spec.section and
                 reg_sz(package + r'\Configurations' + '\\' + cfg, 'Service') == '', 'Different staged driver match')
            record['driver_database'] = dict(active_package=active, configuration=cfg, service_name='')
        enum = children(hive_node(hive, sets[0] + r'\Enum'))
        need(enum == ['ROOT'], 'Offline device-instance inventory changed')
    return dict(path=SYSTEM, sha256=media.digest(data), bytes=len(data), control_sets=sets,
                select_dwords=select, extension_database=base, registrations=registered, enum_children=enum)


def measure():
    """Return deterministic JSON-ready evidence; the WIM and hive are held in anonymous fds."""
    boot = q.pinned(TRIAD / BOOT, BOOT_SHA)
    host, action = boot['host_image'], boot['action']
    audit = q.pinned(TRIAD / host['media_audit'], host['media_audit_sha256'])
    image = (TRIAD / host['path']).resolve(strict=True)
    need(action['exit_code'] == 0 and action['host_invocations'] == 1 and action['sending_acknowledged'] and
         action['booting_acknowledged'] and image.name == audit['image'] and
         image.stat().st_size == host['bytes'] == audit['bytes'] and
         media.sha(image) == host['sha256'] == audit['sha256'] == IMAGE_SHA, 'Different sent image')
    volume = media.fat_volume(image, audit['layout']['disk_offset'])
    with os.fdopen(os.memfd_create('mocha-field-extensions-wim'), 'w+b') as wim:
        media.run('mcopy', '-i', volume, '::/sources/boot.wim', '-', stdout=wim)
        size = wim.tell()
        wim.seek(0)
        digest = file_digest(wim, 'sha256').hexdigest()
        wim.seek(0)
        hdr = wim.read(128)
        count, index = (struct.unpack_from('<I', hdr, off)[0] for off in (44, 120))
        need(size == audit['wim_bytes'] and digest == audit['wim_sha256'] == WIM_SHA and
             hdr[:8] == b'MSWIM\0\0\0' and count == index == audit['wim_index']['index'] == 1, 'Wrong field WIM')
        def archive(cmd, option, *members):
            wim.seek(0)
            fd = wim.fileno()
            return subprocess.run(['/usr/bin/7z', cmd, '-twim', option, f'/proc/self/fd/{fd}', *members],
                                  pass_fds=(fd,), capture_output=True, check=True).stdout

        def extract(path):
            return archive('x', '-so', path)

        paths = {line[7:] for line in archive('l', '-slt').decode().splitlines() if line.startswith('Path = ')}
        canonical = sorted(p for p in paths if re.fullmatch(r'Windows/(INF/halext[^/]*\.inf|System32/halext[^/]*\.dll)', p, re.I))
        packages = {}
        for spec in PACKAGES:
            inf = 'Windows/INF/' + spec.dll.lower().replace('.dll', '.inf')
            raw_inf, inf_file, store = copies(paths, extract, inf, spec.inf_sha)
            raw_dll, dll_file, dll_store = copies(paths, extract, 'Windows/System32/' + spec.dll, spec.dll_sha)
            need(store == dll_store, 'INF and extension in different driver packages')
            packages[spec.name] = dict(inf={**inf_file, **inf_info(raw_inf, spec)},
                                       dll={**dll_file, **pe_info(raw_dll, spec)}, driver_store_package=store)
        need(canonical == sorted(record[k]['path'] for record in packages.values() for k in ('inf', 'dll')),
             'Review additional HAL-extension basename matches')
        data = extract(SYSTEM)
        need(media.digest(data) == SYSTEM_SHA == audit['wim_delta']['protected_sha256'][SYSTEM], 'Wrong SYSTEM hive')
        hive = hive_info(data, packages)
    return dict(transfer_receipt=BOOT, transfer_sha256=BOOT_SHA, audit_sha256=host['media_audit_sha256'],
                image=image.relative_to(ROOT).as_posix(), image_sha256=IMAGE_SHA,
                fat_offset=int(volume.rsplit('@@', 1)[1]), wim_sha256=digest, wim_bytes=size,
                wim_image_count=count, boot_index=index, packages=packages, system=hive,
                scope='Offline SYSTEM registrations, staged INF matches and PE descriptions only; '
                      'not a survey of base HAL code, renamed binaries, other media or runtime state.',
                physical_device_binding=None, runtime_extension_load=None, secondary_cpu_execution=None)


if __name__ == '__main__':
    print(json.dumps(measure(), indent=2, sort_keys=True))
