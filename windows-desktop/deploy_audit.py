"""Inspect the installed ARM machine types, Winlogon, drivers and Microsoft signatures."""
import datetime as dt
import hashlib
from pathlib import Path
import re
import struct

import pefile

from deploy_media import HERE, hashes, hive_node, hive_value, hivex_module, run, volume_file, wim_paths


CORE = {'explorer': 'Windows/explorer.exe', 'winlogon': 'Windows/System32/winlogon.exe',
        'winload': 'Windows/System32/winload.efi', 'kernel': 'Windows/System32/ntoskrnl.exe',
        'hal': 'Windows/System32/hal.dll', 'bootmgfw': 'Windows/Boot/EFI/bootmgfw.efi'}
SERVICES = ('storahci','atapi','pciide','stornvme','viostor','vioscsi','sdbus','sdstor','nvstor',
            'usbehci','usbohci','usbport','usbhub','usbxhci','usbhub3','USBSTOR','UASPStor',
            'disk','partmgr','volmgr','mountmgr','Ntfs','FsDepends','vhdmp','hidusb','kbdhid','mouhid',
            'kbdclass','mouclass','BasicDisplay','BasicRender','pci','acpi','wpprecorder')
DEFAULT_ROOT = HERE / 'deploy_roots.pem'


def pe_info(path):
    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
    version = getattr(pe, 'VS_FIXEDFILEINFO', [])
    version_string = None
    if version:
        hi, lo = version[0].FileVersionMS, version[0].FileVersionLS
        version_string = '.'.join(map(str, (hi >> 16, hi & 65535, lo >> 16, lo & 65535)))
    if pe.OPTIONAL_HEADER.Magic != 0x10b or pe.FILE_HEADER.Machine not in (0x1c4, 0x1c2, 0x1c0):
        raise ValueError(f'{path.name} is not a PE32 ARM component (machine 0x{pe.FILE_HEADER.Machine:04x})')
    return {'machine': f'0x{pe.FILE_HEADER.Machine:04x}', 'subsystem': pe.OPTIONAL_HEADER.Subsystem,
            'file_version': version_string, 'sha256': hashlib.sha256(data).hexdigest()}


def auth_digests(path):
    # Catalogs can index raw file hashes or the PE/Authenticode image digest.
    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)
    check = pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    certdir = security.get_file_offset()
    end = security.VirtualAddress or len(data)
    parts = (data[:check], data[check + 4:certdir], data[certdir + 8:end])
    values = set()
    for alg in ('sha1','sha256'):
        digest = hashlib.new(alg)
        for part in parts:
            digest.update(part)
        values.add(digest.digest())
        values.add(hashlib.new(alg, data).digest())
    return values


def signing_check(path, root, catalog=None):
    args = ['verify','-CAfile',root,'-ignore-cdp','-ignore-timestamp']
    if catalog:
        args += ['-catalog', catalog]
    first = run('osslsigncode', *args, '-in', path, check=False)
    text = (first.stdout + first.stderr).decode(errors='replace')
    when = 'host clock'
    # A 2012 signing certificate will have expired. This is a historical code-
    # signing chain+content check, not a trusted timestamp or a revocation check.
    if first.returncode:
        times = re.search(r'notBefore\s*:\s*([^\n]+)\n\s*notAfter\s*:\s*([^\n]+)', text)
        if not times:
            return None, text
        def date(raw):
            return dt.datetime.strptime(raw.strip(), '%b %d %H:%M:%S %Y GMT').replace(tzinfo=dt.timezone.utc)
        begin, end = map(date, times.groups())
        when = (begin + (end - begin) / 2).replace(microsecond=0)
        retry = run('osslsigncode', *args, '-time', int(when.timestamp()), '-in', path, check=False)
        text = (retry.stdout + retry.stderr).decode(errors='replace')
        if retry.returncode:
            return None, text
        when = when.isoformat()
    signer = re.search(r'Signer #0:\s*\n\s*Subject:\s*([^\n]+)', text)
    if not signer or '/O=Microsoft Corporation/' not in (signer.group(1).strip() + '/'):
        return None, text
    return {'method': 'catalog' if catalog else 'embedded', 'subject': signer.group(1).strip(),
            'validation_time': when}, text


def signatures(files, root, volume, parts, index, work):
    verified, remaining, errors = {}, {}, {}
    for name, path in files.items():
        result, error = signing_check(path, root)
        if result:
            verified[name] = result
        else:
            remaining[name] = auth_digests(path)
            errors[name] = error
    # System binaries (especially explorer.exe) may be covered only by a
    # Component-Based Servicing catalog. Search each catalog once, stream from
    # the applied NTFS, then let osslsigncode do the actual member verification.
    cats = []
    for base in ('/Windows/WinSxS/Catalogs', '/Windows/servicing/Packages', '/Windows/System32/CatRoot'):
        if remaining:
            cats += [p for p in wim_paths(parts,index,base) if p.lower().endswith('.cat')]
    temp = work / 'member.cat'
    for member in cats:
        if not remaining:
            break
        volume_file(volume, member, temp)
        content = temp.read_bytes()
        for name in list(remaining):
            if not any(digest in content for digest in remaining[name]):
                continue
            result, log = signing_check(files[name], root, temp)
            errors[name] = log
            if result:
                verified[name] = {**result, 'catalog': member, 'catalog_sha256': hashlib.sha256(content).hexdigest()}
                del remaining[name]
        temp.unlink()
    return verified, {name: errors[name][-2500:] for name in remaining}


def audit(volume, parts, image, work, override=None, root=None):
    root = root or DEFAULT_ROOT
    if not root.is_file():
        raise ValueError('Provide a host PEM bundle of trusted Microsoft signing roots with --roots')
    if root == DEFAULT_ROOT and hashes(root)['sha256'] != '2a00c6e5258a3ce57f25399d1dff45f61ee1f8787891e07087deed3b98ffcbc9':
        raise ValueError('Bundled Microsoft historical root certificate file changed')
    files = {}
    for name,path in CORE.items():
        if name == 'bootmgfw' and override:
            files[name] = override.resolve(strict=True)
        else:
            files[name] = volume_file(volume, path, work / name)
    components = {name: pe_info(path) for name,path in files.items()}
    if components['explorer']['machine'] != '0x01c4':
        raise ValueError('Explorer is not Microsoft ARMNT (0x01c4)')
    if components['bootmgfw']['subsystem'] != 10:
        raise ValueError('Boot manager is not an EFI application')
    if override:
        def build(name):
            version = components[name]['file_version']
            return version.split('.')[:3] if version else []
        if not build('bootmgfw') or build('bootmgfw') != build('winload'):
            raise ValueError('External bootmgfw.efi and winload.efi must come from the same OS build')
    config = 'Windows/System32/config/'
    mod = hivex_module()
    soft = mod.Hivex(str(volume_file(volume, config + 'SOFTWARE', work / 'SOFTWARE')))
    winlogon = r'Microsoft\Windows NT\CurrentVersion\Winlogon'
    shell = hive_value(soft, winlogon, 'Shell')
    if not isinstance(shell, str) or shell.strip().casefold() != 'explorer.exe':
        raise ValueError(f'Installed Winlogon Shell is {shell!r}, expected explorer.exe')
    current = r'Microsoft\Windows NT\CurrentVersion'
    product = {k: hive_value(soft, current,k) for k in ('ProductName','EditionID','CurrentVersion','CurrentBuildNumber','BuildLabEx')}
    if image['version'].startswith('10.0.15035.'):
        kernel_version = components['kernel']['file_version'] or ''
        if product['CurrentBuildNumber'] != '15035' or not kernel_version.startswith('10.0.15035.'):
            raise ValueError(f'Build 15035 identity mismatch: installed {product}, kernel {kernel_version}')
    elif (product['CurrentVersion'] not in ('6.2', '6.3') or
          (product['EditionID'] not in ('CoreARM', 'CoreARMCountrySpecific') and
           'windows rt' not in str(product['ProductName']).casefold())):
        raise ValueError(f'Unexpected Windows RT product identity: {product}')
    system = mod.Hivex(str(volume_file(volume, config + 'SYSTEM', work / 'SYSTEM')))
    active = hive_value(system, 'Select','Default') or hive_value(system, 'Select','Current') or 1
    drivers = {}
    for name in SERVICES:
        key = rf'ControlSet{active:03d}\Services\{name}'
        if hive_node(system, key):
            overrides = hive_node(system, key + r'\StartOverride')
            drivers[name] = {k: hive_value(system,key,k) for k in ('Start','ImagePath','Group')}
            flags = hive_value(system, key, 'BootFlags')
            if flags is not None:
                drivers[name]['BootFlags'] = flags
            if overrides:
                drivers[name]['StartOverride'] = {system.value_key(v): system.value_dword(v) for v in system.node_values(overrides)}
    verified, errors = signatures(files, root, volume, parts, image['index'], work)
    for name, record in components.items():
        record['signature'] = verified.get(name)
    return {'product': product, 'shell': shell, 'userinit': hive_value(soft,winlogon,'Userinit'),
            'control_set': active, 'drivers': drivers, 'components': components,
            'signature_errors': errors, 'host_roots_sha256': hashes(root)['sha256']}, files
