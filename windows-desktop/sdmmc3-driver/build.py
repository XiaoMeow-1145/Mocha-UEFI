#!/usr/bin/env python3
"""Rebuild the Mocha SDMMC3 host twice with the genuine ARM32 EWDK and compare PE bytes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from urllib.request import urlopen

import pefile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT/'build/mocha15035-storage/wp-native-candidate/sdmmc3-driver'
CACHE = ROOT/'build/mocha15035-storage/wp-native-candidate/sdport-audit/inputs'
INSTALL_WIM = ROOT/'.deps/windows-media/15035-arm32/sources/install.wim'
SAMPLE = '96eb96dfb613e4c745db6bd1f53a92fe7e2290fc'
LEGACY_BOARD_HASHES = {
    'mochasd3.c': '2b321d0811ae13f3a4af04f48bc72f7e2027d39c613d2bea2ea3ab1506efbf60',
    'mocha_clock.c': '4037789eac2061f88985dbd91ef79f07d241e8e51402d25cd9f74930114717cb',
}
SAMPLE_HELPERS_SHA256 = '49efa452d5bec7719f25eeb0ff2231985432481470d75cc49279854c9f16cb99'
BLOBS = {'sdhc.c': '54abe413d03d682ea6eb9d108a50ae54c859f188',
         'sdhc.h': '553a23932d55d9a46b72da2dbb7a3bdd6ad415c2',
         'LICENSE': '6ef3ee38d1ce61958787dda3b8c669627b248080'}
LIB_SHA = '59eabd18e634f6710e65452c3031a35c06d15200ff9a3fdb270a86d05fb1aa96'
PORT_SHA = 'ac5249a865f1a233eb975d51d4abea867f160d16e0be019caaad02a484782b6b'
KERNEL_SHA = '4d543dcdce34d2dbc110e7d9e3c579d19574b2c68bdc75a205df3c9e0f8756d1'
HAL_SHA = '0fc1a42f95f632c7e9c03a662945bdfcdce02adf7135ebdcf42c4280321dacbc'
sys.path.insert(0, str(HERE.parent))
from deploy_media import run as media_run
sys.path.insert(0, str(ROOT/'touch-platform'))
from verify_wdk import INCLUDES, KIT, verified_inputs


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pinned_sources(board_dir, board_hashes):
    for name, expected in {**board_hashes, 'sample_helpers.c': SAMPLE_HELPERS_SHA256}.items():
        directory = HERE if name == 'sample_helpers.c' else board_dir
        raw = (directory / name).read_bytes()
        require(digest(raw) == expected, f'Unexpected base source {directory / name}')
        yield name, raw


def inputs(cache, fetch):
    src = cache/'microsoft-1607'
    if fetch:
        src.mkdir(parents=True, exist_ok=True)
    for name, expect in BLOBS.items():
        f = src/name
        if f.is_file():
            raw = f.read_bytes()
        elif fetch:
            path = name if name == 'LICENSE' else 'sd/miniport/sdhc/' + name
            with urlopen(f'https://raw.githubusercontent.com/microsoft/Windows-driver-samples/{SAMPLE}/{path}', timeout=30) as res:
                raw = res.read()
        else:
            raise FileNotFoundError(f'{f}, see --fetch')
        require(hashlib.sha1(f'blob {len(raw)}'.encode() + bytes(1) + raw).hexdigest() == expect, 'Unrecognized ' + name)
        if not f.exists():
            with f.open('xb') as out:
                out.write(raw)
    lib = cache/'sdport.lib'
    if fetch and not lib.exists():
        from stage_wdk_rs5 import Volume, KIT as ISO_KIT
        volume = Volume(False)
        typ, size, extents = volume.entry(volume.locate(ISO_KIT + '/Lib/10.0.17763.0/km/arm/sdport.lib'))
        require((typ, size, extents) == (5, 5944, [(1351553024, 5944)]), 'Unexpected EWDK library extent')
        raw = volume.fetch(*extents[0]); require(digest(raw) == LIB_SHA, 'Wrong ARM SDPORT library')
        with lib.open('xb') as out:
            out.write(raw)
    require(digest(lib.read_bytes()) == LIB_SHA, 'Wrong ARM SDPORT library')
    return src, lib


def target_file(path):
    return media_run('wimlib-imagex','extract',INSTALL_WIM,'1','Windows/'+path,'--to-stdout').stdout


def exports(raw, expected, name):
    require(digest(raw) == expected, 'Unexpected target ' + name)
    pe = pefile.PE(data=raw)
    return {s.name.decode() for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name}


def native_build(work, sample, library, source_dir=HERE):
    def win(path):
        return 'Z:' + str(path).replace('/', chr(92))
    kit = work/'kit'; kit.symlink_to(KIT, target_is_directory=True)
    (work/'sample').symlink_to(sample, target_is_directory=True)
    (work/'src').symlink_to(source_dir, target_is_directory=True)
    (work/'sdport.lib').symlink_to(library)
    vc = kit/'VC/14.15.26726/bin/Hostx64'
    env = dict(os.environ, WINEPREFIX=str(work/'wine'), WINEARCH='win64', WINEDEBUG='-all',
               WINEPATH=win(vc/'arm') + ';' + win(vc/'x64'), WINEESYNC='0',
               WINEDLLOVERRIDES='mscoree,mshtml=', VSLANG='1033', VSCMD_SKIP_SENDTELEMETRY='1',
               XDG_DATA_HOME=str(work/'xdg'), XDG_CACHE_HOME=str(work/'cache'))
    (work/'xdg/applications').mkdir(parents=True)
    flags = ['/nologo', '/c', '/TC', '/kernel', '/GS', '/guard:cf', '/Gy', '/O1',
             '/D_ARM_=1', '/D_WIN32_WINNT=0x0A00', '/DNTDDI_VERSION=0x0A000002', '/DNDEBUG',
             '/I' + win(work/'sample'), *['/I' + win(kit/p) for p in INCLUDES]]
    names = ['mochasd3', 'mocha_clock', 'sample_helpers']
    try:
        for name in names:
            subprocess.run(['wine', vc/'arm/cl.exe', *flags, '/Fo'+name+'.obj', win(work/'src'/(name+'.c'))],
                           env=env, cwd=work, check=True, timeout=100)
        subprocess.run(['wine', vc/'arm/link.exe', '/nologo', '/machine:arm', '/driver', '/subsystem:native,10.0',
                        '/entry:GsDriverEntry', '/nodefaultlib', '/opt:ref', '/opt:noicf', '/dynamicbase', '/nxcompat',
                        '/guard:cf', '/integritycheck', '/Brepro', '/map:mochasd3.map', '/out:mochasd3.sys',
                        *[name+'.obj' for name in names], 'sdport.lib', '/libpath:'+win(kit/'Lib/10.0.17763.0/km/arm'),
                        'ntoskrnl.lib', 'hal.lib', 'bufferoverflowfastfailk.lib', 'cfg_support_v1.lib', 'libcntpr.lib'],
                       env=env, cwd=work, check=True, timeout=90)
    finally:
        subprocess.run(['wineserver', '-k'], env=env, cwd=work, check=False, timeout=15)
    raw = (work/'mochasd3.sys').read_bytes()
    pe = pefile.PE(data=raw)
    symbols = {}
    for line in (work/'mochasd3.map').read_text().splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1].startswith(('Mocha','DriverEntry','SdhcSlotGetResponse','SdhcGetSlotCapabilities')) and re.fullmatch('[0-9A-Fa-f]{8,16}',parts[2]):
            symbols[parts[1]] = int(parts[2],16) - pe.OPTIONAL_HEADER.ImageBase
    require('MochaIssueRequest' in symbols and 'MochaInitialize' in symbols, 'Missing board callbacks in PE map')
    return raw, symbols


def write_file(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
    Path(tmp.name).replace(path)


def verify_acpi(path):
    iasl = ROOT/'.deps/acpica/usr/bin/iasl'
    subprocess.run([iasl, '-p', path/'SDC3', HERE/'SDC3.asl'], cwd=path, check=True)
    aml = (path/'SDC3.aml').read_bytes()
    require(aml[:4] == b'SSDT' and not sum(aml)%256, 'Bad board AML')
    subprocess.run([iasl, '-p', path/'decoded', '-d', path/'SDC3.aml'], cwd=path, check=True)
    dsl = (path/'decoded.dsl').read_text().upper()
    require(all(key in dsl for key in ['MOCH0003','PNP0D40','NVIDIA,TEGRA124-SDHCI','0X700B0400','MCKH','0X600061BC','MCDS','0X6000D504']), 'Incorrect ACPI')
    return aml


def build(cache, out, fetch):
    sample, lib = inputs(cache, fetch)
    count = verified_inputs()
    port = target_file('System32/drivers/sdport.sys')
    providers = {'sdport.sys': exports(port, PORT_SHA, 'sdport.sys'),
                 'ntoskrnl.exe': exports(target_file('System32/ntoskrnl.exe'), KERNEL_SHA, 'ntoskrnl.exe'),
                 'hal.dll': exports(target_file('System32/hal.dll'), HAL_SHA, 'hal.dll')}
    require(pefile.PE(data=port).get_data(0xf70c,4) == bytes.fromhex('4c224146'), 'Unexpected SDPORT registration ABI')
    baseline = None
    for _ in range(2):
        with tempfile.TemporaryDirectory(prefix='mochasd3-arm-') as tmp:
            work = Path(tmp)
            sources = work / 'legacy-sources'
            sources.mkdir()
            for name, data in pinned_sources(HERE / 'legacy', LEGACY_BOARD_HASHES):
                (sources / name).write_bytes(data)
            raw, symbols = native_build(work, sample, lib, source_dir=sources)
            aml = verify_acpi(work)
            if baseline is not None:
                require((raw,symbols,aml) == baseline, 'Independent rebuild changed')
            baseline = raw,symbols,aml
    pe = pefile.PE(data=raw)
    require((pe.FILE_HEADER.Machine,pe.OPTIONAL_HEADER.Magic,pe.OPTIONAL_HEADER.Subsystem) == (0x1c4,0x10b,1), 'Wrong native target')
    require(pe.OPTIONAL_HEADER.DllCharacteristics & 0x41c0 == 0x41c0 and pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size == 0, 'Unexpected image flags')
    imports = {m.dll.decode().lower(): sorted(s.name.decode() for s in m.imports) for m in pe.DIRECTORY_ENTRY_IMPORT}
    for dll,names in imports.items():
        require(dll in providers and set(names) <= providers[dll], f'Unresolved target imports {dll}: {set(names)-providers.get(dll,set())}')
    require('SdPortInitialize' in imports['sdport.sys'] and not any('Pci' in name for name in imports['sdport.sys']), 'Wrong host registration')
    inf = (HERE/'mochasd3.inf').read_text()
    model = re.search(r'(?ms)^\[Board.NTarm.10.0\]\n(.*?)\n\[',inf)[1].strip()
    require(model == '%SD3%=MochaSD3,ACPI'+chr(92)+'MOCH0003' and 'BootFlags,0x00010001,0x00000008' in inf,'Unexpected INF binding')
    windows_inf = (chr(0xfeff) + inf.replace(chr(10),chr(13)+chr(10))).encode('utf-16le')
    out.mkdir(parents=True, exist_ok=True)
    manifest = dict(machine='ARMNT', target='10.0.15035.0', sample_revision=SAMPLE, wdk_inputs=count,
                    port_sha256=PORT_SHA, arm_sdport_lib_sha256=LIB_SHA, kernel_sha256=KERNEL_SHA, hal_sha256=HAL_SHA,
                    build_count=2, image='mochasd3.sys', sha256=digest(raw), bytes=len(raw), signed=False,
                    inf_sha256=digest(windows_inf), aml_sha256=digest(aml), characteristics=hex(pe.OPTIONAL_HEADER.DllCharacteristics),
                    hardware_id=r'ACPI'+chr(92)+'MOCH0003', imports=imports, symbols=symbols)
    for name, data in [('mochasd3.sys',raw),('mochasd3.inf',windows_inf),('SDC3.aml',aml),('build.json',(json.dumps(manifest,indent=2)+chr(10)).encode())]:
        write_file(out/name,data)
    print(f"{out/'mochasd3.sys'} {len(raw)} bytes SHA-256 {manifest['sha256']} (two clean links)")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, default=CACHE)
    parser.add_argument('--output', type=Path, default=OUT)
    parser.add_argument('--fetch', action='store_true')
    args = parser.parse_args()
    build(args.inputs.resolve(),args.output.resolve(),args.fetch)
