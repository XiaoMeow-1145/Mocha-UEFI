#!/usr/bin/python3
"""Compile the 15035 ARMNT miniports and the Mocha board transport using the RS5 EWDK."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT/'touch-platform'))
import verify_wdk as wdk

OUT = ROOT/'build/windows-avwifi-15035/audio-windows'
KIT = OUT/'kit'
STEM = 'MochaAud'
EXTRA = {'portcls.lib': '6ab9d7a901b3ecdc8ac05565e832f22cadd9d18d8af5893cb9f26cdc2e12c8e9',
         'ks.lib': 'f33d3ceaa236372fac44ea907cfd8e72cadb45dd12b1c01475690cdcebce70be',
         'c1xx.dll': 'dbab896a082c3aa852384d31402a4ec8b2bbbb8c2fc2592ad30b421e6f4806c7'}
ABI = {'MochaBoard' + n for n in ('Open', 'Close', 'Alloc', 'Free', 'State', 'Position')}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def win(path):
    return 'Z:' + str(path).replace('/', chr(92))


def coff_symbols(obj):
    data = obj.read_bytes()
    machine, _, _, table, count = struct.unpack_from('<HHIII', data)
    if machine != 0x1c4:
        raise ValueError(f'{obj.name} is not ARMNT')
    strings = table + 18*count
    found = {}
    i = 0
    while i < count:
        p = table + 18*i
        raw_name, _, section, _, storage, aux = struct.unpack_from('<8sIhHBB', data, p)
        if raw_name[:4] == bytes(4):
            start = strings + int.from_bytes(raw_name[4:], 'little')
            name = data[start:data.index(0, start)].decode('ascii')
        else:
            name = raw_name.rstrip(bytes(1)).decode('ascii')
        if storage == 2:
            found[name] = section
        i += 1 + aux
    return found


def build(temp, endpoint_only):
    count = wdk.verified_inputs()
    for name, expected in EXTRA.items():
        if not (KIT/name).is_file() or digest(KIT/name) != expected:
            raise ValueError('Missing or changed '+name+'; run audio-windows/stage_libs.py --direct')
    print(f'Checked {count} EWDK files and 3 audio kit inputs', flush=True)
    host = wdk.KIT/'VC/14.15.26726/bin/Hostx64'
    arm = temp/'arm'
    arm.mkdir()
    for file in (host/'arm').iterdir():
        (arm/file.name).symlink_to(file)
    (arm/'c1xx.dll').symlink_to(KIT/'c1xx.dll')
    env = dict(os.environ, WINEPREFIX=str(temp/'wine'), WINEARCH='win64', WINEDEBUG='-all',
               WINEPATH=win(arm)+';'+win(host/'x64'), WINEESYNC='0', VSLANG='1033',
               VSCMD_SKIP_SENDTELEMETRY='1', WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=')
    # Initialize this private prefix separately. The first boot can outlast an actual compile.
    subprocess.run(['wine', 'cmd', '/d', '/c', 'exit /b 0'], env=env, cwd=temp, timeout=600, check=True)
    def invoke(tool, *args):
        subprocess.run(['wine', str(arm/tool), *args], env=env, cwd=temp, timeout=180, check=True)
    includes = [wdk.KIT/p for p in wdk.INCLUDES if '/wdf/' not in p]
    flags = ['/nologo', '/c', '/kernel', '/GS', '/O1', '/Gy', '/guard:cf', '/Zl', '/W3', '/D_ARM_=1',
             '/D_WIN32_WINNT=0x0A00', '/DNTDDI_VERSION=0x0A000003', *['/I'+win(p) for p in includes]]
    endpoint = [HERE/name for name in ('adapter.cpp', 'filters.cpp', 'stream.cpp')]
    backend = [] if endpoint_only else sorted((ROOT/'audio-speaker').glob('*.c'))
    objects = []
    required, defined = set(), set()
    sources = {}
    try:
        for source in endpoint + backend:
            obj = temp/(source.stem+'.obj')
            language = ['/TP', '/GR-'] if source in endpoint else ['/TC']
            invoke('cl.exe', *flags, *language, '/Fo'+win(obj), win(source))
            symbols = coff_symbols(obj)
            names = {name for name, section in symbols.items() if name in ABI and (section == 0 if source in endpoint else section > 0)}
            (required if source in endpoint else defined).update(names)
            sources[str(source.relative_to(ROOT))] = dict(sha256=digest(source), board_symbols=sorted(names))
            objects.append(obj)
        if required != ABI or (not endpoint_only and defined != ABI):
            raise ValueError(f'Hardware ABI mismatch, required={sorted(required)}, defined={sorted(defined)}')
        obj_dir = OUT/'objects'
        obj_dir.mkdir(exist_ok=True)
        for obj in objects:
            shutil.copyfile(obj, obj_dir/obj.name)
        for header in (ROOT/'audio-speaker').glob('*.h'):
            sources[str(header.relative_to(ROOT))] = dict(sha256=digest(header))
        for header in HERE.glob('*.h'):
            sources[str(header.relative_to(ROOT))] = dict(sha256=digest(header))
        report = dict(board_commit='8e2ed51f321777d3e1f21d9d72effaa9420ddd4e', target='ARMNT 15035', compiler='MSVC 19.15.26726', kit='10.0.17763.0',
                      endpoint_only=endpoint_only, sources=sources, extra_kit_sha256=EXTRA)
        if not endpoint_only:
            image, map_file = temp/(STEM+'.sys'), temp/(STEM+'.map')
            invoke('link.exe', '/nologo', '/machine:arm', '/driver', '/subsystem:native,10.00', '/entry:GsDriverEntry',
                   '/nodefaultlib', '/Brepro', '/opt:ref', '/opt:icf', '/dynamicbase', '/nxcompat', '/guard:cf', '/integritycheck',
                   '/out:'+win(image), '/map:'+win(map_file), *map(win, objects), '/libpath:'+win(KIT),
                   '/libpath:'+win(wdk.KIT/wdk.LIBDIRS[0]), 'portcls.lib', 'ks.lib', 'ntoskrnl.lib', 'hal.lib',
                   'bufferoverflowfastfailk.lib', 'cfg_support_v1.lib', 'libcntpr.lib')
            imports = wdk.inspect_image(image)
            if 'portcls.sys' not in imports or 'ntoskrnl.exe' not in imports:
                raise ValueError(f'Unexpected imports {imports}')
            flat = OUT/'unsigned'
            flat.mkdir(exist_ok=True)
            shutil.copyfile(image, flat/image.name)
            shutil.copyfile(map_file, OUT/map_file.name)
            (flat/(STEM+'.inf')).write_bytes((HERE/(STEM+'.inf')).read_text().replace('\n', '\r\n').encode('utf-16'))
            report['sys_sha256'] = digest(image)
            report['map_sha256'] = digest(map_file)
        if not endpoint_only:
            layout = ROOT/'audio-speaker/tests/arm_layout.c'
            probe = temp/'arm_layout.obj'
            invoke('cl.exe', '/nologo', '/c', '/TC', *[f for f in flags if f not in ('/c','/nologo')], '/Fo'+win(probe), win(layout))
            # Only one read-only initialized data section is emitted by this TU.
            data = probe.read_bytes()
            sections, = struct.unpack_from('<H', data, 2)
            sections_at = 20 + struct.unpack_from('<H', data, 16)[0]
            chunks = []
            for i in range(sections):
                hdr = sections_at+40*i
                if data[hdr:hdr+8].rstrip(bytes(1)) == b'.rdata':
                    size, off = struct.unpack_from('<II', data, hdr+16)
                    if size: chunks.append(data[off:off+size])
            names = ['sizeof']+[line.split(', ')[1].split(')')[0] for line in layout.read_text().splitlines() if 'FIELD_OFFSET(' in line]
            if len(chunks)!=1 or len(chunks[0])!=4*len(names): raise ValueError('invalid ARM layout probe')
            (OUT/'arm-layout.json').write_text(json.dumps(dict(zip(names,struct.unpack('<'+'I'*len(names),chunks[0]))),indent=2)+'\n')
        # The PE console test links the actual driver filter object unchanged.
        probe = temp/'verify_filters.obj'
        invoke('cl.exe', *flags, '/TP', '/GR-', '/GS-', '/guard:cf-', '/Fo'+win(probe), win(HERE/'verify_filters.cpp'))
        libs = []
        for module, names in {'kernel32': ('GetStdHandle', 'WriteFile', 'ExitProcess'),
                              'ntdll': ('memcmp', 'memcpy', 'memset')}.items():
            definition = temp/(module+'.def')
            definition.write_text('LIBRARY '+module+'.dll\nEXPORTS\n'+'\n'.join(names)+'\n')
            library = temp/(module+'.lib')
            invoke('link.exe', '/lib', '/nologo', '/machine:arm', '/def:'+win(definition), '/out:'+win(library))
            libs.append(win(library))
        exe = temp/'FILTERS.EXE'
        invoke('link.exe', '/nologo', '/machine:arm', '/subsystem:console,6.02', '/entry:FilterMain', '/nodefaultlib',
               '/Brepro', '/opt:ref', '/dynamicbase', '/nxcompat', '/out:'+win(exe), win(probe), win(temp/'filters.obj'), *libs)
        shutil.copyfile(exe, OUT/exe.name)
        report['filter_probe'] = {'sha256': digest(exe), 'source_sha256': digest(HERE/'verify_filters.cpp'),
                                  'shared_filter_object_sha256': digest(temp/'filters.obj')}
        name = 'endpoint-objects.json' if endpoint_only else 'build.json'
        (OUT/name).write_text(json.dumps(report, indent=2)+'\n')
        print(name, flush=True)
    finally:
        subprocess.run(['wineserver', '-k'], env=env, check=False, timeout=15)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint-only', action='store_true', help='compile and inspect the three miniport objects without linking a SYS')
    parser.add_argument('--out', required=True, type=Path, help='new build directory (must not exist); legacy kit is read-only')
    args = parser.parse_args()
    OUT = args.out.resolve()
    legacy = (ROOT/'build/windows-avwifi-15035').resolve()
    if OUT == legacy or legacy in OUT.parents:
        parser.error('choose an output outside the existing integration build')
    OUT.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='mocha-audio-compile-') as work:
        build(Path(work), args.endpoint_only)
