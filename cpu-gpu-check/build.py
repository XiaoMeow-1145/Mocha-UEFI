#!/usr/bin/python3
"""Offline ARM32 MochaCompute build; verify against unmodified Enterprise 15035 index 1.

  /usr/bin/python3 -B cpu-gpu-check/build.py    # from mocha-uefi
  /usr/bin/python3 -B cpu-gpu-check/package.py # execute tests and publish the ZIP

Does not mount or modify the target image. Requires pefile, the cached/pinned SDK
.deb, the local LLVM 18 tools and wimlib (same inputs as audio-wifi-check/build.py).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import tarfile
import xml.etree.ElementTree as ET

import pefile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = ROOT / 'build/windows-cpu-gpu-15035-r6/check-v2'
TOOLS = ROOT / 'desktop/.build/tools/usr'
CLANG = TOOLS / 'bin/clang-18'
LINK = TOOLS / 'lib/llvm-18/bin/lld-link'
WIMTOOLS = ROOT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
WIM = ROOT / '.deps/windows-media/15035-arm32/sources/install.wim'
WIM_SHA = '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178'
SDK = ROOT / 'build/windows-avwifi-15035/check/sdk/mingw-w64-common_11.0.1-3build1_all.deb'
SDK_SHA = '4a42fd30fbc3838c58c929d8a4882682fc12408bb7a0e6cafa913c0f0a57c187'
EXE = 'MochaCompute.exe'
SOURCES = ('main.c', 'cpu.c', 'display.c', 'logic.c')
STATIC = ('kernel32.dll', 'msvcrt.dll', 'ntdll.dll', 'shell32.dll')
DYNAMIC = {'dxgi.dll': ['CreateDXGIFactory1'], 'd3d11.dll': ['D3D11CreateDevice'],
           'd3dcompiler_47.dll': ['D3DCompile']}
SYMBOLS = {'mainCRTStartup': 'main.c', 'report': 'main.c', 'wide': 'main.c',
           'inspect_cpu': 'cpu.c', 'inspect_display': 'display.c',
           'madt_parse': 'logic.c', 'pixels_match': 'logic.c', 'local_nvidia': 'logic.c'}
FLAGS = ['--target=armv7-w64-windows-gnu', '-mthumb', '-mcpu=cortex-a15', '-mfloat-abi=hard',
         '-mfpu=vfpv3-d16', '-std=gnu11', '-Os', '-fms-extensions', '-ffreestanding', '-fno-builtin',
         '-fno-stack-protector', '-ffunction-sections', '-fdata-sections', '-Wall', '-Wextra', '-Werror']
LINKFLAGS = ['/machine:arm', '/subsystem:console,6.02', '/entry:mainCRTStartup', '/nodefaultlib',
             '/timestamp:0', '/dynamicbase', '/nxcompat', '/opt:ref', '/wx']


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def put_json(p, obj):
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True) + '\n', encoding='utf-8')


def run(args, **kw):
    return subprocess.run(args, check=True, **kw)


def wim(*args, **kw):
    env = dict(os.environ, LD_LIBRARY_PATH=str(WIMTOOLS / 'lib/x86_64-linux-gnu'),
               WIMLIB_IMAGEX_IGNORE_CASE='1')
    return run([WIMTOOLS/'bin/wimlib-imagex', *args], env=env, **kw)


def identity():
    need(sha(WIM) == WIM_SHA, 'Wrong original Enterprise install.wim SHA-256')
    xml = ET.fromstring(wim('info', WIM, '--xml', stdout=subprocess.PIPE).stdout)
    image = xml.find("./IMAGE[@INDEX='1']")
    need(image is not None, 'Missing WIM image index 1')
    metadata = {key: image.findtext('WINDOWS/' + key) for key in ('ARCH', 'EDITIONID', 'VERSION/BUILD')}
    need(metadata == {'ARCH': '5', 'EDITIONID': 'Enterprise', 'VERSION/BUILD': '15035'},
         'Wrong WIM index metadata: ' + str(metadata))
    return dict(file='sources/install.wim', index=1, sha256=WIM_SHA, metadata=metadata)


def verified_sdk(sdk):
    prefix = './usr/share/mingw-w64/include/'
    include = sdk.parent/'usr/share/mingw-w64/include'
    expected = set()
    with subprocess.Popen(['dpkg-deb', '--fsys-tarfile', sdk], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode='r|') as tar:
            for h in tar:
                if not h.name.startswith(prefix) or h.isdir():
                    continue
                rel = h.name[len(prefix):]; p = include/rel; expected.add(rel)
                if h.issym():
                    need(p.is_symlink() and os.readlink(p) == h.linkname, 'Wrong SDK symlink: '+rel)
                else:
                    need(h.isfile() and not p.is_symlink() and sha(p) == hashlib.sha256(tar.extractfile(h).read()).hexdigest(),
                         'Wrong cached SDK header: '+rel)
        proc.stdout.read(); need(proc.wait() == 0, 'Failed to stream SDK package')
    need(expected and expected == {p.relative_to(include).as_posix() for p in include.rglob('*') if not p.is_dir()},
         'Extra or missing SDK headers in existing cache')
    return include


def schema_v6(pe):
    data = next(s.get_data() for s in pe.sections if s.Name.rstrip(b'\0') == b'.apiset')
    version, size, _, count, entries, _, _ = struct.unpack_from('<7I', data)
    need(version == 6 and size <= len(data), 'Unexpected 15035 API-set schema')
    def text(at, n):
        need(n % 2 == 0 and at + n <= size, 'Bad API-set string')
        return data[at:at+n].decode('utf-16-le').lower()
    mapping = {}
    for i in range(count):
        _, off, length, hashed, values, nvalues = struct.unpack_from('<6I', data, entries+i*24)
        hosts = {}
        for j in range(nvalues):
            _, alias, alen, host, hlen = struct.unpack_from('<5I', data, values+j*20)
            if hlen:
                hosts[text(alias, alen)] = text(host, hlen)
        mapping[text(off, length)] = mapping[text(off, hashed)] = hosts
    return mapping


class Providers:
    def __init__(self, tmp):
        self.tmp = tmp
        self.tables = {}
        self.files = {}
        self.extract([*STATIC, *DYNAMIC, 'apisetschema.dll'])
        with pefile.PE(str(self.files['apisetschema.dll']), fast_load=True) as pe:
            self.apisets = schema_v6(pe)

    def extract(self, names):
        for name in names:
            need(re.fullmatch(r'[\w-]+\.dll', name) is not None, 'Invalid provider: ' + name)
        wim('extract', WIM, '1', *['/Windows/System32/' + n for n in names],
            '--dest-dir='+str(self.tmp), '--no-acls', stdout=subprocess.DEVNULL)
        paths = {p.name.lower(): p for p in self.tmp.iterdir() if p.is_file()}
        self.files.update({n: paths[n] for n in names})

    def exports(self, name):
        if name not in self.tables:
            if name not in self.files:
                self.extract([name])
            with pefile.PE(str(self.files[name]), fast_load=True) as pe:
                need((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) == (0x1c4, 0x10b),
                     'Not an ARMNT PE32 export provider: ' + name)
                pe.parse_data_directories(directories=[0])
                table = {}
                for s in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    fwd = s.forwarder.decode('ascii') if s.forwarder else None
                    sec = pe.get_section_by_rva(s.address & ~1)
                    code = bool(sec and sec.Characteristics & 0x20000000 and s.address & 1)
                    result = (fwd, s.address, code)
                    table['#' + str(s.ordinal)] = result
                    if s.name:
                        table[s.name.decode('ascii')] = result
                self.tables[name] = table
        return self.tables[name]

    def resolve(self, dll, symbol):
        path, seen = [], set()
        while (dll, symbol) not in seen:
            seen.add((dll, symbol)); path.append(dll + '!' + symbol)
            table = self.exports(dll)
            need(symbol in table, 'Missing 15035 export: ' + ' -> '.join(path))
            fwd, rva, code = table[symbol]
            if not fwd:
                need(code, 'Not a Thumb code export: ' + ' -> '.join(path))
                return dict(path=path, thumb_export_rva=hex(rva))
            host, symbol = fwd.rsplit('.', 1)
            host = host.lower().removesuffix('.dll')
            if host.startswith(('api-', 'ext-')):
                aliases = self.apisets.get(host, self.apisets.get(host.rsplit('-', 1)[0], {}))
                path.append(host + '!' + symbol)
                host = aliases.get(dll, aliases.get(''))
                need(host, 'Unresolved API-set host: ' + ' -> '.join(path))
            dll = host if host.endswith('.dll') else host + '.dll'
        raise ValueError('Export forwarder cycle: ' + ' -> '.join(path))


def compile_once(tmp, include, providers):
    libs = []
    for dll in STATIC:
        names = sorted(n for n in providers.exports(dll) if not n.startswith('#'))
        stem = dll[:-4]
        (tmp/(stem+'.def')).write_text('LIBRARY '+dll+'\nEXPORTS\n'+'\n'.join(names)+'\n', encoding='ascii')
        run([LINK, '/lib', '/machine:arm', '/def:'+stem+'.def', '/out:'+stem+'.lib'], cwd=tmp)
        libs.append(stem+'.lib')
    objects = []
    for src in SOURCES:
        obj = src + '.obj'
        run([CLANG, *FLAGS, '-isystem', include, '-c', HERE/src, '-o', obj], cwd=tmp)
        objects.append(obj)
    run([LINK, *LINKFLAGS, '/map:link.map', '/out:'+EXE, *objects, *libs], cwd=tmp)
    return tmp/EXE


def audit(image, providers):
    raw = image.read_bytes()
    with pefile.PE(data=raw) as pe:
        opt = pe.OPTIONAL_HEADER
        need((pe.FILE_HEADER.Machine, opt.Magic, opt.AddressOfEntryPoint & 1, opt.Subsystem,
              pe.FILE_HEADER.TimeDateStamp) == (0x1c4, 0x10b, 1, 3, 0), 'Unexpected final PE header')
        need(opt.DllCharacteristics & 0x140 == 0x140 and not pe.FILE_HEADER.Characteristics & 0x2000,
             'Expected ASLR + NX console executable, not DLL')
        need(not any(opt.DATA_DIRECTORY[d].Size for d in (0, 4, 9, 13)), 'Unexpected export, signature, TLS or delay import')
        need(not any(s.Characteristics & 0x20000000 and s.Characteristics & 0x80000000 for s in pe.sections),
             'Writable executable section')
        imports = {d.dll.decode('ascii').lower(): sorted(s.name.decode('ascii') for s in d.imports)
                   for d in pe.DIRECTORY_ENTRY_IMPORT}
        need(set(imports) == set(STATIC), 'Unexpected static providers: ' + str(list(imports)))
        need({'LoadLibraryExW', 'GetProcAddress', 'FreeLibrary'} <= set(imports['kernel32.dll']),
             'Missing explicit dynamic load/release imports')
        symbols = {}
        link_map = image.with_name('link.map').read_text(encoding='utf-8')
        for name, src in SYMBOLS.items():
            matches = re.findall(r'^\s*[0-9a-f]+:[0-9a-f]+\s+' + re.escape(name) +
                                 r'\s+([0-9a-f]+)\s+' + re.escape(src+'.obj') + r'\s*$', link_map, re.M|re.I)
            need(len(matches) == 1, f'Expected one linked symbol {src}:{name}, found {matches}')
            rva = (int(matches[0], 16) & ~1) - opt.ImageBase
            section = pe.get_section_by_rva(rva)
            need(section and section.Characteristics & 0x20000000 and
                 rva - section.VirtualAddress < section.SizeOfRawData, 'Missing symbol text: '+name)
            symbols[name] = hex(rva)
        need((opt.AddressOfEntryPoint & ~1) == int(symbols['mainCRTStartup'], 0), 'Wrong linked process entry')
        header = dict(machine='0x01c4 (ARMNT)', magic='PE32', subsystem='Windows CUI',
                      thumb_entry_rva=hex(opt.AddressOfEntryPoint), dll_characteristics=hex(opt.DllCharacteristics),
                      timestamp=pe.FILE_HEADER.TimeDateStamp, preferred_base=hex(opt.ImageBase))
    for dll, names in DYNAMIC.items():
        need((dll+'\0').encode('utf-16-le') in raw.lower(), 'Dynamic DLL literal missing in image: '+dll)
        for name in names:
            need(name.encode('ascii')+b'\0' in raw, 'Dynamic symbol missing in linked image: '+name)
    resolutions = {dll: {n: providers.resolve(dll, n) for n in names}
                   for dll, names in {**imports, **DYNAMIC}.items()}
    return dict(executable=EXE, bytes=len(raw), sha256=sha(image), pe=header, imports=imports,
                dynamic_exports=DYNAMIC, resolutions=resolutions, symbols_rva=symbols)


def build(out=OUT, sdk=SDK, preflight=False):
    original = identity()
    need(sha(sdk) == SDK_SHA, 'Wrong mingw-w64-common header archive')
    out.mkdir(parents=True, exist_ok=True)
    abi = dict(re.findall(r'^#define (\w+) (.+)$', run([CLANG, *FLAGS, '-dM', '-E', '-x', 'c', '-'],
               input='', capture_output=True, text=True).stdout, re.M))
    expected = {'_WIN32': '1', '__ARM_ARCH_7A__': '1', '__thumb2__': '1', '__ARM_PCS_VFP': '1',
                '__SIZEOF_POINTER__': '4', '__WCHAR_WIDTH__': '16', '__BYTE_ORDER__': '__ORDER_LITTLE_ENDIAN__'}
    need(all(abi.get(k) == v for k, v in expected.items()), 'Wrong Windows ARM ABI predefines')
    with tempfile.TemporaryDirectory(prefix='build-', dir=out) as work:
        tmp = Path(work).resolve()
        witness = tmp/'providers'; witness.mkdir()
        providers = Providers(witness)
        if preflight:
            for d, names in DYNAMIC.items():
                print({n:providers.resolve(d, n) for n in names})
            return
        include = verified_sdk(sdk)
        source_names = (*SOURCES, 'inspect.h', 'probe.h', 'build.py')
        def sources(): return {n:sha(HERE/n) for n in source_names}
        before = sources(); digests = []
        for attempt in ('build-A', 'independent-build-B'):
            folder = tmp/attempt; folder.mkdir()
            image = compile_once(folder, include, providers)
            digests.append(sha(image))
        need(digests[0] == digests[1] and sources() == before, 'Two clean builds or source snapshots differ')
        receipt = audit(image, providers)
        receipt.update(original_image=original, reproducible_build_sha256=digests, sources_sha256=before,
                       provider_sha256={n:sha(p) for n,p in providers.files.items()}, sdk_deb_sha256=SDK_SHA,
                       compiler_flags=FLAGS, linker_flags=LINKFLAGS, abi=expected,
                       clang=run([CLANG, '--version'], capture_output=True, text=True).stdout.splitlines()[0],
                       linker=run([LINK, '--version'], capture_output=True, text=True).stdout.strip())
        put_json(tmp/'build.json', receipt)
        os.replace(image, out/EXE); os.replace(tmp/'build.json', out/'build.json')
        print(f"{EXE}: {receipt['bytes']} bytes SHA-256 {digests[0]} (2 clean builds)", flush=True)
        return receipt


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--sdk-deb', type=Path, default=SDK, help='existing pinned SDK archive, never downloaded')
    p.add_argument('--out', type=Path, default=OUT)
    p.add_argument('--preflight', action='store_true', help='verify original WIM, header archive, ABI and dynamic exports only')
    args = p.parse_args()
    build(args.out.resolve(), args.sdk_deb.resolve(), args.preflight)
