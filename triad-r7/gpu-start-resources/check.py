#!/usr/bin/python3
"""Compile the real WDK object, check published AML and replay on ARM Thumb offline."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import pefile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
KIT = ROOT / '.deps/wdk-rs5'
VER = '10.0.17763.0'
LLVM = ROOT / 'desktop/.build/tools/usr'
CC = LLVM / 'bin/clang-18'
LD = LLVM / 'lib/llvm-18/bin/lld-link'
LIB = KIT / 'Lib' / VER / 'km/arm/ntoskrnl.lib'
PUB = ROOT / 'build/windows-triad-r7'
AML_PIN = 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc'
KERNEL_PIN = '4d543dcdce34d2dbc110e7d9e3c579d19574b2c68bdc75a205df3c9e0f8756d1'
API = ('MochaGpuCollectStartResources', 'MochaGpuDecodeTranslatedCopy',
       'MochaGpuDescribeSpan', 'MochaGpuForgetStartResources')


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def board(w):
    paths = [PUB / n / 'gpu.aml' for n in ('board', 'passive-board')]
    b = paths[0].read_bytes()
    need(paths[1].read_bytes() == b and sha(b) == AML_PIN and b[:4] == b'SSDT'
         and not sum(b) % 256 and struct.unpack_from('<I', b, 4)[0] == len(b), 'unrecognized board SSDT')
    (w / 'gpu.aml').write_bytes(b)
    subprocess.run([ROOT / '.deps/acpica/usr/bin/iasl', '-d', 'gpu.aml'], cwd=w, check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    d = re.sub(r'//[^\n]*|/\*.*?\*/', '', (w / 'gpu.dsl').read_text(), flags=re.S)
    need(re.findall(r'Device\s*\((\w+)\)', d) == ['G20A'] and all(x in d for x in
        ('Name (_HID, "MOCH0016")', 'Name (_UID, Zero)', 'Name (_STA, 0x0F)', 'Name (_CRS, ResourceTemplate')), 'GPU SSDT identity')
    mem = [(int(a,16), int(n,16)) for a,n in re.findall(
        r'Memory32Fixed\s*\(ReadWrite,\s*(0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+)', d)]
    gsi = [int(v,16) for v in re.findall(
        r'Interrupt\s*\(ResourceConsumer,\s*Level,\s*ActiveHigh,\s*Exclusive[^)]*\)\s*\{\s*(0x[0-9A-Fa-f]+)', d)]
    need(mem == [(0x57000000,0x1000000),(0x58000000,0x1000000)] and gsi == [189,190], 'GPU SSDT resources')
    return {'files': [str(p.relative_to(ROOT)) for p in paths], 'sha256': sha(b), 'bytes': len(b),
            'device': 'G20A', 'hid': 'MOCH0016', 'uid': 0, 'sta': 15, 'memory': mem, 'gsis': gsi}


def compile_unit(w, src, objname, local_inputs):
    inc = [KIT / 'Include' / VER / n for n in ('km', 'shared', 'km/crt')] + [KIT / 'VC/14.15.26726/include']
    roots = [{'type': 'directory', 'name': str(d), 'contents': [
        {'type': 'file', 'name': f.name, 'external-contents': str(f)} for f in sorted(d.iterdir()) if f.is_file()]} for d in inc]
    (w / 'vfs.json').write_text(json.dumps({'version': 0, 'case-sensitive': False, 'roots': roots}))
    flags = ['--target=thumbv7-pc-windows-msvc','-mcpu=cortex-a15','-mfpu=none',
        '-ffreestanding','-mno-unaligned-access','-fno-vectorize','-fno-slp-vectorize',
        '-fms-extensions','-fms-compatibility-version=19.15','-mno-incremental-linker-compatible',
        '-std=c11','-O2','-Wall','-Wextra','-Werror','-D_ARM_=1','-D_KERNEL_MODE=1',
        '-D_WIN32_WINNT=0x0A00','-DNTDDI_VERSION=0x0A000003','-DDXGKDDI_INTERFACE_VERSION=0x300e',
        '-ivfsoverlay','vfs.json']
    for p in inc:
        flags.extend(('-isystem', str(p)))
    subprocess.run([CC, *flags, '-MD', '-MF','deps.d','-c',src,'-o',objname], cwd=w, check=True)
    manifest = json.loads((KIT / 'manifest.json').read_bytes())['files']
    deps = {Path(s).resolve() for s in shlex.split((w / 'deps.d').read_text().partition(':')[2].replace('\\\n',' '))}
    used = {}
    need(set(local_inputs) <= deps, 'required local input missing from compile')
    for p in sorted((deps - set(local_inputs)) | {LIB}):
        f = p.relative_to(KIT).as_posix(); digest = sha(p.read_bytes())
        need(digest == manifest[f]['sha256'], 'kit manifest mismatch: '+f); used[f] = digest
    need(all('Include/'+VER+'/km/'+f in used for f in ('ntddk.h','dispmprt.h','wdm.h')), 'missing WDK headers')
    return used


def link_replay(w, objects, api):
    subprocess.run([LD,'/dll','/noentry','/machine:arm','/subsystem:console,10.00','/nodefaultlib',
        '/nxcompat','/dynamicbase','/timestamp:0','/out:replay.dll',*objects,LIB,
        *('/export:'+n for n in api)],cwd=w,check=True)


def compile_obj(w):
    src = HERE / 'start_resources.c'
    used = compile_unit(w, src, 'start_resources.obj', [src,HERE / 'start_resources.h'])
    link_replay(w, ['start_resources.obj'], API)
    return used


def audit(w, object_name='start_resources.obj', api=API, undefined=(b'__imp_IoGetDeviceProperty',)):
    o = (w / object_name).read_bytes()
    need(struct.unpack_from('<H',o)[0] == 0x1c4, 'object is not ARMNT')
    pe = pefile.PE(str(w / 'replay.dll')); h = pe.OPTIONAL_HEADER
    need((pe.FILE_HEADER.Machine,h.Magic,h.Subsystem,h.AddressOfEntryPoint) == (0x1c4,0x10b,3,0)
         and set(x.name.decode() for x in pe.DIRECTORY_ENTRY_EXPORT.symbols) == set(api), 'not a no-entry PE32 test container')
    need(not any(h.DATA_DIRECTORY[i].Size for i in (4,9,13)) and not any(
        s.Characteristics & 0xa0000000 == 0xa0000000 for s in pe.sections), 'unexpected signature/TLS/delay-import/W+X')
    imports = {i.dll.decode().lower(): [s.name.decode() for s in i.imports] for i in pe.DIRECTORY_ENTRY_IMPORT}
    need(imports == {'ntoskrnl.exe':['IoGetDeviceProperty']} and
         not any(s.Characteristics & 0x80000000 for s in pe.sections), 'unexpected imports or writable section: '+str(imports))
    pos,n = struct.unpack_from('<II',o,8); strings = o[pos+18*n:]; i = 0; undef = []
    while i < n:
        name,_,section,_,storage,aux = struct.unpack_from('<8sIhHBB',o,pos+18*i)
        if section == 0 and storage == 2:
            undef.append(name.rstrip(bytes(1)) if any(name[:4]) else strings[struct.unpack_from('<I',name,4)[0]:].split(bytes(1))[0])
        i += aux+1
    need(sorted(undef) == sorted(undefined), 'unexpected undefined symbol: '+str(undef))
    return imports


def check_target(imports, path):
    if path is None:
        path = next((p for p in sorted((ROOT / 'build').glob('win15035-idle-check.*/ntoskrnl.exe'))
                     if sha(p.read_bytes()) == KERNEL_PIN), None)
    need(path is not None and sha(path.read_bytes()) == KERNEL_PIN, 'need existing pinned 15035 ARM32 ntoskrnl.exe for export check')
    pe = pefile.PE(str(path),fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
    exports = {s.name.decode('ascii') for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name and not s.forwarder}
    need(pe.FILE_HEADER.Machine == 0x1c4 and set(imports['ntoskrnl.exe']) <= exports, 'missing ARMNT export')
    return {'sha256':KERNEL_PIN, 'armnt_exports_present': imports['ntoskrnl.exe'], 'loader_tested': False}


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('--json',action='store_true',help='print the complete verification report to stdout')
    args.add_argument('--kernel',type=Path,help='path to the pinned, already extracted 15035 ARM32 kernel; read only')
    a = args.parse_args()
    from replay import run
    with tempfile.TemporaryDirectory(prefix='mocha-gpu-start-') as tmp:
        work = Path(tmp); evidence = board(work); headers = compile_obj(work); imports = audit(work)
        target = check_target(imports,a.kernel)
        second = work / 'second'; second.mkdir(); compile_obj(second)
        for f in ('start_resources.obj','replay.dll'):
            need((work/f).read_bytes() == (second/f).read_bytes(), 'non-reproducible: '+f)
        tests = run(work/'replay.dll', evidence)
        obj = (work/'start_resources.obj').read_bytes()
        report = {'board': evidence, 'object': {'bytes':len(obj), 'sha256':sha(obj), 'machine':'ARMNT', 'reproducible':True},
            'wdk': VER, 'ntddi': '0x0A000003 (RS2)', 'graphics_header_version': '0x300e (uses public Vista callback prefix)',
            'compiler': subprocess.check_output([CC,'--version'], text=True).splitlines()[0],
            'linker': subprocess.check_output([LD,'--version'], text=True).strip(),
            'kit_inputs': headers, 'source_sha256': {p:sha((HERE/p).read_bytes()) for p in
                ('start_resources.c','start_resources.h','check.py','replay.py')},
            'target_kernel': target, 'imports': imports, 'arm_thumb_replay': tests,
            'os_ran': False, 'actual_pnp_assignment_captured':False, 'hardware_access':False,
            'delivery':'linkable object only; no entry, package, .sys, .inf, signing or install'}
        print(json.dumps(report if a.json else {'object':report['object'], 'imports':imports,'tests':tests},indent=2))


if __name__ == '__main__':
    main()
