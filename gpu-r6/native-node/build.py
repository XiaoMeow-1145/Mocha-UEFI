#!/usr/bin/env python3
"""Build the ARMNT diagnostic. Compare its full import set to actual 15035 WIM providers."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET

import pefile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TOOL = ROOT/'desktop/.build/tools/usr'
CC, LD = TOOL/'bin/clang-18', TOOL/'lib/llvm-18/bin/lld-link'
WIM = ROOT/'.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
REQUIRED = {'cfgmgr32.dll': sorted('CM_Get_Device_ID_List_SizeW CM_Get_Device_ID_ListW CM_Locate_DevNodeW CM_Get_DevNode_PropertyW CM_Get_DevNode_Status CM_Get_First_Log_Conf CM_Get_Next_Res_Des CM_Get_Res_Des_Data_Size CM_Get_Res_Des_Data CM_Free_Res_Des_Handle CM_Free_Log_Conf_Handle'.split()),
            'kernel32.dll': ['ExitProcess', 'GetStdHandle', 'WriteFile']}


def sha(content):
    return hashlib.sha256(content).hexdigest()


def build(td):
    libs = []
    for dll, names in REQUIRED.items():
        definition, lib = td/(dll+'.def'), td/(dll+'.lib')
        definition.write_text('LIBRARY '+dll+'\nEXPORTS\n'+'\n'.join(names)+'\n')
        subprocess.run([LD, '/lib', '/machine:arm', f'/def:{definition}', f'/out:{lib}'], check=True)
        libs.append(lib)
    obj = td/'node.obj'
    subprocess.run([CC, '--target=armv7-pc-windows-msvc', '-mcpu=cortex-a15', '-mthumb', '-Os', '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-mno-stack-arg-probe', '-Wall', '-Wextra', '-Werror', '-c', HERE/'node.c', '-o', obj], check=True)
    exe = td/'MochaGpuNode.exe'
    subprocess.run([LD, '/machine:arm', '/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:console,6.02', '/dynamicbase', '/nxcompat', '/timestamp:0', '/opt:ref', f'/out:{exe}', obj, *libs], check=True)
    raw = exe.read_bytes()
    pe = pefile.PE(data=raw)
    h = pe.OPTIONAL_HEADER
    imports = {dll.dll.decode().lower(): sorted(i.name.decode() for i in dll.imports) for dll in pe.DIRECTORY_ENTRY_IMPORT}
    if not (pe.FILE_HEADER.Machine == 0x1c4 and h.Magic == 0x10b and h.AddressOfEntryPoint & 1 and h.Subsystem == 3 and not h.DATA_DIRECTORY[13].VirtualAddress and imports == REQUIRED):
        raise ValueError('wrong machine, subsystem, entry or import surface')
    return raw


def witnesses():
    audit = json.loads((HERE/'../board/out/windows-evidence.json').read_text())['media']
    env = dict(os.environ, LD_LIBRARY_PATH=str(WIM/'lib/x86_64-linux-gnu')+':'+str(ROOT/'.deps/windows-tools/sysroot/usr/lib/x86_64-linux-gnu'))
    def wim(*args):
        return subprocess.run([WIM/'bin/wimlib-imagex', *args], env=env, check=True, capture_output=True).stdout
    result = []
    for name in ('enterprise', 'stock_pe', 'r6_pe'):
        source = audit[name]
        path = ROOT/source['wim']
        with path.open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != source['sha256']:
                raise ValueError('unrecognized WIM: '+str(path))
        root = ET.fromstring(wim('info', path, '--xml'))
        for image in root.findall('IMAGE'):
            index = int(image.attrib['INDEX'])
            if image.findtext('WINDOWS/VERSION/BUILD') != '15035' or image.findtext('WINDOWS/ARCH') != '5':
                raise ValueError('wrong target WIM image')
            providers = {}
            for dll, names in REQUIRED.items():
                raw = wim('extract', path, str(index), '/Windows/System32/'+dll, '--to-stdout')
                pe = pefile.PE(data=raw)
                vi = pe.VS_FIXEDFILEINFO[0]
                version = [vi.FileVersionMS>>16, vi.FileVersionMS&65535, vi.FileVersionLS>>16, vi.FileVersionLS&65535]
                if version[:3] != [10, 0, 15035] or pe.FILE_HEADER.Machine != 0x1c4 or pe.OPTIONAL_HEADER.Magic != 0x10b:
                    raise ValueError('wrong provider')
                exports = {s.name.decode(): s for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
                if not all(n in exports and exports[n].address and not exports[n].forwarder for n in names):
                    raise ValueError('missing or forwarded API in '+dll)
                providers[dll] = {'sha256': sha(raw), 'version': '.'.join(map(str, version)), 'direct_named_exports': {n: exports[n].ordinal for n in names}}
            result.append({'media': name, 'wim_sha256': source['sha256'], 'index': index, 'providers': providers})
    return result


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True, help='new output directory')
    args = parser.parse_args()
    args.out.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory(dir=args.out) as t:
        raw = build(Path(t))
    report = {'file': 'MochaGpuNode.exe', 'bytes': len(raw), 'sha256': sha(raw), 'machine': 'ARMNT/PE32/Thumb-2 console', 'imports': REQUIRED, 'witnesses': witnesses(), 'scope': 'Offline build, named imports, target-file metadata only; not a Windows load, device measurement or signature verification.'}
    (args.out/'MochaGpuNode.exe').write_bytes(raw)
    (args.out/'imports.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f"{report['file']} {len(raw)} bytes {sha(raw)}; 14 direct named imports in {len(report['witnesses'])} WIM indices")


if __name__ == '__main__':
    main()
