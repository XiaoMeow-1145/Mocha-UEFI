#!/usr/bin/env python3
"""Build a standalone ARMNT console reader; do not mount or update any image."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
GUARD = ROOT / 'av-pe-r6/audio-details'
TOOL = ROOT / 'desktop/.build/tools/usr'
SDK = ROOT / 'build/windows-avwifi-15035/check/sdk/usr/share/mingw-w64/include'
WIM = ROOT / '.deps/windows-media/15035-arm32/recovery/winre.wim'
WIMTOOL = ROOT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
WIM_SHA = '8739bb021e28e00d3069192eb37385c9475d3d9153718c187f90f3a48d3adbf1'
GUARD_SHA = {'board.c': '4f4c60a3ce5fc00e5ef4ef27d223e35878f45fbea341acbf92887a96c9054852',
             'spk.h': '112a625f5109594b617ac7156b897c9a7eadb1e90afcb63c83e8aa61424c9445',
             'gate.h': '0900fd8f3dc720699b2bb007f53231096dcd6ee49541c2a4780a03a0348bada7'}
PROVIDER_SHA = {'kernel32.dll': '3198a4f12e31884271a617bfa1a7a8475b068dc6f5fa96e6b9f771c1def789f8',
                'msvcrt.dll': 'b42cf4da66c449169b857a4bb9ba268cb55636f38302b44083b945665e4c2e68',
                'cfgmgr32.dll': '8a85641b779836b238a96a55a2b62108ae213e4e686f352ee5173f428fb1bb6f',
                'advapi32.dll': '01fdd457d8daef7c4590071ca39a138bc76b9ac8adff1b1329388c4504da9195',
                'ntdll.dll': 'ee643e57276488af242de4f88a5f0098f0d2ed92f27319a493af249ca912f64b'}
ALLOW = {k: set(v.split()) for k, v in {
    'kernel32.dll': '''CloseHandle CreateFileW CreateThread DeviceIoControl ExitProcess GetCurrentProcess
        GetDriveTypeW GetExitCodeThread GetLastError GetNativeSystemInfo GetProcessHeap GetStdHandle
        GetSystemWindowsDirectoryW HeapAlloc HeapFree QueryDosDeviceW TerminateProcess WaitForSingleObject
        WriteFile lstrcmpW lstrcmpiW lstrcpynW lstrlenW''',
    'msvcrt.dll': '_vsnprintf _wcsnicmp memcmp memcpy memset strlen',
    'cfgmgr32.dll': '''CM_Get_DevNode_PropertyW CM_Get_DevNode_Registry_PropertyW CM_Get_DevNode_Status
        CM_Get_Device_ID_ListW CM_Get_Device_ID_List_SizeW CM_Get_Device_Interface_ListW
        CM_Get_Device_Interface_List_SizeW CM_Get_Device_Interface_PropertyW CM_Locate_DevNodeW''',
    'advapi32.dll': 'RegCloseKey RegOpenKeyExW',
    'ntdll.dll': 'RtlGetVersion',
}.items()}
PE = runpy.run_path(str(ROOT / 'desktop/build.py'))['PE']


def sha(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def main():
    for path, digest in [(WIM, WIM_SHA)] + [(GUARD / n, h) for n, h in GUARD_SHA.items()]:
        require(sha(path) == digest, f'wrong input: {path}')
    ca = TOOL / 'bin/clang-18'
    ld = TOOL / 'lib/llvm-18/bin/lld-link'
    flags = ['--target=armv7-w64-windows-gnu', '-mthumb', '-mcpu=cortex-a15', '-std=gnu11', '-Os',
             '-fms-extensions', '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-mno-stack-arg-probe',
             '-ffunction-sections', '-fdata-sections', '-Wall', '-Wextra', '-Werror', '-isystem', str(SDK)]
    inputs = [HERE / 'win_reader.c', HERE / 'route.c', HERE / 'log.c', GUARD / 'board.c']
    with tempfile.TemporaryDirectory(prefix='.build-', dir=HERE) as scratch:
        d = Path(scratch)
        env = dict(os.environ, TMPDIR=scratch, LC_ALL='C', PYTHONDONTWRITEBYTECODE='1')

        def run(*args, **kw):
            subprocess.run(args, check=True, cwd=d, env=env, **kw)

        objs = []
        # The pinned TU also defines an unused service-manager helper. Give that
        # definition internal linkage up front; do not link or import it.
        private = d / 'guard_scope.h'
        private.write_text('static int stack_running(void) __attribute__((unused));\n')
        for src in inputs:
            obj = d / (src.stem + '.obj')
            scope = ['-include', private] if src == GUARD / 'board.c' else []
            run(ca, *flags, *scope, '-c', src, '-o', obj)
            objs.append(obj)
        subprocess.run([WIMTOOL / 'bin/wimlib-imagex', 'extract', WIM, '1',
                        *('/Windows/System32/'+n for n in ALLOW), '--dest-dir='+scratch],
                       cwd=d, env=dict(env, LD_LIBRARY_PATH=str(WIMTOOL/'lib/x86_64-linux-gnu')),
                       check=True, stdout=subprocess.DEVNULL)
        libraries, exports, providers = [], {}, {}
        for module, allowed in ALLOW.items():
            dll, = (p for p in d.iterdir() if p.name.lower() == module)
            providers[module] = sha(dll)
            require(providers[module] == PROVIDER_SHA[module], 'wrong DLL: '+module)
            pe = PE(dll)
            require(pe.machine == 0x1c4, 'wrong target machine: '+module)
            exports[module] = pe.exports()
            definition, lib = d / (module+'.def'), d / (module+'.lib')
            definition.write_text('LIBRARY '+module+'\nEXPORTS\n'+'\n'.join(sorted(allowed & exports[module]))+'\n')
            run(ld, '/lib', '/machine:arm', '/def:'+str(definition), '/out:'+str(lib))
            libraries.append(lib)
        image = d / 'KSROUTE.EXE'
        run(ld, '/machine:arm', '/entry:mainCRTStartup', '/subsystem:console,6.02', '/nodefaultlib',
            '/dynamicbase', '/nxcompat', '/timestamp:0', '/opt:ref', '/opt:icf', '/stack:1048576,65536',
            '/out:'+str(image), *objs, *libraries)
        pe = PE(image)
        require((pe.machine, pe.magic, pe.entry & 1, pe.subsystem) == (0x1c4, 0x10b, 1, 3), 'not PE32 ARMNT Thumb CUI')
        imports = pe.imports()  # rejects ordinal imports
        require(set(imports) == set(ALLOW), 'wrong providers')
        for module, syms in imports.items():
            require(set(syms) <= exports[module] & ALLOW[module], 'unapproved/unresolved import: '+module)
        for slot in (4, 13):  # security, delay import
            require(pe.u32(pe.optional+96+8*slot) == pe.u32(pe.optional+100+8*slot) == 0,
                    'unexpected PE directory: '+str(slot))
        sources = inputs + [HERE / 'route.h', HERE / 'build.py', GUARD / 'spk.h', GUARD / 'gate.h', ROOT / 'desktop/build.py']
        receipt = dict(image=image.name, bytes=image.stat().st_size, sha256=sha(image), machine='ARMNT',
                       subsystem='CUI', entry='Thumb', signed=False,
                       wim=str(WIM.relative_to(ROOT)), wim_index=1, winre_sha256=WIM_SHA,
                       provider_sha256=providers, imports=imports,
                       sources={str(p.relative_to(ROOT)): sha(p) for p in sources},
                       runtime='Not executed on Windows, in a VM or on hardware. No endpoint or audio observation.')
        shutil.copyfile(image, HERE / image.name)
        (HERE / 'build.json').write_text(json.dumps(receipt, indent=2)+'\n')
        print(image.name, receipt['bytes'], receipt['sha256'], sum(map(len, imports.values())), 'audited 15035 imports')


if __name__ == '__main__':
    main()
