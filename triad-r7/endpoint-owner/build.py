#!/usr/bin/env python3
"""Build the standalone candidate; audit named imports against stock ARM32 WinRE 15035."""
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
WIM = ROOT / '.deps/windows-media/15035-arm32/recovery/winre.wim'
WIM_SHA = '8739bb021e28e00d3069192eb37385c9475d3d9153718c187f90f3a48d3adbf1'
GUARD_PINS = {'board.c': '4f4c60a3ce5fc00e5ef4ef27d223e35878f45fbea341acbf92887a96c9054852',
              'spk.h': '112a625f5109594b617ac7156b897c9a7eadb1e90afcb63c83e8aa61424c9445',
              'gate.h': '0900fd8f3dc720699b2bb007f53231096dcd6ee49541c2a4780a03a0348bada7'}
LLVM = ROOT / 'desktop/.build/tools/usr'
WIMTOOLS = ROOT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
INCLUDE = ROOT / 'build/windows-avwifi-15035/check/sdk/usr/share/mingw-w64/include'
PE = runpy.run_path(str(ROOT / 'desktop/build.py'))['PE']
# Allowlist by provider, not a blacklist of possibly dangerous functions.
ALLOW = {k+'.dll': set(v.split()) for k, v in {
    'kernel32': '''CloseHandle CreateThread ExitProcess GetCurrentProcess GetDriveTypeW GetExitCodeThread
        GetLastError GetNativeSystemInfo GetProcessHeap GetStdHandle GetSystemWindowsDirectoryW HeapAlloc
        HeapFree QueryDosDeviceW TerminateProcess WaitForSingleObject WriteFile lstrcmpW lstrcmpiW
        lstrcpynW lstrlenW''',
    'msvcrt': '_vsnprintf _wcsnicmp memcmp memcpy memset strcmp strlen',
    'cfgmgr32': '''CM_Get_DevNode_PropertyW CM_Get_DevNode_Registry_PropertyW CM_Get_DevNode_Status
        CM_Get_Device_IDW CM_Get_Device_ID_ListW CM_Get_Device_ID_List_SizeW CM_Locate_DevNodeW''',
    'advapi32': 'CloseServiceHandle OpenSCManagerW OpenServiceW QueryServiceStatus RegCloseKey RegOpenKeyExW',
    'ntdll': 'RtlGetVersion',
    'ole32': 'CoCreateInstance CoInitializeEx CoTaskMemFree CoUninitialize PropVariantClear',
}.items()}


def sha(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def main():
    for p, h in [(WIM, WIM_SHA)] + [(GUARD / n, h) for n, h in GUARD_PINS.items()]:
        require(sha(p) == h, 'unexpected input: ' + str(p))
    ca = LLVM / 'bin/clang-18'
    ld = LLVM / 'lib/llvm-18/bin/lld-link'
    flags = ['--target=armv7-w64-windows-gnu', '-mthumb', '-mcpu=cortex-a15', '-std=gnu11', '-Os',
             '-fms-extensions', '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-mno-stack-arg-probe',
             '-ffunction-sections', '-fdata-sections', '-Wall', '-Wextra', '-Werror', '-isystem', str(INCLUDE)]
    inputs = [HERE / 'owner.c', HERE / 'win_reader.c', GUARD / 'board.c']
    with tempfile.TemporaryDirectory(prefix='endpoint-owner-') as tmp:
        d = Path(tmp)

        def run(*args, **kw):
            subprocess.run(args, check=True, cwd=d, **kw)

        objs = []
        for src in inputs:
            obj = d / (src.stem + '.obj')
            run(ca, *flags, '-c', src, '-o', obj)
            objs.append(obj)
        run(WIMTOOLS / 'bin/wimlib-imagex', 'extract', WIM, '1', *('/Windows/System32/'+n for n in ALLOW),
            '--dest-dir='+str(d), stdout=subprocess.DEVNULL,
            env=dict(os.environ, LD_LIBRARY_PATH=str(WIMTOOLS/'lib/x86_64-linux-gnu')))
        libraries, exports, providers = [], {}, {}
        for module, symbols in ALLOW.items():
            dll = next(p for p in d.iterdir() if p.name.lower() == module)
            lib, definition = d/(module+'.lib'), d/(module+'.def')
            pe = PE(dll)
            require(pe.machine == 0x1c4, 'wrong provider machine: '+module)
            exports[module], providers[module] = pe.exports(), sha(dll)
            # Expose only explicitly allowed functions that are actually present in the target image.
            definition.write_text('LIBRARY '+module+'\nEXPORTS\n'+'\n'.join(sorted(symbols & exports[module]))+'\n')
            run(ld, '/lib', '/machine:arm', '/def:'+str(definition), '/out:'+str(lib))
            libraries.append(lib)
        image = d/'EPOWNER.EXE'
        run(ld, '/machine:arm', '/entry:mainCRTStartup', '/subsystem:console,6.02', '/nodefaultlib',
            '/dynamicbase', '/nxcompat', '/timestamp:0', '/opt:ref', '/opt:icf', '/stack:1048576,65536',
            '/out:'+str(image), *objs, *libraries)
        pe = PE(image)
        require((pe.machine, pe.magic, pe.entry & 1, pe.subsystem) == (0x1c4, 0x10b, 1, 3), 'wrong image')
        imports = pe.imports()
        require(set(imports) == set(ALLOW), 'unexpected/missing provider(s)')
        for module, syms in imports.items():
            require(set(syms) <= ALLOW[module] & exports[module], 'unapproved/unresolved imports: '+module)
        for slot in (4, 13): # no certificate/security directory, no delayed imports
            require(pe.u32(pe.optional+96+8*slot) == 0, 'unexpected directory: '+str(slot))
        sources = inputs + [HERE/'owner.h', HERE/'build.py', GUARD/'spk.h', GUARD/'gate.h']
        receipt = dict(image=image.name, sha256=sha(image), bytes=image.stat().st_size,
                       machine='ARMNT', subsystem='CUI', entry='Thumb', signed=False,
                       imports=imports, provider_sha256=providers, wim_index=1, winre_sha256=WIM_SHA,
                       sources={str(p.relative_to(ROOT)): sha(p) for p in sources},
                       runtime='Not executed on Windows, VM or hardware; read-only candidate, not a field result.')
        shutil.copyfile(image, HERE/image.name)
        (HERE/'build.json').write_text(json.dumps(receipt, indent=2)+'\n')
        print(image.name, receipt['bytes'], receipt['sha256'], sum(map(len, imports.values())), 'audited named imports')


if __name__ == '__main__':
    main()
