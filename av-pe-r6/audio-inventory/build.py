#!/usr/bin/env python3
"""Build SPKDIAG for the pinned stock ARMNT WinRE, using only an ephemeral extraction."""
from pathlib import Path
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CHECK = HERE.parent / 'audio-details'
WINRE = ROOT / '.deps/windows-media/15035-arm32/recovery/winre.wim'
WINRE_SHA = '8739bb021e28e00d3069192eb37385c9475d3d9153718c187f90f3a48d3adbf1'
RELEASE = ROOT / 'build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip'
RELEASE_SHA = 'c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886'
PINS = {'SPKCHECK.EXE': '4a4b72865b7a7642f1ea80cbdb5b0c1ff2012e0a35bd46dbb1552774cf7a98f5',
        'endpoint.c': '46b1cb16423019be970539cd477214b69d638b25e958097e40decdd1a9cf4c13',
        'board.c': '4f4c60a3ce5fc00e5ef4ef27d223e35878f45fbea341acbf92887a96c9054852',
        'spk.h': '112a625f5109594b617ac7156b897c9a7eadb1e90afcb63c83e8aa61424c9445',
        'gate.h': '0900fd8f3dc720699b2bb007f53231096dcd6ee49541c2a4780a03a0348bada7'}
LLVM = ROOT / 'desktop/.build/tools/usr'
WIMTOOLS = ROOT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
INCLUDE = ROOT / 'build/windows-avwifi-15035/check/sdk/usr/share/mingw-w64/include'
PE = runpy.run_path(str(ROOT / 'desktop/build.py'))['PE']
MODULES = ('kernel32', 'msvcrt', 'cfgmgr32', 'ole32', 'advapi32', 'shell32', 'ntdll', 'user32', 'gdi32')


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    for p, want in {WINRE: WINRE_SHA, RELEASE: RELEASE_SHA, **{CHECK / n: h for n,h in PINS.items()}}.items():
        require(sha(p)==want, 'wrong input: '+str(p))
    with zipfile.ZipFile(RELEASE) as z:
        driver_hashes = {p: hashlib.sha256(z.read(p)).hexdigest() for p in z.namelist() if p.startswith('drivers/audio/') and not p.endswith('/')}
        require(driver_hashes['drivers/audio/MochaAud.sys']=='69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d', 'wrong SYS')
        require(driver_hashes['drivers/audio/MochaAud.inf']=='90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d', 'wrong INF')
    ca = LLVM / 'bin/clang-18'
    ld = LLVM / 'lib/llvm-18/bin/lld-link'
    flags = ['--target=armv7-w64-windows-gnu','-mthumb','-mcpu=cortex-a15','-std=gnu11','-Os','-fms-extensions',
             '-ffreestanding','-fno-builtin','-fno-stack-protector','-mno-stack-arg-probe','-ffunction-sections',
             '-fdata-sections','-Wall','-Wextra','-Werror','-isystem',str(INCLUDE)]
    with tempfile.TemporaryDirectory(prefix='mocha-spk-inventory-',dir='/dev/shm') as tmp:
        d = Path(tmp)
        def run(*args,**kwargs):
            subprocess.run(args,check=True,cwd=d,**kwargs)
        for name, source in [('inventory',HERE/'inventory.c'),('board',CHECK/'board.c'),('endpoint',CHECK/'endpoint.c')]:
            run(ca,*flags,'-c',source,'-o',d/(name+'.obj'))
        dlls = ['/Windows/System32/'+name+'.dll' for name in MODULES]
        run(WIMTOOLS/'bin/wimlib-imagex','extract',WINRE,'1',*dlls,'--dest-dir='+str(d),stdout=subprocess.DEVNULL,
            env=dict(os.environ,LD_LIBRARY_PATH=str(WIMTOOLS/'lib/x86_64-linux-gnu')))
        exports, providers, libs = {}, {}, []
        for m in MODULES:
            dll = next(p for p in d.iterdir() if p.name.lower()==m+'.dll')
            pe = PE(dll); require(pe.machine==0x1c4,'wrong target '+m)
            exports[m+'.dll'] = pe.exports(); providers[m+'.dll'] = sha(dll)
            defs,lib = d/(m+'.def'),d/(m+'.lib')
            defs.write_text('LIBRARY '+m+'.dll\nEXPORTS\n'+'\n'.join(sorted(exports[m+'.dll']))+'\n')
            run(ld,'/lib','/machine:arm','/def:'+str(defs),'/out:'+str(lib)); libs.append(lib)
        image = d/'SPKDIAG.EXE'
        run(ld,'/machine:arm','/entry:mainCRTStartup','/subsystem:console,6.02','/nodefaultlib','/dynamicbase','/nxcompat',
            '/timestamp:0','/opt:ref','/opt:icf','/stack:1048576,65536','/map:inventory.map','/out:'+str(image),
            d/'inventory.obj',d/'board.obj',d/'endpoint.obj',*libs)
        pe = PE(image)
        require((pe.machine,pe.magic,pe.entry&1,pe.subsystem)==(0x1c4,0x10b,1,3),'wrong binary')
        imports = pe.imports()
        frozen = PE(CHECK/'SPKCHECK.EXE').imports()
        for module, symbols in imports.items():
            require(module in exports and set(symbols)<=exports[module],'unresolved WinRE imports: '+module)
        for module,symbols in frozen.items():
            require(module in exports and set(symbols)<=exports[module],'frozen checker WinRE import missing: '+module)
        # Keep this an inventory-only program: no file/device opens, service controls, networking or child processes.
        allow = set('''CloseHandle CreateThread ExitProcess GetCommandLineW GetCurrentProcess GetDriveTypeW GetExitCodeThread
            GetLastError GetNativeSystemInfo GetProcessHeap GetStdHandle GetSystemWindowsDirectoryW HeapAlloc HeapFree LocalFree
            QueryDosDeviceW TerminateProcess WaitForSingleObject WriteFile lstrcmpW lstrcmpiW lstrcpynW lstrlenW
            CM_Get_DevNode_PropertyW CM_Get_DevNode_Registry_PropertyW CM_Get_DevNode_Status CM_Get_Device_ID_ListW
            CM_Get_Device_ID_List_SizeW CM_Locate_DevNodeW CM_Get_Device_Interface_ListW CM_Get_Device_Interface_List_SizeW
            CoCreateInstance CoInitializeEx CoUninitialize CoTaskMemFree PropVariantClear strncmp MessageBoxA CommandLineToArgvW OpenSCManagerW OpenServiceW
            QueryServiceStatus CloseServiceHandle RegOpenKeyExW RegCloseKey RtlGetVersion memset memcpy strcmp strlen _vsnprintf _wcsnicmp'''.split())
        named = {s for syms in imports.values() for s in syms}
        require(named<=allow,'unexpected imports: '+str(sorted(named-allow)))
        wanted = {'count_multisz','iface_count','render_snapshot','note','collect','bind_speaker','board_id','stack_running','mainCRTStartup'}
        names = {}; base = pe.u32(pe.optional+28)
        for line in (d/'inventory.map').read_text().splitlines():
            fields=line.split()
            if len(fields)==4 and fields[1] in wanted and fields[3].endswith('.obj'):
                names[fields[1]]=(int(fields[2],16)&~1)-base
        require(names.keys()==wanted,'missing link-map witness: '+str(wanted-names.keys()))
        sources = {str(p.relative_to(ROOT)):sha(p) for p in [HERE/'inventory.c', HERE/'build.py', CHECK/'endpoint.c', CHECK/'board.c', CHECK/'spk.h', CHECK/'gate.h']}
        receipt = dict(image=image.name,bytes=image.stat().st_size,sha256=sha(image),machine='ARMNT',subsystem='CUI',
                       winre=str(WINRE.relative_to(ROOT)),index=1,winre_sha256=WINRE_SHA,release_sha256=RELEASE_SHA,
                       release_audio=driver_hashes,frozen_checker_sha256=PINS['SPKCHECK.EXE'],provider_sha256=providers,
                       imports=imports,frozen_checker_winre_import_count=sum(map(len,frozen.values())),symbols=names,sources=sources,physical_test='not run, not a physical speaker verdict')
        shutil.copyfile(image,HERE/image.name)
        (HERE/'build.json').write_text(json.dumps(receipt,indent=2)+'\n')
        print(image.name,receipt['bytes'],receipt['sha256'],len(named),'audited named imports')

if __name__=='__main__':
    main()
