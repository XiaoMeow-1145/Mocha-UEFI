#!/usr/bin/env python3
"""Build SPKCHECK for the deposited ARMNT 15035 WinPE. No VM, network or mounted media."""
from pathlib import Path
import hashlib, json, os, runpy, shutil, subprocess, tempfile, zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
LLVM = ROOT/'desktop/.build/tools/usr'
WIMTOOLS = ROOT/'.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
HEADERS = ROOT/'build/windows-avwifi-15035/check/sdk/usr/share/mingw-w64/include'
WIM = ROOT/'build/windows-touch-15035-0.2.1.0-r6/serviced/boot-r6.wim'
RELEASE = ROOT/'build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip'
PIN_WIM = 'c40746ec7567dddfeafeddf2c19f0cf9356f38039b06323a79f709a49c1fdad4'
PIN_ARCHIVE = 'c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886'
PIN_SYS = '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'
SOURCES = ('main.c','board.c','endpoint.c','play.c','ui.c')
MODULES = ('kernel32','user32','gdi32','msvcrt','ole32','advapi32','cfgmgr32','shell32','ntdll')
PE = runpy.run_path(str(ROOT/'desktop/build.py'))['PE']

def sha(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def run(*arg,**kwargs): return subprocess.run(arg,check=True,**kwargs)

def build():
    baseline=HERE.parent/'audio'
    original=json.loads((baseline/'build.json').read_text())
    if sha(baseline/'SPKCHECK.EXE') != original['sha256'] or original['sha256'] != 'eb0e6b285666e8cfc80679e9247e431220b1c4d326be7487905d2e449379330e': raise ValueError('wrong baseline checker')
    for n in (*SOURCES,'spk.h','gate.h','tone.h'):
        if n!='endpoint.c' and sha(HERE/n)!=original['sources'][n]: raise ValueError('baseline gate source changed: '+n)
    if sha(WIM)!=PIN_WIM or sha(RELEASE)!=PIN_ARCHIVE: raise ValueError('wrong R6 WIM or release')
    with zipfile.ZipFile(RELEASE) as z:
        if hashlib.sha256(z.read('drivers/audio/MochaAud.sys')).hexdigest()!=PIN_SYS: raise ValueError('wrong frozen SYS')
        inf=z.read('drivers/audio/MochaAud.inf').decode('utf-16').splitlines()
        if inf!=(ROOT/'audio-windows/MochaAud.inf').read_text().splitlines() or 'DriverVer=03/02/2017,0.2.0.0' not in inf: raise ValueError('unexpected frozen INF')
    ca=LLVM/'bin/clang-18'; ld=LLVM/'lib/llvm-18/bin/lld-link'
    flags=['--target=armv7-w64-windows-gnu','-mthumb','-mcpu=cortex-a15','-std=gnu11','-Os','-fms-extensions','-ffreestanding',
           '-fno-builtin','-fno-stack-protector','-mno-stack-arg-probe','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-isystem',str(HEADERS)]
    env=dict(os.environ,LD_LIBRARY_PATH=str(WIMTOOLS/'lib/x86_64-linux-gnu'))
    with tempfile.TemporaryDirectory(prefix='mocha-spk-details-',dir='/dev/shm') as d:
        d=Path(d); objects=[]; libs=[]; exports={}; witness={}
        for file in SOURCES:
            obj=d/(file+'.obj'); run(ca,*flags,'-c',HERE/file,'-o',obj); objects.append(obj)
        dlls=['/Windows/System32/'+m+'.dll' for m in MODULES]
        run(WIMTOOLS/'bin/wimlib-imagex','extract',WIM,'1',*dlls,'--dest-dir='+str(d),stdout=subprocess.DEVNULL,env=env)
        for m in MODULES:
            name=m+'.dll'; dll=next(p for p in d.iterdir() if p.name.lower()==name)
            pe=PE(dll)
            if pe.machine!=0x1c4: raise ValueError('non-ARMNT DLL: '+name)
            exports[name]=pe.exports(); witness[name]=sha(dll)
            defs=d/(m+'.def'); lib=d/(m+'.lib'); defs.write_text('LIBRARY '+name+'\nEXPORTS\n'+'\n'.join(sorted(exports[name]))+'\n')
            run(ld,'/lib','/machine:arm','/def:'+str(defs),'/out:'+str(lib)); libs.append(lib)
        image=d/'SPKCHECK.EXE'; linkmap=d/'SPKCHECK.map'
        run(ld,'/machine:arm','/entry:mainCRTStartup','/subsystem:console,6.02','/nodefaultlib','/dynamicbase','/nxcompat',
            '/timestamp:0','/opt:ref','/opt:icf','/stack:1048576,65536','/map:'+str(linkmap),'/out:'+str(image),*objects,*libs)
        pe=PE(image); imports=pe.imports()
        wanted={'board_id','worker','queue','note','wide_note','ask_listener','bind_speaker','play_sequence','window_proc','stack_running'}
        rv={}; image_base=pe.u32(pe.optional+28)
        for line in linkmap.read_text().splitlines():
            v=line.split()
            if len(v)==4 and v[1] in wanted and v[3].endswith('.c.obj'):
                rva=(int(v[2],16)&~1)-image_base
                if v[1] in rv: raise ValueError('duplicate link map symbol')
                pe.offset(rva); rv[v[1]]=rva
        if rv.keys()!=wanted: raise ValueError('incomplete link map witness')
        if (pe.machine,pe.magic,pe.entry&1,pe.subsystem)!=(0x1c4,0x10b,1,3): raise ValueError('wrong binary architecture/subsystem')
        if not imports or any(k not in exports or set(v)-exports[k] for k,v in imports.items()): raise ValueError('unresolved target imports')
        if {k:set(v) for k,v in imports.items()} != {k:set(v) for k,v in original['imports'].items()}: raise ValueError('import surface differs from baseline checker')
        forbidden=set('CreateFileW DeviceIoControl StartServiceW ControlService ChangeServiceConfigW RegSetValueExW CreateServiceW waveOutOpen PlaySoundW WinExec CreateProcessW'.split())
        if any(forbidden.intersection(v) for v in imports.values()): raise ValueError('forbidden control/fallback import')
        report=dict(executable=image.name,sha256=sha(image),bytes=image.stat().st_size,machine='ARMNT 0x01c4',subsystem='Windows CUI',
                    entry_thumb=hex(pe.entry),wim=str(WIM.relative_to(ROOT)),index=1,wim_sha256=PIN_WIM,release_sha256=PIN_ARCHIVE,
                    frozen_audio_sys_sha256=PIN_SYS,active_version='0.2.0.0',provider_sha256=witness,imports=imports,symbol_rva=rv,
                    baseline_checker_sha256=original['sha256'],baseline_named_imports_unchanged=True,
                    sources={n:sha(HERE/n) for n in (*SOURCES,'spk.h','gate.h','tone.h','build.py')},physical_result='NOT TESTED; requires actual tablet and listener')
        rec=d/'build.json'; rec.write_text(json.dumps(report,indent=2)+'\n')
        shutil.copyfile(image,HERE/image.name); shutil.copyfile(rec,HERE/rec.name)
        print('SPKCHECK.EXE',report['bytes'],report['sha256'],sum(map(len,imports.values())),'audited named imports')

if __name__=='__main__': build()
