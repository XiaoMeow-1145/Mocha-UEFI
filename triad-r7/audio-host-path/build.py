#!/usr/bin/python3
"""Build a standalone console reader for the stock ARM32 15035 RAM environment, never a boot image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
from uuid import UUID

import pefile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EO = HERE.parent / 'endpoint-owner'
EXE = 'AUPATH.EXE'


def need(test, message):
    if not test:
        raise ValueError(message)


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def checked(path, expected):
    need(sha(path) == expected, 'Changed reference: ' + str(path))
    return path


ref = runpy.run_path(str(checked(EO/'build.py', '8b749d5fc1563ea26d285d882f041a5426ad71ea4333d7adf605b9e3947cc6a6')))
baseline = json.loads(checked(EO/'build.json', '50cb1b7ed2665defd1fbf79fe21e61f23c15d87faae3b3d549ba27d7548171da').read_bytes())


def formats(image):
    guid = lambda s: UUID(s).bytes_le
    pcm = guid('00000001-0000-0010-8000-00aa00389b71')
    triple = guid('73647561-0000-0010-8000-00aa00389b71') + pcm + guid('05589f81-c356-11ce-bf01-00aa0055595a')
    packets = {'short-pcm': struct.pack('<4I',64,0,0,0) + triple,
               'stereo-48000': struct.pack('<4I',104,0,4,0) + triple +
               struct.pack('<HHIIHHHHI',0xfffe,2,48000,192000,4,16,22,16,3) + pcm}
    answers = {}
    with pefile.PE(str(image)) as pe:
        for name, value in packets.items():
            matches = []
            for sec in pe.sections:
                if sec.Characteristics & 0x40000000 and not sec.Characteristics & 0xa0000000:
                    raw = sec.get_data()
                    matches.extend(sec.VirtualAddress+i for i in range(len(raw)-len(value)+1) if raw.startswith(value,i))
            need(len(matches) == 1, 'Expected one linked read-only packet for ' + name + ': ' + str(matches))
            answers[name] = {'rva':hex(matches[0]), 'size':len(value), 'sha256':hashlib.sha256(value).hexdigest()}
    history = json.loads((HERE.parent/'audio-field-decision/receipt.json').read_bytes())
    for case, obj in answers.items():
        actual = [r['callback']['format_sha256'] for r in history['cases'] if r['case']==case]
        need(actual == [obj['sha256']]*3, 'Bytes disagree with field miniport replay: ' + case)
    return answers


def build(work):
    for name, pin in baseline['sources'].items():
        checked(ROOT/name, '230b3de075187d55cd7bb6c47c33b2feee64f98040fc45a1197277e1ef4feabf'
                if name=='triad-r7/endpoint-owner/win_reader.c' else pin)
    wim = checked(ref['WIM'],ref['WIM_SHA'])
    llvm, kit, inc, guard = (ref[k] for k in ('LLVM','WIMTOOLS','INCLUDE','GUARD'))
    cc, ld = llvm/'bin/clang-18', llvm/'lib/llvm-18/bin/lld-link'
    allow = ref['ALLOW']; defs = []
    def run(*args, **kwargs):
        subprocess.run(args,check=True,cwd=work,stdout=subprocess.DEVNULL,**kwargs)
    run(kit/'bin/wimlib-imagex','extract',wim,'1',*('/Windows/System32/'+n for n in allow),
        '--no-globs','--dest-dir='+str(work), env=dict(os.environ, LC_ALL='C.UTF-8', WIMLIB_IMAGEX_IGNORE_CASE='1',
                                                       LD_LIBRARY_PATH=str(kit/'lib/x86_64-linux-gnu')))
    for mod, symbols in allow.items():
        dll, = [s for s in work.iterdir() if s.name.lower()==mod]
        checked(dll,baseline['provider_sha256'][mod])
        provider=ref['PE'](dll); need(provider.machine==0x1c4,'Not ARMNT: '+mod)
        df,lib=work/(mod+'.def'),work/(mod+'.lib')
        df.write_text('LIBRARY '+mod+'\nEXPORTS\n'+'\n'.join(sorted(symbols & provider.exports()))+'\n')
        run(ld,'/lib','/machine:arm','/def:'+str(df),'/out:'+str(lib)); defs.append(lib)
    flags=('--target=armv7-w64-windows-gnu','-mthumb','-mcpu=cortex-a15','-std=gnu11','-Os','-fms-extensions',
           '-ffreestanding','-fno-builtin','-fno-stack-protector','-mno-stack-arg-probe','-ffunction-sections',
           '-fdata-sections','-Wall','-Wextra','-Werror','-isystem',str(inc))
    def link(output, sources):
        objects=[]
        for s in sources:
            obj=work/(s.stem+'.obj'); run(cc,*flags,'-c',s,'-o',obj); objects.append(obj)
        run(ld,'/machine:arm','/entry:mainCRTStartup','/subsystem:console,6.02','/nodefaultlib','/dynamicbase',
            '/nxcompat','/timestamp:0','/opt:ref','/opt:icf','/stack:1048576,65536','/out:'+str(output),*objects,*defs)
    old=work/'EPOWNER.EXE'; image=work/EXE
    link(old,[EO/'owner.c',EO/'win_reader.c',guard/'board.c'])
    need(sha(old)==baseline['sha256'] and old.read_bytes()==(EO/old.name).read_bytes(),'Frozen owner no longer reproduces')
    link(image,[EO/'owner.c',HERE/'reader.c',HERE/'walk.c',guard/'board.c'])
    binary=ref['PE'](image); imports=binary.imports()
    need(set(imports)==set(allow) and all(set(v)<=allow[k] for k,v in imports.items()),'Unexpected named import')
    with pefile.PE(str(image)) as pe:
        o,h=pe.OPTIONAL_HEADER,pe.FILE_HEADER
        need((h.Machine,o.Magic,o.AddressOfEntryPoint&1,o.Subsystem,o.MajorSubsystemVersion,o.MinorSubsystemVersion,
              h.TimeDateStamp,o.DllCharacteristics&0x140)==(0x1c4,0x10b,1,3,6,2,0,0x140),'Unexpected PE properties')
        need(all((o.DATA_DIRECTORY[i].Size,o.DATA_DIRECTORY[i].VirtualAddress)==(0,0) for i in (4,13)),
             'Unexpected certificate or delay imports')
    local=[HERE/'build.py',HERE/'reader.c',HERE/'walk.c',HERE/'walk.h']
    info={'image':EXE,'bytes':image.stat().st_size,'sha256':sha(image),'machine':'ARMNT/Thumb','subsystem':'CUI 6.02',
          'signed':False,'winre_index':1,'winre_sha256':sha(wim),'owner_control_sha256':sha(old),'formats':formats(image),
          'imports':imports,'provider_sha256':baseline['provider_sha256'],
          'sources':{str(p.relative_to(ROOT)):sha(p) for p in [*local,*[ROOT/n for n in baseline['sources']]]},
          'installed':False,'guest_executed':False,'device_accessed':False,'audio_played':False}
    return image,info


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--record-new',action='store_true',help='create both new artifacts, never replace either one')
    args=ap.parse_args(); exe,receipt=HERE/EXE,HERE/'build.json'
    with tempfile.TemporaryDirectory(prefix='mocha-host-path-') as tmp:
        image,info=build(Path(tmp))
        if args.record_new:
            need(not exe.exists() and not receipt.exists(),'Refusing to replace build artifacts')
            with exe.open('xb') as f: f.write(image.read_bytes())
            with receipt.open('x') as f: f.write(json.dumps(info,indent=2)+'\n')
        else:
            need(image.read_bytes()==exe.read_bytes() and info==json.loads(receipt.read_bytes()),'Saved build differs')
        print(f'{EXE}: {info["bytes"]} B {info["sha256"]}; {sum(map(len,info["imports"].values()))} imports; both PCM packets matched.')


if __name__=='__main__':
    main()
