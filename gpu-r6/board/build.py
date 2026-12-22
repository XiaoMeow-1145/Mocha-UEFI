#!/usr/bin/env python3
"""Build MochaPnP against an exact allow-list and check each named import against actual WIM exports."""
from pathlib import Path
import hashlib, json, runpy, subprocess, tempfile
HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[1]; OUT=HERE/'out'
TOOLS=ROOT/'desktop/.build/tools/usr'; CC=TOOLS/'bin/clang-18'; LL=TOOLS/'lib/llvm-18/bin/lld-link'
PE=runpy.run_path(str(ROOT/'desktop/build.py'))['PE']
MOD={'cfgmgr32.dll':set('CM_Get_Device_ID_List_SizeW CM_Get_Device_ID_ListW CM_Locate_DevNodeW CM_Get_First_Log_Conf CM_Get_Next_Res_Des CM_Get_Res_Des_Data_Size CM_Get_Res_Des_Data CM_Free_Res_Des_Handle CM_Free_Log_Conf_Handle'.split()),'kernel32.dll':{'ExitProcess','GetStdHandle','WriteFile'}}
def run(args):subprocess.run(args,check=True)
def main():
    OUT.mkdir(exist_ok=True);report=json.loads((OUT/'windows-evidence.json').read_text()); witnesses=[]
    for name in ('enterprise','stock_pe','r6_pe'):
        for image in report['media'][name]['images']:
            for mod,names in MOD.items():
                dll=image['files'][mod]
                if dll['machine']!='0x1c4' or image['build']!='15035' or not all(dll['exports'].get(n) for n in names):raise ValueError(f'{name}: incompatible {mod}')
            witnesses.append({'media':name,'index':image['index'],'dll_sha256':{d:image['files'][d]['sha256'] for d in MOD}})
    with tempfile.TemporaryDirectory(dir=OUT) as t:
        td=Path(t);libs=[]
        for dll,names in MOD.items():
            df=td/(dll+'.def');df.write_text('LIBRARY '+dll+'\nEXPORTS\n'+'\n'.join(sorted(names))+'\n');lib=td/(dll+'.lib');run([LL,'/lib','/machine:arm',f'/def:{df}',f'/out:{lib}']);libs.append(lib)
        obj=td/'pnp.obj';run([CC,'--target=armv7-pc-windows-msvc','-mcpu=cortex-a15','-mthumb','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector','-mno-stack-arg-probe','-Wall','-Wextra','-Werror','-c',HERE/'pnp.c','-o',obj])
        exe=OUT/'MochaPnP.exe';run([LL,'/machine:arm','/nodefaultlib','/entry:mainCRTStartup','/subsystem:console,6.02','/dynamicbase','/nxcompat','/timestamp:0','/opt:ref',f'/out:{exe}',obj,*libs]);pe=PE(exe);imports=pe.imports()
        if pe.machine!=0x1c4 or pe.subsystem!=3 or not pe.entry&1 or {k:set(v) for k,v in imports.items()}!=MOD or pe.u32(pe.optional+96+13*8):raise ValueError('machine, entry point, delay imports or write surface changed')
        result={'file':exe.name,'bytes':exe.stat().st_size,'sha256':hashlib.sha256(pe.data).hexdigest(),'machine':'ARMNT / PE32 / Thumb-2','runtime':'not executed on real hardware','imports':imports,'witnesses':witnesses};(OUT/'imports.json').write_text(json.dumps(result,indent=2)+'\n'); print(exe.name,result['bytes'],result['sha256'])
if __name__=='__main__':main()
