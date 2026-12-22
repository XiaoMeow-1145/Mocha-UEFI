#!/usr/bin/env python3
"""Build an unsigned ARMNT F1 Net miniport; never install, sign, or modify an image."""
import argparse,hashlib,json,os,runpy,subprocess,sys,tempfile
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
kit=runpy.run_path(str(ROOT/'wifi/build.py'))
OUT=kit['paths']['OUTPUT']/'wifi-ndis'
REF=kit['OUT']; INPUT=kit['INPUT']
sha=kit['sha']; KIT=kit['KIT']; LLVM=kit['LLVM']; PE=kit['PE']
def run(*argv): subprocess.run(argv,check=True)
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--objects',action='store_true',help='compile front end only; never produce a stub SYS');args=ap.parse_args()
 OUT.mkdir(exist_ok=True,parents=True)
 libs=KIT/'Lib/10.0.17763.0/km/arm'; nd=INPUT/'references/ndis.lib'; sd=INPUT/'references/sdbus.lib';backend=REF/'backend/MochaFullmac.lib'
 assert sha(nd)=='7d573d9cd4f512825cc4252a839c08ea8be52e3a7277492a2d06fee7c652c200' and sha(sd)==kit['SD_LIB_SHA']
 with tempfile.TemporaryDirectory(dir=OUT,prefix='compile-') as d:
  tmp=Path(d); includes=[KIT/'Include/10.0.17763.0'/s for s in ('km','shared','km/crt')]+[KIT/'VC/14.15.26726/include'];overlay=tmp/'case.json'
  # The RS5 header relies on the legacy MSVC preprocessor expanding arguments before ##.
  # Add one indirection in a private VFS copy; keep the architecture/version check intact.
  src=(includes[0]/'ndis.h').read_text(encoding='utf-8-sig'); old='#define NDIS_API_VERSION_AVAILABLE(major,minor) '
  assert src.count(old)==1
  private=tmp/'ndis-iso-pp.h'; private.write_text(src.replace(old,old+'NDIS_API_VERSION_AVAILABLE_EXPANDED(major,minor)\n#define NDIS_API_VERSION_AVAILABLE_EXPANDED(major,minor) '))
  overlay.write_text(json.dumps({'version':0,'case-sensitive':False,'roots':[{'type':'directory','name':str(i),'contents':[{'type':'file','name':f.name,'external-contents':str(private if f==includes[0]/'ndis.h' else f)} for f in sorted(i.iterdir()) if f.is_file()]} for i in includes]}))
  cc=LLVM/'bin/clang-18'; linker=LLVM/'lib/llvm-18/bin/lld-link'; flags=['--target=thumbv7-pc-windows-msvc','-fms-extensions','-fms-compatibility-version=19.15','-Os','-ffunction-sections','-fstack-protector-strong','-Xclang','-cfguard','-D_ARM_=1','-D_KERNEL_MODE=1','-D_WIN32_WINNT=0x0A00','-DNTDDI_VERSION=0x0A000003','-DNDIS_MINIPORT_DRIVER=1','-DNDIS630_MINIPORT=1','-I'+str(ROOT/'wifi'),'-ivfsoverlay',str(overlay)]
  for i in includes: flags+=['-isystem',str(i)]
  names=('frames','address','attrs','adapter','station','oids'); objects=[]
  for n in names:
   o=tmp/(n+'.obj');run(cc,*flags,'-Werror=implicit-function-declaration','-Werror=incompatible-pointer-types','-c',HERE/(n+'.c'),'-o',o);objects.append(o)
  if args.objects: print(f'Compiled {len(objects)} ARMNT COFF objects (not a linked miniport)');return
  if not backend.is_file():raise SystemExit('Missing backend/MochaFullmac.lib: have the backend owner run wifi/build.py --only driver; do not substitute a mock')
  receipt=json.loads((REF/'evidence/driver-build.json').read_text())['backend_library'];assert sha(backend)==receipt['sha256']
  (tmp/'loadcfg.S').write_text('.globl __dynamic_value_reloc_table\n.set __dynamic_value_reloc_table, 0\n');run(cc,flags[0],'-c',tmp/'loadcfg.S','-o',tmp/'loadcfg.obj')
  image=tmp/'MochaWlan.sys';run(linker,'/driver','/machine:arm','/subsystem:native,10.00','/entry:GsDriverEntry','/nodefaultlib','/opt:ref','/dynamicbase','/nxcompat','/guard:cf','/integritycheck','/timestamp:0','/map:'+str(tmp/'MochaWlan.map'),'/out:'+str(image),*objects,tmp/'loadcfg.obj',backend,nd,sd,'/libpath:'+str(libs),'ntoskrnl.lib','hal.lib','wmilib.lib','bufferoverflowfastfailk.lib','cfg_support_v1.lib','libcntpr.lib')
  model=runpy.run_path(str(HERE/'model.py')); layout=model['layout'](cc,flags,tmp)
  validation=model['verify'](image,tmp/'MochaWlan.map',layout)
  report=kit['verify'](image,1,tmp); assert 'NdisMRegisterMiniportDriver' in report['imports']['ndis.sys']; assert not any('wdi' in p.lower() or p.lower()=='nwifi.sys' for p in report['imports'])
  # NativeWifiP is an NDIS binding, not a direct DLL import. Check its real ARMNT imports against the same WIM.
  witness=kit['witness']('nwifi.sys',tmp); nw=witness.imports();missing={}
  for provider,names2 in nw.items():
   available=kit['witness'](provider,tmp).exports();unresolved=set(names2)-available
   if unresolved:missing[provider]=sorted(unresolved)
  if missing: raise RuntimeError(str(missing))
  evidence=OUT/'witness';evidence.mkdir(exist_ok=True)
  for infname in ['netnwifi.inf','netvwifimp.inf']:
   raw=subprocess.check_output([kit['WIMTOOLS']/'bin/wimlib-imagex','extract',kit['WIM'],'1','/Windows/INF/'+infname,'--to-stdout'],env=dict(os.environ,LD_LIBRARY_PATH=str(kit['WIMTOOLS']/'lib/x86_64-linux-gnu'))); text=raw.decode('utf-16') if raw.startswith(b'\xff\xfe') else raw.decode('cp1252'); (evidence/(infname+'.txt')).write_text(text.replace('\r\n','\n'))
  ni=(evidence/'netnwifi.inf.txt').read_text().lower(); assert 'filtermediatypes' in ni and '"wlan"' in ni and 'nativewifip' in ni and '[msft.ntarm]' in ni
  inf=(HERE/'MochaWlan.inf').read_text(); assert all(s in inf for s in ['DriverVer=03/01/2017,0.2.0.5','Class=Net','*IfType=71','*MediaType=16','*PhysicalMediaType=9','LowerRange,0,"wlan"',r'SD\VID_02D0&PID_4354&FN_1']) and '&FN_2' not in inf and 'ethernet' not in inf.lower()
  (tmp/'MochaWlan.inf').write_bytes(('\ufeff'+inf.replace('\n','\r\n')).encode('utf-16le'));report.update(inf_driver_ver="03/01/2017,0.2.0.5",inf_sha256=sha(tmp/'MochaWlan.inf'),model_layout=layout,model=validation,map_sha256=sha(tmp/'MochaWlan.map'),backend_sha256=sha(backend),ndis_lib_sha256=sha(nd),nativewifi={'service':'NativeWifiP','provider':'nwifi.sys','sha256':sha(tmp/'nwifi.sys'),'imports':nw,'missing':missing},source_sha256={p.name:sha(p) for p in sorted(HERE.iterdir()) if p.suffix in ('.h','.c','.inf','.py')},hardware_tested=False,installed=False,signed=False)
  for name in ['MochaWlan.sys','MochaWlan.inf','MochaWlan.map']:os.replace(tmp/name,OUT/name)
  (OUT/'build.json').write_text(json.dumps(report,indent=2)+'\n');print('ARMNT',report['sha256'],report['bytes'],'unsigned; target imports checked')
if __name__=='__main__': main()
