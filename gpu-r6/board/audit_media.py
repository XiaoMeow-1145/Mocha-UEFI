#!/usr/bin/env python3
"""Read-only WIM inventory. Store hashes and metadata, never redistribute Microsoft/NVIDIA binaries."""
import hashlib, json, os, re, runpy, subprocess, tempfile
from pathlib import Path
from xml.etree import ElementTree as ET

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
OUT=HERE/'out'
TOOL=ROOT/'.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
ENV=dict(os.environ,LD_LIBRARY_PATH=str(TOOL/'lib/x86_64-linux-gnu')+':'+str(ROOT/'.deps/windows-tools/sysroot/usr/lib/x86_64-linux-gnu'))
PE=runpy.run_path(str(ROOT/'desktop/build.py'))['PE']
MEDIA={ 'enterprise':ROOT/'.deps/windows-media/15035-arm32/sources/install.wim', 'stock_pe':ROOT/'.deps/windows-media/15035-arm32/sources/boot.wim','r6_pe':ROOT/'build/windows-touch-15035-0.2.1.0-r6/serviced/boot-r6.wim','surface_rt':ROOT/'.deps/windows-media/surface-rt-80-cn/sources/Install.wim'}
CORE=('cfgmgr32.dll','kernel32.dll','drivers/dxgkrnl.sys','drivers/dxgmms2.sys','drivers/dxgmms1.sys','cdd.dll','dxgi.dll','d3d11.dll','d3d10warp.dll','drivers/basicdisplay.sys','drivers/basicrender.sys','drivers/nvlddmkm.sys','nvd3dum.dll')
READAPI={'cfgmgr32.dll':set('CM_Get_Device_ID_List_SizeW CM_Get_Device_ID_ListW CM_Locate_DevNodeW CM_Get_First_Log_Conf CM_Get_Next_Res_Des CM_Get_Res_Des_Data_Size CM_Get_Res_Des_Data CM_Free_Res_Des_Handle CM_Free_Log_Conf_Handle'.split()),'kernel32.dll':set('ExitProcess GetStdHandle WriteFile'.split())}
CHECKAPI={**READAPI,'drivers/dxgkrnl.sys':{'DxgCoreInterface','DxgkInitialize','DxgkInitializeDisplayOnlyDriver'},'dxgi.dll':{'CreateDXGIFactory1','CreateDXGIFactory'},'d3d11.dll':{'D3D11CreateDevice','D3D11CreateDeviceAndSwapChain'}}

def wim(*args):return subprocess.run([TOOL/'bin/wimlib-imagex',*args],check=True,env=ENV,capture_output=True).stdout

def sha(f):
    with f.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()

def text_inf(data):
    if data[:2] in (b'\xff\xfe',b'\xfe\xff'):return data.decode('utf-16')
    if data[:24:2].count(0)>4:return data.decode('utf-16-be')
    if data[1:24:2].count(0)>4:return data.decode('utf-16-le')
    return data.decode('cp1252',errors='replace')

def import_table(pe):
    """Enumerate ordinary (not delay-load) imports including ordinal-only thunks."""
    rva=pe.u32(pe.optional+104); out={}
    if not rva:return out
    d=pe.offset(rva)
    while any(pe.data[d:d+20]):
        thunk=pe.offset(pe.u32(d) or pe.u32(d+16)); names=[]
        while (value:=pe.u32(thunk)):
            names.append(f'#{value&0xffff}' if value&0x80000000 else pe.string(value+2));thunk+=4
        out[pe.string(pe.u32(d+12)).lower()]=names;d+=20
    return out

def export_table(pe):
    start=pe.u32(pe.optional+96); length=pe.u32(pe.optional+100)
    if not start:return {}
    d=pe.offset(start);base=pe.u32(d+16);count=pe.u32(d+20);nnames=pe.u32(d+24)
    ntable=pe.offset(pe.u32(d+32)) if nnames else 0;ordtable=pe.offset(pe.u32(d+36)) if nnames else 0
    aliases={}
    for n in range(nnames):aliases.setdefault(pe.u16(ordtable+2*n),[]).append(pe.string(pe.u32(ntable+4*n)))
    eat=pe.offset(pe.u32(d+28));out={}
    for i in range(count):
        addr=pe.u32(eat+4*i)
        if addr:out[str(base+i)]={'names':sorted(aliases.get(i,[])),**({'forwarder':pe.string(addr)} if start<=addr<start+length else {})}
    return out

def analyze(name,source,index):
    listing=wim('dir',source,str(index)).decode('utf-8').splitlines(); paths={p.lower():p for p in listing if p.startswith('/')}; repo='/windows/system32/driverstore/filerepository/'
    infs=[p for p in paths if p.startswith(repo) and p.count('/')==6 and p.endswith('.inf')]
    targets=[p for c in CORE if (p:='/windows/system32/'+c) in paths]
    cats=[p for p in paths if p.startswith(repo+'nv_disp.inf_') and p.endswith('/nv_disp.cat')] if name=='surface_rt' else []
    targets+=cats
    if not infs:raise ValueError('missing DriverStore INF inventory')
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        td=Path(tmp); batch=td/'input-paths.txt';batch.write_text('\n'.join(paths[p] for p in sorted(set(infs+targets)))+'\n');wim('extract',source,str(index),'@'+str(batch),'--dest-dir='+str(td),'--no-acls','--preserve-dir-structure')
        display=[]; k1=[]; nvlines=[]
        for p in sorted(infs):
            actual=td/paths[p][1:]; t=text_inf(actual.read_bytes()); cleaned=re.sub(r';[^\n]*','',t)
            if re.search(r'(?mi)^\s*Class\s*=\s*"?Display(?:"|[\s\r]*$)',cleaned) or re.search(r'(?im)^\s*ClassGuid\s*=\s*"?\{4d36e968-e325-11ce-bfc1-08002be10318\}',cleaned):
                section='';model_lines=[]
                for line in cleaned.splitlines():
                    line=line.strip()
                    if line.startswith('['):section=line
                    elif line.startswith('%') and re.search(r',\s*(?:PCI|ACPI|ROOT)\\',line,re.I):model_lines.append(section+' '+line)
                display.append({'inf':p,'sha256':sha(actual),'pnp_model_lines':model_lines})
            if re.search(r'(?i)gk20a|tegra\s*k1|tegra124',cleaned):k1.append(p)
            if name=='surface_rt' and p.endswith('/nv_disp.inf'):
                nvlines=[l.strip() for l in cleaned.splitlines() if re.search(r'(?i)driverver\s*=|catalogfile\s*=|acpi\\nvda|^nvidia_dev.*tegra|^servicebinary\s*=|UserModeDriverName',l)]
        binaries={};
        for c in CORE:
            k='/windows/system32/'+c
            if k not in paths: binaries[c]=None;continue
            f=td/paths[k][1:];pe=PE(f);di={'machine':hex(pe.machine),'sha256':sha(f),'bytes':f.stat().st_size};
            if c in CHECKAPI:di['exports']={s:s in pe.exports() for s in sorted(CHECKAPI[c])}
            if c in ('drivers/basicdisplay.sys','drivers/basicrender.sys','drivers/nvlddmkm.sys'):
                di['ordinary_imports']=import_table(pe);di['delay_import_directory_present']=bool(pe.u32(pe.optional+96+13*8));di['device_dxgkrnl_utf16']=r'\Device\DxgKrnl'.encode('utf-16le') in pe.data
            if c=='drivers/dxgkrnl.sys':di['export_table_by_ordinal']=export_table(pe)
            binaries[c]=di
        catmeta=[]
        for p in cats:
            cf=td/paths[p][1:];cmd=['openssl','pkcs7','-inform','DER','-in',str(cf),'-print_certs','-noout'];cp=subprocess.run(cmd,check=True,capture_output=True,text=True)
            catmeta.append({'catalog':p,'sha256':sha(cf),'pkcs7_certificate_names':cp.stdout.strip().splitlines(),'note':'Certificate metadata, not a Windows trust-chain or payload membership verification.'})
        if name=='surface_rt' and (not nvlines or not any('Tegra 3' in line for line in nvlines)):raise ValueError('unrecognized Surface RT package')
        return {'index':index,'driverstore_infs_scanned':len(infs),'display_class_infs':display,'all_inf_K1_or_GK20A_tokens':k1,'files':binaries,**({'legacy_nv_inf':nvlines,'legacy_catalog':catmeta} if nvlines else {})}

def main():
    OUT.mkdir(exist_ok=True);data={}
    for name,f in MEDIA.items():
        meta=ET.fromstring(wim('info',f,'--xml'));report={'wim':str(f.relative_to(ROOT)),'sha256':sha(f),'images':[]}
        for el in meta.findall('IMAGE'):
            i=int(el.get('INDEX'));a=analyze(name,f,i);a.update(name=el.findtext('NAME'),build=el.findtext('WINDOWS/VERSION/BUILD'),arch=el.findtext('WINDOWS/ARCH'));report['images'].append(a);print(name,i,a['driverstore_infs_scanned'],[v['inf'].split('/')[-1] for v in a['display_class_infs']],flush=True)
        data[name]=report
    (OUT/'windows-evidence.json').write_text(json.dumps({'scope':'Directory, content, export/driver initializers and hardware IDs in these exact local WIM indexes. No component executed. Local INF search is not proof no third-party package exists. No signing/private firmware inferred.','media':data},indent=2)+'\n')
if __name__=='__main__':main()
