#!/usr/bin/python3
"""Create a fresh file-only Mocha ARM32 triad GPT. Nothing is mounted or run in a guest."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUTPUT = ROOT/'build/windows-triad-r7/media'

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

ref = load('r6_reference', ROOT/'av-pe-r6/media/build.py')
compute = load('compute_reference', ROOT/'cpu-gpu-check/build.py')
from deploy_media import hive_node, hive_value, hivex_module
from media import (boot_chain, check_disk, copy_wim, digest, extract_disk, fat_read, regular,
                   require, run, sha, volume, wim_file, wim_index)
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID
import pefile

WINRE, TOUCH, BOARD, DELTA = ref.WINRE, ref.TOUCH, ref.BOARD, ref.DELTA
INPUTS = {p:ref.INPUTS[p] for p in (WINRE, TOUCH, BOARD, DELTA)}
OFFSET, BASE_SHA = 968704, '722f2b5f56720db27b22241fa7556ab491a49ab529971033aa5a39fb3271368a'
NAME = 'MochaTriad'
WIM_NAME, GPT_NAME = 'boot.wim', 'mocha-triad-r7.gpt'
SHELL_FILE, SYS_FILE = ref.SHELL_FILE, ref.SYS_FILE
SHELL = b'[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /d /c X:\\MochaTriad\\TRIAD.EXE\r\n'
INIT = b'<?xml version="1.0" encoding="utf-8"?><unattend xmlns="urn:schemas-microsoft-com:unattend"><settings pass="windowsPE"><component name="Microsoft-Windows-Setup" processorArchitecture="arm" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><EnableNetwork>false</EnableNetwork></component></settings></unattend>\r\n'
# Explicit SHA-256 of every copied R6 byte; the other packages from the mixed ZIP are never read.
PACKAGES = {
 'Touch':('MochaTouchVhf','0.2.1.0','da8e8f47ce759848f57dae4c3715cf5cb6748bdecfd13f4f7f12f8d7224220e4',{
   'inf':'5dfcdade4869502f549778bac1349cf8ddd39398a2b0f811e74d3cfc89fe5368',
   'cat':'4336402f4e75961c2922f861f09a937e4114c6865aabd52fbb77d92e195354c7',
   'sys':'74dfbebddd3f755566cdb5a33f62a3092c443dc0ff31f1e55a2d8b70ef3db768'}),
 'Audio':('MochaAud','0.2.0.0','d01c12e2fad150e85fe6c481fa55a37ee5bab5382ad11a2fc3fa73041e65f437',{
   'inf':'90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d',
   'cat':'c4062af6104a2d5475a626c6ce83bd78b415f6070c7c5f6ffe5567f802746cf9',
   'sys':'69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'})}
KB2 = ROOT/'build/windows-cpu-gpu-15035-r7-kb2/pe-kernel'
TOOLS = {
 'MochaCompute.exe':(20,KB2/'MochaCompute.exe','ac779bf1893ae88cd05f648a7386c276ce006e12220e94fb38a4c89e33f46687'),
 'TouchKeyboard.exe':(21,KB2/'TouchKeyboard.exe','f7994e022730f0ded52575a1d40ea2a14452c1186d01ed099abb65d8552add3e'),
 'SPKCHECK.EXE':(22,ROOT/'av-pe-r6/audio-details/SPKCHECK.EXE','4a4b72865b7a7642f1ea80cbdb5b0c1ff2012e0a35bd46dbb1552774cf7a98f5'),
 'MochaGpuNode.exe':(23,ROOT/'gpu-r6/native-node/candidate/MochaGpuNode.exe','a26991bad1c16696b72ef567c06b7f2f4b150382650b72eb167e6f5b64f0c4b4'),
 'SPKDIAG.EXE':(24,ROOT/'av-pe-r6/audio-inventory/SPKDIAG.EXE','3878facb4b787e2f7460c5474ca5ca6ff8aacabd1566b9b40bb184be1726e04d')}
OPTIONAL = {'MochaGpuNode.exe','SPKDIAG.EXE'}

def dump(p, obj):
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True)+'\n', encoding='utf-8')

def checked_sources():
    for p,h in INPUTS.items():
        require(sha(p)==h,'Frozen input SHA-256 mismatch: '+str(p))
    require(wim_index(WINRE)['name']=='Microsoft Windows Recovery Environment (arm)','Stock recovery index changed')

def driver_files():
    result = {}
    with zipfile.ZipFile(regular(DELTA)) as archive:
        for i,(role,(base,version,leaf,members)) in enumerate(PACKAGES.items()):
            for suffix,h in members.items():
                filename=base+'.'+suffix
                blob=(wim_file(TOUCH,'MochaTouch/Driver/'+filename) if role=='Touch' else
                      ref.unique_source(archive,'drivers/audio/'+filename))
                require(digest(blob)==h,'Wrong R6 member: '+filename)
                if suffix=='inf':
                    s=blob.decode('utf-16' if blob.startswith(b'\xff\xfe') else 'ascii').lower()
                    require(('catalogfile='+base+'.cat').lower() in s and ','+version in s,'Wrong INF version/catalog '+base)
                else:
                    require(ref.certs(blob,suffix=='sys')==[leaf],'Wrong signer certificate set: '+filename)
                result['Drivers/'+role+'/'+filename]=(i,blob)
            der=(wim_file(TOUCH,'MochaTouch/Driver/Developer.cer') if role=='Touch' else ref.unique_source(archive,'release.cer'))
            cert=x509.load_der_x509_certificate(der)
            require(digest(der)==leaf and cert.issuer==cert.subject and not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                    and ExtendedKeyUsageOID.CODE_SIGNING in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value,'Not the frozen local code-signing leaf: '+role)
            result['Trust/'+role.lower()+'.cer']=(10+i,der)
    return result

def verify_packages(work,app):
    proof={}
    for role,(base,version,leaf,_) in PACKAGES.items():
        folder=app/'Drivers'/role; cat=folder/(base+'.cat'); sysfile=folder/(base+'.sys'); inf=base+'.inf'
        cert=x509.load_der_x509_certificate((app/'Trust'/(role.lower()+'.cer')).read_bytes())
        pem=work/(role+'.pem');pem.write_bytes(cert.public_bytes(Encoding.PEM))
        value=ref.catalog_members(cat.read_bytes(),{n:(folder/n).read_bytes() for n in (inf,sysfile.name)},local_names=True)
        require([s['certificate_sha256'] for s in value['signers']]==[leaf],'Wrong CTL signer '+role)
        for args in (['-in',sysfile],['-in',cat],['-catalog',cat,'-in',sysfile]):
            run('osslsigncode','verify','-CAfile',pem,'-require-leaf-hash','SHA256:'+leaf,*args)
        proof[role]=dict(version=version,leaf_sha256=leaf,ctl_sha256=value['ctl_sha256'],catalog_named_members=value['members'],embedded_sys_verified=True,current_time_no_override=True)
    return proof

class WinREProviders(compute.Providers):
    """Resolve against the actual recovery System32 and its API sets, not install.wim."""
    def __init__(self,tmp,wim,inventory):
        self.tmp,self.wim,self.inventory,self.tables,self.files=tmp,wim,inventory,{},{}
        tmp.mkdir(); self.extract(['apisetschema.dll'])
        with pefile.PE(str(self.files['apisetschema.dll']),fast_load=True) as pe:
            self.apisets=compute.schema_v6(pe)
    def extract(self,names):
        for n in names:
            require(re.fullmatch(r'[\w-]+\.dll',n) is not None,'Invalid provider '+n)
            p=self.tmp/n; p.write_bytes(ref.file_in(self.wim,self.inventory,'Windows/System32/'+n)); self.files[n]=p
    def resolve_import(self,dll,symbol):
        if dll.startswith(('api-','ext-')):
            agents=self.apisets.get(dll[:-4],self.apisets.get(dll[:-4].rsplit('-',1)[0],{}));host=agents.get('')
            require(host,'Unknown direct API-set import '+dll); item=self.resolve(host,symbol);item['path'].insert(0,dll+'!'+symbol);return item
        return self.resolve(dll,symbol)

def compile_loader(work,app,groups,providers,*,audio_field=False,audio_refresh=False,audio_presence=False):
    require(not audio_presence or audio_refresh, 'Presence requires the existing touch log viewer')
    require(not audio_refresh or audio_field, 'Audio refresh requires the complete field menu')
    optional = '#define HAVE_AUDIO_FIELD 1\n' if audio_field else ''
    if audio_refresh:
        optional += '#define HAVE_AUDIO_REFRESH_TRIAL 1\n'
    if audio_presence:
        require(groups.get('AUPRES.EXE') == 27 and list(groups.values()).count(27) == 1, 'Wrong presence reader group')
        optional += '#define HAVE_AUDIO_PRESENCE 1\n'
    pins=sorted(groups); (work/'pins.h').write_text(optional+'#define HAVE_GPU '+str(int('MochaGpuNode.exe' in pins))+'\n#define HAVE_SPKDIAG '+str(int('SPKDIAG.EXE' in pins))+'\nstatic const Pin pins[]={\n'+''.join(
        '{L"X:\\\\MochaTriad\\\\'+n.replace('/','\\\\')+'","'+sha(app/n)+'",'+str(groups[n])+'},\n' for n in pins)+'};\n',encoding='ascii')
    libs=[]
    for stem in ('kernel32','advapi32','crypt32','user32'):
        exports=sorted(k for k in providers.exports(stem+'.dll') if not k.startswith('#'))
        definition=work/(stem+'.def'); definition.write_text('LIBRARY '+stem+'.dll\nEXPORTS\n'+'\n'.join(exports)+'\n',encoding='ascii')
        lib=work/(stem+'.lib'); subprocess.run([compute.LINK,'/lib','/machine:arm','/def:'+str(definition),'/out:'+str(lib)],check=True,stdout=subprocess.PIPE);libs.append(lib)
    obj=work/'triad.obj';exe=app/'TRIAD.EXE'
    subprocess.run([compute.CLANG,'--target=armv7-pc-windows-msvc','-mthumb','-mcpu=cortex-a15','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector','-mno-stack-arg-probe','-ffunction-sections','-Wall','-Wextra','-Werror','-I',work,'-c',HERE/'triad.c','-o',obj],check=True)
    subprocess.run([compute.LINK,'/machine:arm','/nodefaultlib','/entry:mainCRTStartup','/subsystem:console,6.02','/dynamicbase','/nxcompat','/timestamp:0','/opt:ref','/out:'+str(exe),obj,*libs],check=True)
    return exe

def audit_app(path,providers):
    with pefile.PE(str(path)) as pe:
        h,o=pe.FILE_HEADER,pe.OPTIONAL_HEADER
        require(h.Machine==0x1c4 and o.Magic==0x10b and o.AddressOfEntryPoint&1 and o.Subsystem in (2,3) and not h.Characteristics&0x2000,'Wrong ARMNT program '+path.name)
        require(not o.DATA_DIRECTORY[13].Size,'Unexpected delay imports '+path.name)
        imports={d.dll.decode('ascii').lower():sorted(s.name.decode('ascii') if s.name else '#'+str(s.ordinal) for s in d.imports) for d in pe.DIRECTORY_ENTRY_IMPORT}
        resolutions={dll:{s:providers.resolve_import(dll,s) for s in symbols} for dll,symbols in imports.items()}
        return dict(sha256=sha(path),bytes=path.stat().st_size,subsystem=o.Subsystem,machine='ARMNT',entry=hex(o.AddressOfEntryPoint),imports=imports,resolutions=resolutions)

def payload(work,tool_names,wim):
    require(set(TOOLS)-OPTIONAL<=set(tool_names)<=set(TOOLS),'Invalid tool roster')
    app=work/NAME;app.mkdir(); groups={}; sources=driver_files();sources['init.xml']=(12,INIT)
    for n in tool_names:
        group,p,pin=TOOLS[n]; b=regular(p).read_bytes()
        require(pin is not None and digest(b)==pin and 0<len(b)<=2<<20,'Unfrozen or changed tool '+n)
        sources[n]=(group,b)
    for n,(group,b) in sources.items():
        p=app/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);groups[n]=group
    providers=WinREProviders(work/'providers',wim,ref.names(wim))
    exe=compile_loader(work,app,groups,providers)
    reports={n:audit_app(app/n,providers) for n in sorted([exe.name,*tool_names])}
    return app,{'programs':reports,'provider_sha256':{n:sha(p) for n,p in providers.files.items()},'signed_packages':verify_packages(work,app),'runtime_groups':groups}

def in_output(p):
    require(p.parent.resolve()==OUTPUT.resolve() and not os.path.lexists(p) and p.name not in ('.','..'),'Choose a new direct child of '+str(OUTPUT))

def build(out,scratch,names):
    in_output(out);require(scratch.is_dir() and shutil.disk_usage(scratch).free>=1<<30 and shutil.disk_usage(OUTPUT).free>=600<<20,'Scratch or output free space insufficient')
    checked_sources()
    with tempfile.TemporaryDirectory(dir=OUTPUT,prefix='.build-') as staging,tempfile.TemporaryDirectory(dir=scratch,prefix='triad-') as temp:
        stage=Path(staging)/'result';stage.mkdir();work=Path(temp);app,evidence=payload(work,names,WINRE)
        stock=ref.names(WINRE);sysfile=work/'SYSTEM';sysfile.write_bytes(ref.file_in(WINRE,stock,SYS_FILE));ref.protect(sysfile)
        (work/'winpeshl.ini').write_bytes(SHELL);w=stage/WIM_NAME;shutil.copyfile(WINRE,w)
        commands=('delete --recursive /sources/recovery\n'+f'add "{app}" /{NAME}\nadd "{work}/winpeshl.ini" /{stock["/"+SHELL_FILE.lower()]}\nadd "{sysfile}" /{stock["/"+SYS_FILE.lower()]}\n')
        run('wimlib-imagex','update',w,'1','--rebuild','--threads=2',input=commands.encode());run('wimlib-imagex','verify',w)
        disk=stage/GPT_NAME;require(extract_disk(BOARD,OFFSET,disk)==BASE_SHA,'Wrong baseline GPT');vol=volume(disk);chain=boot_chain(vol)
        require(digest(fat_read(vol,'sources/boot.wim'))==INPUTS[TOUCH],'Wrong frozen touch WIM on base FAT')
        run('mcopy','-o','-i',vol,w,'::/sources/boot.wim');require(boot_chain(vol)==chain,'Boot chain changed');check_disk(disk)
        inventory={str(p.relative_to(app)):sha(p) for p in app.rglob('*') if p.is_file()}
        encoding=dict(sources={str(p.relative_to(ROOT)):h for p,h in INPUTS.items()},tool_sources={n:str(TOOLS[n][1].relative_to(ROOT)) for n in names},member_sha256=inventory,loader_sha256=sha(app/'TRIAD.EXE'),boot_index=wim_index(w),boot_chain=chain,storage={'SanPolicy':3,'NoAutoMount':1},optional_tools_missing=sorted(OPTIONAL-set(names)),scope='Mocha 15035 RAM PE; no hardware evidence',**evidence)
        encoding['format']='mocha-triad-file-media-v1';encoding['files']={p.name:dict(bytes=p.stat().st_size,sha256=sha(p)) for p in (w,disk)};dump(stage/'media.json',encoding)
        inspect=load('triad_media_readback',HERE/'verify.py').inspect
        report=inspect(stage,scratch,names);dump(stage/'readback.json',report);in_output(out);stage.rename(out)
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=OUTPUT/'pe1');p.add_argument('--scratch',type=Path,default=Path('/tmp'));p.add_argument('--without-gpu',action='store_true');p.add_argument('--without-speaker-diag',action='store_true');p.add_argument('--preflight',action='store_true');a=p.parse_args()
    names=set(TOOLS)-({'MochaGpuNode.exe'} if a.without_gpu else set())-({'SPKDIAG.EXE'} if a.without_speaker_diag else set())
    if a.preflight:
        checked_sources()
        with tempfile.TemporaryDirectory(dir=a.scratch,prefix='triad-preflight-') as tmp:
            app,evidence=payload(Path(tmp),names,WINRE);print(json.dumps({n:{k:v[k] for k in ('bytes','sha256')} for n,v in evidence['programs'].items()},indent=2))
    else:
        result=build(a.out.absolute(),a.scratch.resolve(),names);print(json.dumps(result['files'],indent=2))
