#!/usr/bin/python3
"""Read back an existing GPT without mounting it; derive every expected member from approved inputs."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
sys.dont_write_bytecode=True
# Other historical tools on sys.path are also named build.py. Select our sibling by path.
import importlib.util
_spec=importlib.util.spec_from_file_location('triad_media_build',Path(__file__).resolve().with_name('build.py'))
_local=importlib.util.module_from_spec(_spec);sys.modules[_spec.name]=_local;_spec.loader.exec_module(_local)
from triad_media_build import (BASE_SHA, BOARD, GPT_NAME, INIT, INPUTS, NAME, OFFSET, OPTIONAL, PACKAGES,
                   ROOT, SHELL, SHELL_FILE, SYS_FILE, TOOLS, TOUCH, WIM_NAME, WINRE,
                   boot_chain, check_disk, checked_sources, copy_wim, digest, extract_disk,
                   fat_read, hive_value, hivex_module, payload, ref, regular, require, run,
                   sha, volume, wim_index)

FAT_PATHS = sorted(('::/MOCHAPE.TAG','::/boot/','::/bootmgr.efi','::/efi/','::/sources/','::/boot/boot.sdi',
                    '::/efi/boot/','::/efi/microsoft/','::/efi/boot/bootarm.efi','::/efi/microsoft/boot/',
                    '::/efi/microsoft/boot/bcd','::/sources/boot.wim'))

def details(w):
    text=run('wimlib-imagex','dir',w,'1','--detailed').stdout.decode()
    rows={}; groups=defaultdict(list)
    for part in re.split(r'^-{20,}\n',text,flags=re.M):
        if not part.strip():continue
        fields={}
        for line in part.splitlines():
            if ' = ' in line:
                k,v=line.split(' = ',1);k=k.strip();require(k not in fields,'Repeated field or alternate stream in WIM');fields[k]=v
        path=fields['Full Path'][1:-1];key=path.lower();require(key not in rows,'Duplicate WIM name '+path)
        require(part.count('Unnamed data stream:')==1 and fields['Uncompressed size'].endswith(' bytes') and re.fullmatch('0x[0-9a-f]{40}',fields['Hash']),'Unexpected WIM stream record '+path)
        rows[key]=(path,fields['Short Name'],int(fields['Attributes'],16),fields.get('Security Descriptor'),fields['Hash'],int(fields['Uncompressed size'][:-6]))
        group=int(fields['Link Group ID'],16)
        if group: groups[group].append(key)
    require(len(rows)>10000 and '/' in rows,'Incomplete full-path WIM stream listing')
    return rows,groups

def links(groups,retained):
    return sorted(sorted(v) for vv in groups.values() if len(v:=set(vv)&retained)>1)

def verify_members(w,external,app):
    stock,lg=details(WINRE);inside,rg=details(w)
    added={'/'+p.relative_to(app.parent).as_posix().lower() for p in (app,*app.rglob('*'))}
    removed={p for p in stock if p=='/sources/recovery' or p.startswith('/sources/recovery/')}
    changed={'/'+x.lower() for x in (SHELL_FILE,SYS_FILE)};retained=set(stock)-removed-changed
    require(removed and not set(stock)&added and set(inside)==(set(stock)-removed)|added,'Unexpected WIM addition/deletion or missing stock entry')
    different=[n for n in retained if inside[n]!=stock[n]];require(not different,'Untouched stock stream, name, attributes or security differs: '+str(different[:4]))
    require(links(lg,retained)==links(rg,retained),'Stock file hard-link relationships changed')
    require(all(not(set(v)&added and set(v)-added) for v in rg.values()),'New payload unexpectedly hard-linked outside triad')
    inventory=ref.names(w);members={}
    for p in app.rglob('*'):
        if not p.is_file():continue
        n=p.relative_to(app.parent).as_posix();expected=p.read_bytes();require(ref.file_in(w,inventory,n)==expected,'Readback differs from frozen source or rebuilt loader: '+n);members[str(p.relative_to(app))]=digest(expected)
    require(ref.file_in(w,inventory,SHELL_FILE)==SHELL and ref.file_in(w,inventory,NAME+'/init.xml')==INIT,'Startup action changed')
    return inventory,members,dict(stock_total=len(stock),retained_content_acl_and_attrs=len(retained),retained_hardlink_groups=len(links(rg,retained)),added=sorted(added),removed=sorted(removed),changed=sorted(changed),external_wim_sha256=sha(external))

def hive_model(hive):
    rows={}; stack=[('',hive.root())]
    while stack:
        path,node=stack.pop();values={}
        for val in hive.node_values(node):
            key=hive.value_key(val).casefold();require(key not in values,'Duplicate registry value '+path)
            values[key]=hive.value_value(val)
        require(path not in rows,'Duplicate registry key '+path);rows[path]=values
        for child in hive.node_children(node):
            name=hive.node_name(child).casefold();stack.append(((path+'\\' if path else '')+name,child))
    return rows

def verify_system(work,w,inventory):
    orig=work/'stock.SYSTEM';orig.write_bytes(ref.file_in(WINRE,ref.names(WINRE),SYS_FILE))
    actual=work/'inside.SYSTEM';actual.write_bytes(ref.file_in(w,inventory,SYS_FILE))
    a=hivex_module().Hivex(str(orig));b=hivex_module().Hivex(str(actual));before=hive_model(a);after=hive_model(b)
    require(set(before)==set(after),'Unexpected SYSTEM registry key introduced/removed')
    c='ControlSet%03d'%hive_value(a,'Select','Default');change={};settings={}
    for sub,k,n in [(r'\Services\partmgr\Parameters','SanPolicy',3),(r'\Services\mountmgr','NoAutoMount',1)]:
        path=(c+sub).casefold();key=k.casefold();previous=before[path].get(key);before[path][key]=(4,struct.pack('<I',n))
        settings[k]=n;change[c+sub+'\\'+k]=dict(previous_hex=None if previous is None else previous[1].hex(),required_dword=n)
    require(before==after,'SYSTEM differs from the two allowed storage DWORDs')
    require(hive_value(b,'Setup','Cmdline')=='winpeshl.exe','Unexpected startup command in SYSTEM')
    return dict(protected_settings=settings,changes=change,keys_compared=len(before),values_compared=sum(map(len,after.values())),startup='winpeshl.exe')

def disk_edges(base,disk):
    def extent(p):
        with p.open('rb') as f:
            f.seek(512+72);entries=struct.unpack('<Q',f.read(8))[0];f.seek(512*entries+32);first,last=struct.unpack('<QQ',f.read(16));return first*512,(last+1)*512
    aa,bb=extent(base),extent(disk);require(aa==bb,'ESP extent moved');a,b=aa
    with base.open('rb') as f,disk.open('rb') as g:
        head,ghead=f.read(a),g.read(a);f.seek(b);g.seek(b);tail,gtail=f.read(),g.read();require(head==ghead and tail==gtail,'Non-ESP sectors differ from the frozen GPT')
    return {'esp_start_byte':a,'esp_end_exclusive':b,'pre_esp_sha256':digest(head),'post_esp_sha256':digest(tail)}

def fat_tree(vol):
    tree=sorted(line for line in run('mdir','-b','-s','-i',vol,'::/').stdout.decode().splitlines() if line)
    require(tree==FAT_PATHS,'Unexpected FAT32 file/directory roster');return tree

def inspect(directory,scratch,names=None):
    directory=directory.resolve(strict=True);scratch=scratch.resolve(strict=True);checked_sources()
    if names is None:names=set(TOOLS)
    m=json.loads(regular(directory/'media.json').read_bytes());w0=regular(directory/WIM_NAME);disk=regular(directory/GPT_NAME)
    files={p.name:dict(bytes=p.stat().st_size,sha256=sha(p)) for p in (w0,disk)}
    require(files==m['files'] and m['optional_tools_missing']==sorted(OPTIONAL-set(names)),'Image digest or tool roster mismatch')
    require(m['sources']=={str(p.relative_to(ROOT)):h for p,h in INPUTS.items()} and m['tool_sources']=={n:str(TOOLS[n][1].relative_to(ROOT)) for n in names},'Declared provenance mismatch')
    with tempfile.TemporaryDirectory(dir=scratch,prefix='triad-readback-') as t:
        work=Path(t);base=work/'base.gpt';require(extract_disk(BOARD,OFFSET,base)==BASE_SHA,'Frozen baseline disk hash differs')
        v0=volume(base);vol=volume(disk);info=check_disk(disk);require(info==check_disk(base),'GPT partition/header metadata changed');edges=disk_edges(base,disk)
        require(fat_tree(v0)==fat_tree(vol),'FAT roster differs');chain=boot_chain(vol);require(chain==boot_chain(v0)==m['boot_chain'],'BCD, loader or SDI differs')
        tag=fat_read(vol,'MOCHAPE.TAG');require(tag==fat_read(v0,'MOCHAPE.TAG'),'Media marker differs')
        require(digest(fat_read(v0,'sources/boot.wim'))==INPUTS[TOUCH],'Baseline FAT WIM is not original')
        inside=work/'from-final-GPT.wim';copy_wim(vol,inside);require(sha(inside)==files[WIM_NAME]['sha256'],'WIM taken from GPT does not match separately published WIM')
        run('wimlib-imagex','verify',inside);index=wim_index(inside);require(index==wim_index(WINRE)==m['boot_index'],'Unexpected image architecture, boot index or build')
        # Rebuild in a fresh directory with only the providers INSIDE the final disk.
        app,proof=payload(work,names,inside);require(all(proof[k]==m[k] for k in proof),'Changed catalog/init, provider, import resolution, or runtime program evidence')
        inventory,members,delta=verify_members(inside,w0,app);require(members==m['member_sha256'] and members['TRIAD.EXE']==m['loader_sha256'],'Unexpected payload hashes')
        hives=verify_system(work,inside,inventory);require(hives['protected_settings']==m['storage'],'Storage settings receipt mismatch');guard=ref.pe_software(work,inside,inventory)
        absent=['Windows/INF/ks.inf','Windows/System32/dxgi.dll','Windows/System32/d3d11.dll','Windows/System32/d3dcompiler_47.dll']
        require(all('/'+p.lower() not in inventory for p in absent),'Unexpected audio/render transplant or changed original premise')
        required=['Windows/INF/wdmaudio.inf','Windows/System32/AudioSes.dll','Windows/System32/mmdevapi.dll','Windows/System32/drivers/portcls.sys','Windows/System32/drivers/ks.sys','Windows/System32/wpeinit.exe','Windows/System32/drvload.exe','Windows/System32/net.exe','Windows/System32/cmd.exe','Windows/System32/winpeshl.exe']
        require(all('/'+p.lower() in inventory for p in required),'Stock boot/audio helper missing')
        core=ref.source_diff(TOUCH,inside,inventory)
    return dict(format='mocha-triad-gpt-readback-v1',scope='Host file proof only. No hardware, VM, EFI boot, Windows execution, audio, acceleration or network runtime result.',files=files,
                boot_index=index,gpt=info,raw_edges=edges,fat_tree=FAT_PATHS,boot_chain=chain,marker_sha256=digest(tag),inside_wim_verified=True,stock_delta=delta,
                hives=hives,guard=guard,identical_r6_boot_critical=core,absent_stock=absent,present_stock=required,member_sha256=members,signed_packages=proof['signed_packages'],
                programs={n:{'sha256':x['sha256'],'bytes':x['bytes'],'resolved_static_imports':sum(map(len,x['imports'].values()))} for n,x in proof['programs'].items()},
                runtime_guards='X:\\Windows + RAM + build/PE + both exact storage DWORDs; runtime hash pin before allowed drvload, leaf installation and diagnostic launches',
                trust='Two package leaves only, LocalMachine ROOT and TrustedPublisher in disposable X:. No offline trust hives changed; baseline boot BCD byte-for-byte unchanged.',
                missing_optional=sorted(OPTIONAL-set(names)),radio='No added radio packages, helper, trust leaf or action; stock inbox WinRE untouched. Explicit disabled network initialization.',
                limits='GPU command is PnP inventory only. No draw/render stack. CPU cores tests only online processors. Only SPKCHECK + actual listener can qualify audio. No ks.inf injection or fake pass.')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('directory',type=Path);parser.add_argument('--scratch',type=Path,default=Path('/tmp'));parser.add_argument('--without-gpu',action='store_true');parser.add_argument('--without-speaker-diag',action='store_true');a=parser.parse_args()
    tools=set(TOOLS)-({'MochaGpuNode.exe'} if a.without_gpu else set())-({'SPKDIAG.EXE'} if a.without_speaker_diag else set());result=inspect(a.directory,a.scratch,tools)
    require(json.loads(regular(a.directory/'readback.json').read_bytes())==result,'Published readback not reproduced');print(json.dumps(result['files'],indent=2))
