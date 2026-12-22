#!/usr/bin/python3
"""Manual diagnostic-only candidate: file-only build, or independent image readback."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.dont_write_bytecode=True
import overlay

HERE=Path(__file__).resolve().parent
TRIAD=HERE.parent
ROOT=TRIAD.parent
BASE_BUILDER=TRIAD/'audio-presence-field/build.py'
if hashlib.sha256(BASE_BUILDER.read_bytes()).hexdigest()!='de2c0c43453a2285618c437a5631fd8f7c81c615cd14c17327cdf71d39432d39':
    raise ValueError('Frozen presence builder changed')
spec=importlib.util.spec_from_file_location('presence_reference',BASE_BUILDER)
p=importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
r,media,image,checks,passive=p.r,p.media,p.image,p.checks,p.passive
require,sha,digest,fingerprint=r.require,r.sha,r.digest,p.fingerprint
SRC=p.OUT/p.NAME
SRC_SHA='1e5bb8737d974a9605e78ad81b6ef26588799779839699d1f22ca2f2799c981d'
SRC_RECEIPT='76a29ca8f7bb53d071e7732ae58f4d731def27dceb191f6888a0e3034fc26aed'
NATIVE=TRIAD/'audio-host-path'
NATIVE_RECEIPT='f4aaa18c08a8cbd09d2767307422309bce279108fdd876d0c879fc2483674a81'
READER_SHA='c36bf0708e4b3434227f721e3d55dbce891471d9ff207e3718c4808eac639ffb'
MENU,READER=r.MENU,'AUPATH.EXE'
MENU_KEY,ADDED=r.MENU_KEY,'/mochatriad/aupath.exe'
OUT=image.BASE/'ram-passive-audio-host-path-1'
NAME='mocha-triad-passive-audio-host-path-1.img'


def fat_members(vol):
    tree=checks.fat_tree(vol)
    hashes={n:digest(media.fat_read(vol,n[3:])) for n in tree if not n.endswith('/') and n!='::/sources/boot.wim'}
    require(set(hashes)=={'::/MOCHAPE.TAG','::/boot/boot.sdi','::/bootmgr.efi','::/efi/boot/bootarm.efi','::/efi/microsoft/boot/bcd'},'Incomplete non-WIM FAT roster')
    return tree,hashes


def source(work):
    proof=r.pinned_json(p.OUT/'verification.json',SRC_RECEIPT)
    board=r.pinned_json(passive.BOARD/'verification.json',r.field.BOARD_SHA); layout=board['layout']
    require(layout==image.load(passive.BOARD/'layout.json') and sha(passive.BOARD/'firmware.nm')==board['nm_sha256'] and
            board['format']=='mocha-triad-r7-passive-board-v1', 'Changed passive layout/map')
    require(proof['format']=='mocha-audio-presence-field-v1' and proof['image']==p.NAME and proof['sha256']==SRC_SHA, 'Wrong source receipt')
    src=r.unpack(SRC,layout,work)
    require(src.sha256==SRC_SHA and src.disk_sha256==proof['gpt_sha256'] and SRC.stat().st_size==proof['bytes'] and
            (digest(src.prefix),digest(src.suffix))==(proof['prefix_sha256'],proof['suffix_sha256']), 'Wrong source image')
    src.layout,src.proof=layout,proof
    src.gpt=media.check_disk(src.disk); src.vol=media.volume(src.disk); src.tree,src.fat=fat_members(src.vol)
    require(src.tree==proof['fat_tree'] and media.boot_chain(src.vol)==proof['boot_chain'] and src.fat['::/MOCHAPE.TAG']==proof['marker_sha256'], 'Wrong source FAT contents')
    src.wim=work/'source.wim'; image.copy_wim(src.vol,src.wim)
    require(sha(src.wim)==proof['wim_sha256'] and src.wim.stat().st_size==proof['wim_bytes'] and media.wim_index(src.wim)==proof['index']==p.INDEX,'Wrong base WIM or boot index')
    media.run('wimlib-imagex','verify',src.wim)
    src.inventory=media.ref.names(src.wim); src.names=proof['runtime_groups']
    src.pins=proof['wim_delta']['unchanged_payload_sha256']|{p.READER:proof['programs'][p.READER]['sha256']}
    require(set(src.pins)==set(src.names) and src.names.get('AUPRES.EXE')==27 and READER not in src.names and
            28 not in src.names.values() and ADDED not in src.inventory and proof['storage']=={'SanPolicy':3,'NoAutoMount':1}, 'Unexpected runtime groups/policy')
    src.native=r.pinned_json(NATIVE/'build.json',NATIVE_RECEIPT)
    require(src.native['image']==READER and src.native['bytes']==15872 and src.native['sha256']==READER_SHA,'Unexpected native receipt')
    return src


def audit_pair(app,providers,src):
    apps={name:p.audit_console(app/name,providers) for name in [MENU,READER]}
    menu,reader=apps[MENU],apps[READER]
    require(menu['sha256']!=src.proof['programs'][MENU]['sha256'] and menu['imports']==src.proof['programs'][MENU]['imports'], 'Menu import allowlist or identity changed')
    native=src.native; allow={k:sorted(v) for k,v in native['imports'].items()}
    require(reader['sha256']==READER_SHA and reader['bytes']==15872 and reader['imports']==allow and
            all(sha(providers.files[d])==h for d,h in native['provider_sha256'].items()), 'Reader hash or target exports/allowlist changed')
    return apps


def programs(src,work):
    work.mkdir(); app=work/media.NAME; r.members(src.wim,src.inventory,src,app)
    providers=media.WinREProviders(work/'providers',src.wim,src.inventory)
    compile_loader=overlay.loader(work/'stage',media)
    options=dict(audio_field=True,audio_refresh=True,audio_presence=True)
    exe=compile_loader(work,app,src.names,providers,**options)
    old=media.ref.file_in(src.wim,src.inventory,media.NAME+'/'+MENU)
    require(exe.read_bytes()==old and digest(old)==src.proof['programs'][MENU]['sha256'], 'No-opt-in launcher does not reproduce frozen WIM bytes')
    payload=r.regular(NATIVE/READER).read_bytes()
    require(len(payload)==15872 and digest(payload)==READER_SHA,'Refusing a changed immutable reader')
    (app/READER).write_bytes(payload)
    compile_loader(work,app,src.names|{READER:28},providers,**options,audio_host_path=True)
    return app,audit_pair(app,providers,src)


def delta(src,wim,work):
    before,bg=checks.details(src.wim); after,ag=checks.details(wim)
    require(len(before)==src.proof['wim_delta']['entries'] and ADDED not in before and set(after)==set(before)|{ADDED},'Unexpected WIM roster')
    kept=sorted(set(before)-{MENU_KEY})
    require(all(before[k]==after[k] for k in kept) and before[MENU_KEY][:4]==after[MENU_KEY][:4] and
            before[MENU_KEY][4]!=after[MENU_KEY][4] and after[ADDED][2:4]==after[MENU_KEY][2:4], 'Unexpected WIM data/name/attributes/security')
    links=checks.links(bg,set(before)); require(links==checks.links(ag,set(after)) and all(MENU_KEY not in g and ADDED not in g for g in links) and
            fingerprint(links)==src.proof['wim_delta']['hardlink_manifest_sha256'],'Changed hard-link relationships')
    b=p.file_bytes(src.wim,before,work); a=p.file_bytes(wim,after,work)
    require(len(b)==src.proof['wim_delta']['files_after'] and set(a)==set(b)|{ADDED} and {k for k in b if b[k]!=a[k]}=={MENU_KEY} and a[ADDED]==READER_SHA, 'Unexpected actual file SHA-256 delta')
    protected={name:a['/'+name.lower()] for name in src.proof['wim_delta']['protected_os_sha256']}
    require(protected==src.proof['wim_delta']['protected_os_sha256'],'Protected hives or shell startup changed')
    files=sorted(set(b)-{MENU_KEY})
    from metadata import compare
    exact=compare(src.wim,wim,before,after,MENU_KEY,ADDED)
    return dict(entries_before=len(before),entries_after=len(after),files_before=len(b),files_after=len(a),identical_files=len(files),
                retained_file_sha256_manifest=fingerprint([(k,b[k]) for k in files]),equal_metadata_entries=len(kept),
                retained_rows_sha256=fingerprint([before[k] for k in kept]),retained_hardlink_groups=len(links),hardlink_manifest_sha256=fingerprint(links),
                changed=[MENU_KEY],added=[ADDED],removed=[],protected_os_sha256=protected,unchanged_payload_sha256=src.pins,exact_metadata=exact)


def inspect(path,src,work,apps,pin):
    final=r.unpack(path,src.layout,work)
    require(final.sha256==pin and pin!=SRC_SHA and (src.prefix,src.suffix)==(final.prefix,final.suffix),'Image digest or exterior differs')
    publisher=passive.require_passive(passive.inspect_publisher(passive.BOARD,final.prefix)); tables=image.table_bytes(final.prefix,board=passive.BOARD)
    require((publisher,tables)==(src.proof['publisher'],src.proof['tables']),'Passive CPU0 publisher/AML differs')
    gpt=media.check_disk(final.disk); edges=checks.disk_edges(src.disk,final.disk)
    require(gpt==src.gpt and edges==src.proof['gpt_edges'],'GPT or non-ESP sectors differ')
    vol=media.volume(final.disk); tree,fat=fat_members(vol); chain=media.boot_chain(vol)
    require((tree,fat,chain)==(src.tree,src.fat,src.proof['boot_chain']),'FAT roster, EFI, BCD, boot files or marker differ')
    wim=work/'from-final.wim'; image.copy_wim(vol,wim); media.run('wimlib-imagex','verify',wim)
    require(media.wim_index(wim)==p.INDEX,'Recovery boot WIM differs'); d=delta(src,wim,work)
    inv=media.ref.names(wim); app=work/media.NAME; r.members(wim,inv,src,app)
    for n in [MENU,READER]: (app/n).write_bytes(media.ref.file_in(wim,inv,media.NAME+'/'+n))
    require(media.ref.file_in(wim,inv,media.SHELL_FILE)==media.SHELL and (app/'init.xml').read_bytes()==media.INIT,'Startup or network isolation differs')
    providers=media.WinREProviders(work/'providers',wim,inv); require(audit_pair(app,providers,src)==apps,'Extracted programs/resolutions differ')
    packages=media.verify_packages(work,app); require(packages==src.proof['signed_packages'],'Signed package or leaf differs')
    old=src.proof['programs'][p.READER]['imports']; new=apps[READER]['imports']
    def names(imports): return {dll+'!'+sym for dll,syms in imports.items() for sym in syms}
    return dict(format='mocha-audio-host-path-field-v1',image=NAME,bytes=path.stat().st_size,sha256=final.sha256,source_image=p.NAME,
                source_image_sha256=SRC_SHA,source_receipt_sha256=SRC_RECEIPT,native_build_receipt_sha256=NATIVE_RECEIPT,
                no_opt_in_menu_sha256=src.proof['programs'][MENU]['sha256'],source_gpt_sha256=src.disk_sha256,source_wim_sha256=src.proof['wim_sha256'],
                passive_board_receipt_sha256=r.field.BOARD_SHA,prefix_sha256=digest(final.prefix),suffix_sha256=digest(final.suffix),publisher=publisher,tables=tables,
                gpt_sha256=final.disk_sha256,gpt=gpt,gpt_edges=edges,fat_tree=tree,non_wim_fat_sha256=fat,boot_chain=chain,
                wim_sha256=sha(wim),wim_bytes=wim.stat().st_size,index=p.INDEX,wim_delta=d,programs=apps,
                runtime_groups=src.names|{READER:28},provider_sha256={k:sha(v) for k,v in sorted(providers.files.items())},
                reader_imports_relative_to_AUPRES=dict(added=sorted(names(new)-names(old)),removed=sorted(names(old)-names(new))),
                menu_imports_added=[],signed_packages=packages,storage=src.proof['storage'],
                package_source_sha256={n:sha(HERE/n) for n in ['build.py','overlay.py','menu.h','metadata.py']},overlay_input_sha256=overlay.PINS,
                diagnostic_only=True,booted=False,device_accessed=False,board_measurement=None,playback=None)


def main():
    ap=argparse.ArgumentParser(description=__doc__); m=ap.add_mutually_exclusive_group()
    m.add_argument('--check-programs',action='store_true'); m.add_argument('--verify',action='store_true')
    ap.add_argument('--expected-sha256'); ap.add_argument('--expected-menu-sha256'); a=ap.parse_args()
    for h in (a.expected_sha256,a.expected_menu_sha256): require(h is None or re.fullmatch('[a-f0-9]{64}',h),'Invalid SHA-256')
    require(not a.verify or a.expected_sha256,'Independent --expected-sha256 required')
    require(a.check_programs or a.expected_menu_sha256,'Measured --expected-menu-sha256 required')
    if a.verify:
        require(OUT.is_dir() and not OUT.is_symlink() and {f.name for f in OUT.iterdir()}=={NAME,'verification.json'},'Invalid published roster')
    elif not a.check_programs:
        require(not os.path.lexists(OUT),'Refusing to replace existing release')
    scratch=Path('/var/tmp'); require(shutil.disk_usage(scratch).free>=4<<30,'Need 4 GiB of scratch')
    with tempfile.TemporaryDirectory(dir=scratch,prefix='mocha-aupath-') as t:
        work=Path(t); src=source(work/'base'); app,apps=programs(src,work/'programs')
        for n in [MENU,READER]:
            print(n,apps[n]['sha256'],apps[n]['bytes'],sum(map(len,apps[n]['imports'].values())),'resolved named imports',flush=True)
        require(not a.expected_menu_sha256 or apps[MENU]['sha256']==a.expected_menu_sha256,'Measured menu pin mismatch')
        if a.check_programs: return
        if a.verify:
            result=inspect(OUT/NAME,src,work/'readback',apps,a.expected_sha256)
            require(result==image.load(OUT/'verification.json'),'Published verification receipt does not reproduce')
        else:
            disk,wim=work/'candidate.gpt',work/'candidate.wim'; shutil.copyfile(src.disk,disk); shutil.copyfile(src.wim,wim)
            commands=''.join(f'add "{app/n}" /{media.NAME}/{n}\n' for n in [MENU,READER])
            media.run('wimlib-imagex','update',wim,'1','--rebuild','--threads=2',input=commands.encode())
            media.run('mcopy','-o','-i',media.volume(disk),wim,'::/sources/boot.wim')
            # The scratch result is on the publication filesystem; directory commit refuses even an empty destination.
            with tempfile.TemporaryDirectory(dir=HERE,prefix='.publish-') as s:
                stage=Path(s)/'release'; stage.mkdir(); dst=stage/NAME
                packed=image.pack_span(passive.BOARD,disk,0,dst,sha(disk))
                result=inspect(dst,src,work/'readback',apps,a.expected_sha256 or packed['image_sha256'])
                require(result['gpt_sha256']==packed['disk_sha256'] and result['wim_sha256']==sha(wim),'Packed image differs from staging')
                image.save(stage/'verification.json',result); r.publish_new(stage,OUT)
    print(OUT/NAME,result['bytes'],result['sha256'])

if __name__=='__main__': main()
