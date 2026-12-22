#!/usr/bin/python3
"""Build or independently read back a new 15035 RAM-only audio-presence field image."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent


def module(name, path, pin):
    if hashlib.sha256(path.read_bytes()).hexdigest() != pin:
        raise ValueError('Changed builder: ' + str(path))
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


r = module('audio_refresh_reference', TRIAD / 'audio-refresh/build.py', '32a32d44f950fff84bec2d42439fb965f9e537cebd88be67956f58164007317b')
eo = module('audio_owner_reference', TRIAD / 'endpoint-owner/build.py', '8b749d5fc1563ea26d285d882f041a5426ad71ea4333d7adf605b9e3947cc6a6')
image, media, checks, passive = r.image, r.media, r.checks, r.passive
require, sha, digest = r.require, r.sha, r.digest
SRC = r.OUT / r.NAME
SRC_SHA = 'c88fcbc6736b5dc4585f7c59eb223af0410249913e50ceb27ea61b00ec064243'
SRC_PROOF = 'f9be84a76967bfa7be252bf8b627e22cf2333b503ba1c5a5ca58c68a8d0f6bd9'
OWNER_PROOF = '50cb1b7ed2665defd1fbf79fe21e61f23c15d87faae3b3d549ba27d7548171da'
READER, MENU = 'AUPRES.EXE', r.MENU
MENU_KEY, ADDED = r.MENU_KEY, '/mochatriad/aupres.exe'
NAME, OUT = 'mocha-triad-passive-audio-presence-1.img', image.BASE / 'ram-passive-audio-presence-1'
PINS = {'audio-presence/presence.c': 'edf0f4eb8acd9489daa46b9e666b69a1ea706b849b43d729cfcef7dea8213e62',
        'audio-presence/presence.h': '37866bd8605d7d1a3624e4933b058ce989eb40e58a51ff0ccd9702b93cc53970',
        'audio-refresh/menu.h': '2a758b5f8e8ae80fa059d5eed5a9a9d836825e5eeb613373395a900020f11f9b',
        'audio-refresh/owner-report.h': '75c201e13b5d338202219dc55dd73622fd990d97d0b82c8bb6ea587e79321418',
        'audio-field/menu.h': r.TRACE_HEADER_SHA}
INDEX = dict(index=1, architecture='ARM', build='15035', name='Microsoft Windows Recovery Environment (arm)')


def source(work):
    for n, pin in PINS.items():
        require(sha(TRIAD / n) == pin, 'Changed frozen source: ' + n)
    proof = r.pinned_json(r.OUT / 'verification.json', SRC_PROOF)
    board = r.pinned_json(passive.BOARD / 'verification.json', r.field.BOARD_SHA)
    layout = board['layout']
    require(layout == image.load(passive.BOARD / 'layout.json') and sha(passive.BOARD / 'firmware.nm') == board['nm_sha256'], 'Passive board map/layout changed')
    require(proof['format'] == 'mocha-passive-audio-refresh-v1' and proof['image'] == r.NAME and proof['sha256'] == SRC_SHA and
            proof['passive_board_receipt_sha256'] == r.field.BOARD_SHA, 'Wrong source receipt')
    src = r.unpack(SRC, layout, work)
    require(src.sha256 == SRC_SHA and src.disk_sha256 == proof['gpt_sha256'] and
            (digest(src.prefix), digest(src.suffix)) == (proof['prefix_sha256'], proof['suffix_sha256']), 'Wrong source image')
    src.vol = media.volume(src.disk)
    def boot(vol): return (checks.fat_tree(vol), media.boot_chain(vol), digest(media.fat_read(vol, 'MOCHAPE.TAG')))
    require(media.check_disk(src.disk) == proof['gpt'] and boot(src.vol) == (proof['fat_tree'], proof['boot_chain'], proof['marker_sha256']), 'Wrong source FAT/GPT')
    src.wim = work / 'source.wim'; image.copy_wim(src.vol, src.wim)
    require(sha(src.wim) == proof['wim_sha256'] and src.wim.stat().st_size == proof['wim_bytes'] and
            media.wim_index(src.wim) == proof['index'] == INDEX, 'Wrong source recovery WIM or version')
    media.run('wimlib-imagex', 'verify', src.wim)
    src.pe = r.pinned_json(image.PE / 'media.json', image.MEDIA_PINS['media.json'])
    src.layout, src.proof, src.inventory = layout, proof, media.ref.names(src.wim)
    src.names, src.pins = proof['runtime_groups'], proof['wim_delta']['unchanged_payload_sha256']
    require(set(src.pins) == set(src.names) == set(src.pe['runtime_groups']) | set(r.field.TOOLS) and
            proof['storage'] == {'NoAutoMount':1, 'SanPolicy':3} and READER not in src.names and 27 not in src.names.values(), 'Unexpected frozen roster')
    src.owner = r.pinned_json(eo.HERE / 'build.json', OWNER_PROOF)
    require(src.owner['sha256'] == src.pins['EPOWNER.EXE'], 'Wrong EPOWNER source release')
    for n, pin in src.owner['sources'].items():
        if n != 'triad-r7/endpoint-owner/win_reader.c':  # now has opt-in hooks; original bytes must reproduce
            require(sha(ROOT / n) == pin, 'Changed owner/guard source: ' + n)
    return src


def compile_reader(work, app, providers, src, presence):
    # Mirror frozen owner build flags, object order and import library order. Only
    # the actual source-image System32 exports under the small allowlist reach lld.
    work.mkdir(); ca, ld = eo.LLVM / 'bin/clang-18', eo.LLVM / 'lib/llvm-18/bin/lld-link'
    flags = ['--target=armv7-w64-windows-gnu','-mthumb','-mcpu=cortex-a15','-std=gnu11','-Os','-fms-extensions','-ffreestanding',
             '-fno-builtin','-fno-stack-protector','-mno-stack-arg-probe','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-isystem',str(eo.INCLUDE)]
    inputs = [eo.HERE / 'owner.c', eo.HERE / 'win_reader.c', eo.GUARD / 'board.c']
    allow = {k:set(v) for k,v in eo.ALLOW.items()}
    if presence:
        inputs.append(TRIAD / 'audio-presence/presence.c'); flags += ['-DHAVE_AUDIO_PRESENCE=1']
        allow['advapi32.dll'].add('RegQueryValueExW')
    objs, libs = [], []
    def run(*args): subprocess.run(args, check=True, cwd=work, stdout=subprocess.PIPE)
    for p in inputs:
        obj = work / (p.stem + '.obj'); run(ca, *flags, '-c', p, '-o', obj); objs.append(obj)
    for dll, names in allow.items():
        exports = providers.exports(dll)
        require(sha(providers.files[dll]) == src.owner['provider_sha256'][dll], 'Changed owner provider ' + dll)
        definition, lib = work / (dll + '.def'), work / (dll + '.lib')
        definition.write_text('LIBRARY '+dll+'\nEXPORTS\n'+'\n'.join(sorted(names & exports.keys()))+'\n')
        run(ld, '/lib','/machine:arm','/def:'+str(definition),'/out:'+str(lib)); libs.append(lib)
    exe = (app / READER) if presence else (work / 'EPOWNER.EXE')
    run(ld,'/machine:arm','/entry:mainCRTStartup','/subsystem:console,6.02','/nodefaultlib','/dynamicbase','/nxcompat',
        '/timestamp:0','/opt:ref','/opt:icf','/stack:1048576,65536','/out:'+str(exe),*objs,*libs)
    audit = audit_console(exe, providers)
    expected = r.symbol_set(src.owner['imports'])
    if presence: expected.add(('advapi32.dll','RegQueryValueExW'))
    require(r.symbol_set(audit['imports']) == expected, 'Unexpected reader imports: ' + str(audit['imports']))
    if not presence: require(exe.read_bytes() == (app / 'EPOWNER.EXE').read_bytes(), 'No-flag EPOWNER no longer reproduces')
    return audit


def audit_console(p, providers):
    a = media.audit_app(p, providers)
    with media.pefile.PE(str(p), fast_load=True) as pe:
        o, h = pe.OPTIONAL_HEADER, pe.FILE_HEADER
        require(o.Subsystem == 3 and (o.MajorSubsystemVersion,o.MinorSubsystemVersion) == (6,2) and h.TimeDateStamp == 0 and
                not any(o.DATA_DIRECTORY[i].Size or o.DATA_DIRECTORY[i].VirtualAddress for i in (4,13)) and
                o.DllCharacteristics & 0x140 == 0x140, 'Unexpected PE version, timestamp, signing, delay imports or protections')
        a.update(console_version='6.02', timestamp=0, signed=False)
    return a


def programs(src, work):
    work.mkdir(); app = work / media.NAME; r.members(src.wim, src.inventory, src, app)
    p = media.WinREProviders(work / 'providers', src.wim, src.inventory)
    old = compile_reader(work/'owner', app, p, src, False)
    reader = compile_reader(work/'reader', app, p, src, True)
    baselines = {}
    for tag, groups, opts, pin in [
            ('pe1', src.pe['runtime_groups'], {}, src.proof['no_flag_menu_sha256']),
            ('trace', src.names, dict(audio_field=True), src.proof['field_only_menu_sha256']),
            ('refresh', src.names, dict(audio_field=True,audio_refresh=True), src.proof['menu']['sha256'])]:
        menu = media.compile_loader(work, app, groups, p, **opts)
        baselines[tag] = sha(menu); require(baselines[tag] == pin, 'No-presence ' +tag+' menu no longer reproduces')
    original = media.ref.file_in(src.wim, src.inventory, media.NAME+'/'+MENU)
    require(menu.read_bytes() == original, 'Original launcher differs from source WIM')
    groups = src.names | {READER:27}
    menu = media.compile_loader(work, app, groups, p, audio_field=True, audio_refresh=True, audio_presence=True)
    launcher = audit_console(menu, p)
    require(launcher['imports'] == src.proof['menu']['imports'] and launcher['sha256'] != digest(original), 'Unexpected presence launcher imports or binary')
    baselines['owner'] = old['sha256']
    return app, {MENU: launcher, READER: reader}, baselines


def fingerprint(rows):
    return digest(json.dumps(rows, ensure_ascii=True, separators=(',', ':')).encode('ascii'))


def file_bytes(wim, rows, work):
    # Unpack into an ordinary scratch directory, not a volume or OS target.
    # Never follow a reparse point or symlink. Hash *every* regular-file path,
    # even when several WIM paths hardlink to the same underlying data.
    require(not any(v[2] & 0x400 for v in rows.values()), 'Unexpected reparse point in WIM')
    with tempfile.TemporaryDirectory(dir=work, prefix='streams-') as d:
        root = Path(d)
        media.run('wimlib-imagex','extract',wim,'1','/','--dest-dir='+d,'--no-acls')
        found = {}
        for path in root.rglob('*'):
            mode = path.lstat().st_mode
            require(stat.S_ISDIR(mode) or stat.S_ISREG(mode), 'Unexpected extracted object: '+str(path))
            key = '/' + path.relative_to(root).as_posix().lower()
            require(key in rows and rows[key][0] == '/' + path.relative_to(root).as_posix(), 'Unexpected extraction path '+key)
            if stat.S_ISREG(mode):
                require(path.stat().st_size == rows[key][5], 'Wrong actual file length '+key)
                found[key] = sha(path)
        require(set(found) == {k for k,v in rows.items() if not v[2] & 0x10}, 'Incomplete full-file extraction')
        return found


def wim_delta(src, wim, work):
    before,bg = checks.details(src.wim); after,ag = checks.details(wim)
    require(len(before) == src.proof['wim_delta']['entries'] and ADDED not in before and set(after) == set(before) | {ADDED}, 'Unexpected WIM roster')
    kept = set(before)-{MENU_KEY}
    require(all(before[k] == after[k] for k in kept) and before[MENU_KEY][:4] == after[MENU_KEY][:4] and before[MENU_KEY][4] != after[MENU_KEY][4], 'Retained WIM stream/name/ACL/attributes changed')
    require(after[ADDED][2] == after[MENU_KEY][2] and after[ADDED][3] == after[MENU_KEY][3], 'Unexpected reader attributes/security')
    links = checks.links(bg, set(before))
    require(links == checks.links(ag,set(after)) and not any(MENU_KEY in g or ADDED in g for g in links), 'Changed hard links')
    retained_meta = fingerprint([before[k] for k in sorted(kept)])
    require(retained_meta == src.proof['wim_delta']['retained_row_manifest_sha256'] and fingerprint(links) == src.proof['wim_delta']['hardlink_manifest_sha256'], 'Source metadata binding failed')
    b = file_bytes(src.wim, before, work); a = file_bytes(wim, after, work)
    require(set(a) == set(b) | {ADDED} and {k for k in b if b[k] != a[k]} == {MENU_KEY}, 'Unexpected decompressed file-by-file SHA-256 delta')
    files = sorted(set(b)-{MENU_KEY})
    protected = {n:a['/'+n.lower()] for n in src.proof['wim_delta']['protected_os_sha256']}
    require(protected == src.proof['wim_delta']['protected_os_sha256'], 'Registry hives or startup changed')
    return dict(baseline_entries=len(before),entries=len(after),merged_files_before=len(b),files_after=len(a),identical_file_sha256=len(files),
                retained_file_manifest_sha256=fingerprint([(k,b[k]) for k in files]),retained_metadata_sha256=retained_meta,
                retained_metadata_entries=len(kept),retained_hardlink_groups=len(links),hardlink_manifest_sha256=fingerprint(links),
                changed=[MENU_KEY],added=[ADDED],removed=[],protected_os_sha256=protected,unchanged_payload_sha256=src.pins)


def inspect(path, src, work, apps, baselines, pin):
    final = r.unpack(path, src.layout, work)
    require(final.sha256 == pin and pin != SRC_SHA and (final.prefix,final.suffix) == (src.prefix,src.suffix), 'Final RAM image identity or firmware changed')
    proof = src.proof
    publisher = passive.require_passive(passive.inspect_publisher(passive.BOARD, final.prefix)); tables = image.table_bytes(final.prefix, board=passive.BOARD)
    require(publisher == proof['publisher'] and tables == proof['tables'], 'Publisher/AML changed')
    require(media.check_disk(final.disk) == proof['gpt'] and checks.disk_edges(src.disk, final.disk) == proof['gpt_edges'], 'GPT layout/non-ESP changed')
    vol = media.volume(final.disk)
    require(checks.fat_tree(vol) == proof['fat_tree'] and media.boot_chain(vol) == proof['boot_chain'] and digest(media.fat_read(vol,'MOCHAPE.TAG')) == proof['marker_sha256'], 'FAT roster/EFI/BCD/SDI/marker changed')
    wim = work / 'readback.wim'; image.copy_wim(vol, wim); media.run('wimlib-imagex','verify',wim)
    require(media.wim_index(wim) == INDEX, 'Wrong packed WIM boot index/build')
    delta = wim_delta(src, wim, work)
    inv = media.ref.names(wim); app = work / media.NAME; r.members(wim, inv, src, app)
    providers = media.WinREProviders(work/'providers',wim,inv)
    for n, expected in apps.items():
        path_exe = app / n; path_exe.write_bytes(media.ref.file_in(wim,inv,media.NAME+'/'+n))
        require(audit_console(path_exe, providers) == expected, 'Readback EXE bytes, imports or ARM export resolution differ: '+n)
    require(media.verify_packages(work,app) == proof['signed_packages'], 'Driver versions or signatures changed')
    source_inputs = {str(q.relative_to(ROOT)):sha(q) for q in [HERE/'build.py',HERE/'row.h',HERE/'menu.h',eo.HERE/'win_reader.c',
            TRIAD/'media/triad.c',TRIAD/'media/build.py',TRIAD/'audio-refresh/log-ui/window.h',* [TRIAD/n for n in PINS]]}
    return dict(format='mocha-audio-presence-field-v1',image=NAME,bytes=path.stat().st_size,sha256=final.sha256,
                source_image=r.NAME,source_image_sha256=src.sha256,source_receipt_sha256=SRC_PROOF,source_wim_sha256=proof['wim_sha256'],
                source_gpt_sha256=src.disk_sha256,gpt_sha256=final.disk_sha256,prefix_sha256=digest(final.prefix),suffix_sha256=digest(final.suffix),
                wim_sha256=sha(wim),wim_bytes=wim.stat().st_size,index=INDEX,wim_delta=delta,programs=apps,legacy_rebuilds=baselines,
                provider_sha256={n:sha(p) for n,p in sorted(providers.files.items())},build_inputs=source_inputs,
                runtime_groups=src.names|{READER:27},signed_packages=proof['signed_packages'],storage=proof['storage'],
                boot_chain=proof['boot_chain'],gpt_edges=proof['gpt_edges'],fat_tree=proof['fat_tree'],marker_sha256=proof['marker_sha256'],
                publisher=publisher,tables=tables,hardware_executed=False,board_measurement=None)


def main():
    p = argparse.ArgumentParser(description=__doc__); modes = p.add_mutually_exclusive_group()
    modes.add_argument('--verify',action='store_true'); modes.add_argument('--check-programs',action='store_true')
    p.add_argument('--expected-sha256'); p.add_argument('--expected-menu-sha256'); p.add_argument('--expected-reader-sha256')
    p.add_argument('--scratch',type=Path,default=Path('/var/tmp')); a = p.parse_args()
    for v in [a.expected_sha256,a.expected_menu_sha256,a.expected_reader_sha256]:
        require(v is None or re.fullmatch('[0-9a-f]{64}',v), 'Invalid input digest')
    require(not a.verify or a.expected_sha256, 'Independent --expected-sha256 required for readback')
    require(a.check_programs or (a.expected_menu_sha256 and a.expected_reader_sha256), 'Both independently measured program pins required')
    scratch = a.scratch.resolve(strict=True); require(scratch.is_dir() and shutil.disk_usage(scratch).free >= 4<<30, 'Need 4 GiB of scratch')
    if a.verify:
        require(OUT.is_dir() and not OUT.is_symlink() and {p.name for p in OUT.iterdir()} == {NAME,'verification.json'}, 'Unexpected release roster')
    elif not a.check_programs:
        require(not os.path.lexists(OUT) and shutil.disk_usage(OUT.parent).free >= 300<<20, 'Cannot publish without replacement/free space')
    with tempfile.TemporaryDirectory(dir=scratch,prefix='mocha-aupres-') as t:
        work = Path(t); src = source(work/'source'); app, apps, baselines = programs(src,work/'native')
        for n, pin in [(MENU,a.expected_menu_sha256),(READER,a.expected_reader_sha256)]:
            require(pin is None or apps[n]['sha256'] == pin, 'Unexpected compiled program: '+n)
            print(n, apps[n]['sha256'], apps[n]['bytes'], len(r.symbol_set(apps[n]['imports'])), 'named ARM 15035 imports', flush=True)
        if a.check_programs: print('No-presence reproduced:',baselines); return
        if a.verify:
            result = inspect(OUT/NAME, src, work/'readback', apps, baselines, a.expected_sha256)
            require(result == image.load(OUT/'verification.json'), 'Published receipt does not reproduce')
        else:
            disk,wim = work/'candidate.gpt',work/'candidate.wim'; shutil.copyfile(src.disk,disk); shutil.copyfile(src.wim,wim)
            commands = ''.join(f'add "{app/n}" /{media.NAME}/{n}\n' for n in (MENU,READER))
            media.run('wimlib-imagex','update',wim,'1','--rebuild','--threads=2',input=commands.encode())
            media.run('mcopy','-o','-i',media.volume(disk),wim,'::/sources/boot.wim')
            with tempfile.TemporaryDirectory(dir=OUT.parent,prefix='.audio-presence-') as sd:
                stage = Path(sd)/'result'; stage.mkdir(); dst = stage/NAME
                with dst.open('xb') as f, disk.open('rb') as df:
                    f.write(src.prefix); shutil.copyfileobj(df,f,4<<20); f.write(src.suffix)
                result = inspect(dst,src,work/'readback',apps,baselines,a.expected_sha256 or sha(dst))
                require(result['gpt_sha256'] == sha(disk) and result['wim_sha256'] == sha(wim), 'Staging does not match packed GPT/WIM')
                image.save(stage/'verification.json',result); r.publish_new(stage,OUT)
    print(OUT/NAME, result['bytes'], result['sha256'])


if __name__ == '__main__': main()
