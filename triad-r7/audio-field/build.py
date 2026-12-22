#!/usr/bin/python3
"""Build or independently read back the separate, unsigned-user-tools-only passive field image."""
import argparse
import importlib.util
from pathlib import Path
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import passive_image as passive

image = passive.common
spec = importlib.util.spec_from_file_location('field_media_verify', HERE.parent / 'media/verify.py')
media_checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(media_checks)
media = media_checks._local
require, sha, regular = image.require, image.sha, image.regular
ORIGINAL = passive.OUT / passive.NAME
ORIGINAL_SHA = '718ad9c168f1756993665a41f25f6f14e1b4e21549359e0e13427976a63031cb'
BOARD_SHA = '75a6526f40bf1ed444d1970897a2fd18807cd2131fc7430fa00392395e4da0fa'
OLD_MENU = '98c96fa06b6d6183895d0525623e3e4ca438f461f9994d6ab9b33dc70b3d0906'
TOOLS = {
    'EPOWNER.EXE': (25, HERE.parent / 'endpoint-owner/EPOWNER.EXE',
                    'f84b9e1dc937457b1ee7fec1cc7a3ec2b255bb1488098d860dc30b1bd3a5681b'),
    'KSROUTE.EXE': (26, HERE.parent / 'ks-route/KSROUTE.EXE',
                    'b09ed0df1604f5045f6e0476e975a43f0550470ec19a1941bc2b826ddfb6e416'),
}
OUT = image.BASE / 'ram-passive-audio-trace-1'
NAME = 'mocha-triad-passive-audio-trace-1.img'
MENU = 'TRIAD.EXE'
OLD_WIM, OLD_DISK = image.PE / 'boot.wim', image.PE / image.GPT


def baseline():
    layout = image.validate_inputs(BOARD_SHA, board=passive.BOARD, board_format='mocha-triad-r7-passive-board-v1')
    require(sha(ORIGINAL) == ORIGINAL_SHA, 'Original field-run passive image changed')
    old = image.load(image.PE / 'media.json')
    require(old['loader_sha256'] == old['member_sha256'][MENU] == OLD_MENU and
            set(old['runtime_groups']) == set(old['member_sha256']) - {MENU} and
            not (set(TOOLS) & set(old['member_sha256'])) and
            not ({v[0] for v in TOOLS.values()} & set(old['runtime_groups'].values())), 'Wrong frozen launcher roster')
    require(old['storage'] == {'SanPolicy': 3, 'NoAutoMount': 1}, 'Wrong baseline storage policy')
    return layout, old


def build_programs(work, wim, old):
    work.mkdir(); app = work / media.NAME; app.mkdir()
    source = media.ref.names(OLD_WIM)
    groups = dict(old['runtime_groups'])
    for name in groups:
        data = media.ref.file_in(OLD_WIM, source, media.NAME + '/' + name)
        require(image.digest(data) == old['member_sha256'][name], 'Baseline member differs: ' + name)
        p = app / name; p.parent.mkdir(exist_ok=True, parents=True); p.write_bytes(data)
    providers = media.WinREProviders(work / 'providers', wim, media.ref.names(wim))
    menu = media.compile_loader(work, app, groups, providers)
    require(sha(menu) == OLD_MENU, 'Default build no longer reproduces field-run launcher')
    for name, (group, path, pin) in TOOLS.items():
        require(sha(path) == pin, 'Reader changed: ' + name)
        shutil.copyfile(path, app / name); groups[name] = group
    menu = media.compile_loader(work, app, groups, providers, audio_field=True)
    require(sha(menu) != OLD_MENU, 'No field-menu change')
    programs = {n: media.audit_app(app / n, providers) for n in (MENU, *TOOLS)}
    summary = {n: dict(bytes=p['bytes'], sha256=p['sha256'], machine=p['machine'],
                       direct_imports=sum(map(len, p['imports'].values())), dlls=sorted(p['imports']))
               for n, p in programs.items()}
    return app, summary


def file_delta(inside, app, old):
    before, bg = media_checks.details(OLD_WIM)
    after, ag = media_checks.details(inside)
    def key(n): return '/' + media.NAME.lower() + '/' + n.lower()
    new = {key(n) for n in TOOLS}; changed = key(MENU)
    require(changed in before and new.isdisjoint(before) and set(after) == set(before) | new,
            'Unexpected addition or removal from WIM')
    same = set(before) - {changed}
    different = [n for n in sorted(same) if before[n] != after[n]]
    require(not different, 'Retained stream/name/ACL/attributes changed: ' + str(different[:3]))
    require(after[changed][:4] == before[changed][:4] and after[changed][4] != before[changed][4],
            'Wrong launcher replacement or changed executable metadata')
    require(media_checks.links(bg, same) == media_checks.links(ag, same) and
            all(not (set(v) & (new | {changed}) and len(v) > 1) for v in ag.values()) and
            all(not (changed in v and len(v) > 1) for v in bg.values()), 'New or changed hard-link relationship')
    inventory = media.ref.names(inside)
    def extract(n): return media.ref.file_in(inside, inventory, n)
    for n in (MENU, *TOOLS):
        require(extract(media.NAME + '/' + n) == (app / n).read_bytes(), 'Unexpected ARM program bytes: ' + n)
    # Explicit strong hashes of the signed packages, leaf files and registry hives in addition to all-stream comparison.
    members = {n: image.digest(extract(media.NAME + '/' + n)) for n in old['runtime_groups']}
    require(all(v == old['member_sha256'][n] for n, v in members.items()), 'Frozen payload member changed')
    base_inventory = media.ref.names(OLD_WIM)
    def critical(n):
        data = extract(n)
        require(data == media.ref.file_in(OLD_WIM, base_inventory, n), 'Protected OS member changed: ' + n)
        return image.digest(data)
    paths = [n for n in ('Windows/System32/config/' + h for h in ('SYSTEM','SOFTWARE','SAM','SECURITY','DEFAULT'))
             if '/' + n.lower() in before]
    require({'Windows/System32/config/SYSTEM', 'Windows/System32/config/SOFTWARE'}.issubset(paths), 'Missing system hives')
    return dict(baseline_entries=len(before), entries=len(after), identical_stream_name_acl_attributes=len(same),
                retained_hardlink_groups=len(media_checks.links(ag, same)), added=sorted(new), changed=[changed],
                unchanged_payload_sha256=members, protected_os_sha256={n:critical(n) for n in [*paths, media.SHELL_FILE]})


def inspect(p, layout, old, work):
    require(regular(p).stat().st_size == layout['image_bytes'], 'Wrong image size')
    with p.open('rb') as f, ORIGINAL.open('rb') as ref:
        prefix = f.read(layout['disk_offset']); require(ref.read(len(prefix)) == prefix, 'Not the field-run prefix')
        f.seek(layout['suffix_offset']); ref.seek(layout['suffix_offset']); suffix = f.read()
        require(suffix == ref.read() and image.digest(prefix) == layout['prefix_sha256'] and
                image.digest(suffix) == layout['suffix_sha256'], 'Firmware exterior differs')
    publisher = passive.require_passive(passive.inspect_publisher(passive.BOARD, prefix))
    tables = image.table_bytes(prefix, board=passive.BOARD)
    disk = work / 'from-image.gpt'; disk_hash = image.extract_disk(p, layout['disk_offset'], disk)
    require(media.check_disk(disk) == media.check_disk(OLD_DISK), 'GPT metadata changed')
    edges = media_checks.disk_edges(OLD_DISK, disk)
    vol = media.volume(disk); original_vol = media.volume(OLD_DISK)
    require(media_checks.fat_tree(vol) == media_checks.fat_tree(original_vol), 'FAT roster changed')
    chain = media.boot_chain(vol)
    require(chain == media.boot_chain(original_vol) == old['boot_chain'] and
            media.fat_read(vol, 'MOCHAPE.TAG') == media.fat_read(original_vol, 'MOCHAPE.TAG'), 'Boot chain or media marker changed')
    inside = work / 'from-image.wim'; image.copy_wim(vol, inside)
    media.run('wimlib-imagex', 'verify', inside)
    index = media.wim_index(inside); require(index == old['boot_index'], 'Unexpected boot index')
    app, programs = build_programs(work / 'three-programs', inside, old)
    delta = file_delta(inside, app, old)
    return dict(format='mocha-passive-audio-trace-v1', image=NAME, bytes=p.stat().st_size, sha256=sha(p),
                source_image_sha256=ORIGINAL_SHA, source_menu_rebuild_sha256=OLD_MENU, passive_board_sha256=BOARD_SHA,
                prefix_sha256=image.digest(prefix), suffix_sha256=image.digest(suffix), publisher=publisher, tables=tables,
                gpt_sha256=disk_hash, gpt_edges=edges, boot_chain=chain, storage=old['storage'],
                wim_sha256=sha(inside), wim_bytes=inside.stat().st_size, index=index, wim_delta=delta, programs=programs,
                hardware_executed=False, endpoint_owner=None, ks_route=None, playback=None, gpu_render=None, cpu_scheduling=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true'); parser.add_argument('--scratch', type=Path, default=Path('/var/tmp'))
    args = parser.parse_args(); scratch = args.scratch.resolve(strict=True)
    require(scratch.is_dir() and shutil.disk_usage(scratch).free >= 2 << 30, 'Need 2 GiB of scratch')
    layout, old = baseline()
    with tempfile.TemporaryDirectory(dir=scratch, prefix='mocha-field-') as tmp:
        work = Path(tmp)
        if args.verify:
            result = inspect(OUT / NAME, layout, old, work)
            require(result == image.load(OUT / 'verification.json'), 'Published field receipt does not reproduce')
        else:
            with image.publish(OUT) as stage:
                app, expected = build_programs(work / 'payload', OLD_WIM, old)
                wim = work / 'field.wim'; disk = work / 'field.gpt'
                shutil.copyfile(OLD_WIM, wim); shutil.copyfile(OLD_DISK, disk)
                cmds = ''.join(f'add "{app / n}" /{media.NAME}/{n}\n' for n in (MENU, *TOOLS))
                media.run('wimlib-imagex', 'update', wim, '1', '--rebuild', '--threads=2', input=cmds.encode())
                media.run('mcopy', '-o', '-i', media.volume(disk), wim, '::/sources/boot.wim')
                packed = image.pack_span(passive.BOARD, disk, 0, stage / NAME, sha(disk))
                result = inspect(stage / NAME, layout, old, work)
                require(result['programs'] == expected and result['sha256'] == packed['image_sha256'] and
                        result['gpt_sha256'] == packed['disk_sha256'] and result['wim_sha256'] == sha(wim),
                        'Final readback differs from staging')
                image.save(stage / 'verification.json', result)
    print(f"{NAME}  {result['bytes']} bytes  SHA256 {result['sha256']}")


if __name__ == '__main__':
    main()
