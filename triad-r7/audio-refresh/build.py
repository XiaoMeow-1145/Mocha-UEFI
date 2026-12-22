#!/usr/bin/python3
"""Build/read back the separate RAM-only refresh trial. Use the field .img itself as the source."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
FIELD_BUILDER = HERE.parent / 'audio-field/build.py'
FIELD_BUILDER_SHA = '4ec034896635e1b248c35f689d4b931228ba36e7989ec40a7b8f9b5c6df7a1dc'
if hashlib.sha256(FIELD_BUILDER.read_bytes()).hexdigest() != FIELD_BUILDER_SHA:
    raise ValueError('The verified field builder changed')
spec = importlib.util.spec_from_file_location('audio_trace_release', FIELD_BUILDER)
field = importlib.util.module_from_spec(spec)
spec.loader.exec_module(field)
image, media, checks, passive = field.image, field.media, field.media_checks, field.passive
require, regular, sha, digest = image.require, image.regular, image.sha, image.digest
FIELD = field.OUT / field.NAME
FIELD_SHA = 'bf0fed46dcaf612733aa87ee707597b04c0d4c339d424b82d9b341f69f585390'
FIELD_PROOF_SHA = '214ce4005ef001b16b2da6011488f53c5a358072030534e2a174356027e9b608'
TRACE_HEADER_SHA = 'e92575a04ff25866b0dd65f7cd9aafb461f73c0c88ea3e5f4863c5daf45f20c4'
OUT = image.BASE / 'ram-passive-audio-refresh-1'
NAME = 'mocha-triad-passive-audio-refresh-1.img'
MENU = field.MENU
MENU_KEY = '/' + media.NAME.lower() + '/' + MENU.lower()
TRIAL_IMPORTS = {
    'advapi32.dll': 'CloseServiceHandle ControlService OpenSCManagerW OpenServiceW QueryServiceStatus StartServiceW',
    'kernel32.dll': ('CreateEventW CreateThread FindClose FindFirstFileW FindNextFileW GetConsoleOutputCP GetConsoleWindow '
                     'GetExitCodeThread GetFileInformationByHandle GetModuleHandleW GetTickCount MultiByteToWideChar '
                     'SetEvent SetFilePointer Sleep'),
    'user32.dll': ('CreateWindowExW DefWindowProcW DestroyWindow DispatchMessageW GetCapture GetClientRect GetSystemMetrics '
                   'IsIconic KillTimer LoadCursorW MoveWindow MsgWaitForMultipleObjectsEx PeekMessageW PostQuitMessage '
                   'RegisterClassW SendMessageW SetForegroundWindow SetTimer SetWindowPos SetWindowTextW '
                   'SystemParametersInfoW TranslateMessage'),
}


def pinned_json(path, pin):
    data = regular(path).read_bytes()
    require(digest(data) == pin, 'Wrong verification manifest: ' + str(path))
    return json.loads(data)


def unpack(path, layout, work):
    """Extract and hash the actual bytes read in a single pass; never open an image for writing."""
    work.mkdir()
    require(regular(path).stat().st_size == layout['image_bytes'] and
            layout['disk_bytes'] == image.DISK_SIZE and layout['suffix_offset'] == layout['disk_offset'] + image.DISK_SIZE and
            layout['image_bytes'] == layout['suffix_offset'] + layout['suffix_bytes'], 'Wrong RAM image extent')
    whole, part = hashlib.sha256(), hashlib.sha256()
    disk = work / 'from-image.gpt'
    with path.open('rb') as src, disk.open('xb') as dst:
        prefix = src.read(layout['disk_offset']); whole.update(prefix)
        remaining = image.DISK_SIZE
        while remaining:
            blob = src.read(min(4 << 20, remaining)); require(blob, 'Short embedded GPT')
            dst.write(blob); whole.update(blob); part.update(blob); remaining -= len(blob)
        suffix = src.read(layout['suffix_bytes'] + 1); whole.update(suffix)
    require(len(suffix) == layout['suffix_bytes'] and digest(prefix) == layout['prefix_sha256'] and
            digest(suffix) == layout['suffix_sha256'], 'Firmware exterior changed')
    return SimpleNamespace(disk=disk, sha256=whole.hexdigest(), disk_sha256=part.hexdigest(), prefix=prefix, suffix=suffix)


def field_source(work):
    require(sha(FIELD_BUILDER.with_name('menu.h')) == TRACE_HEADER_SHA, 'The complete field trace header changed')
    proof = pinned_json(field.OUT / 'verification.json', FIELD_PROOF_SHA)
    board = pinned_json(passive.BOARD / 'verification.json', field.BOARD_SHA)
    pe = pinned_json(image.PE / 'media.json', image.MEDIA_PINS['media.json'])
    layout = board['layout']
    require(proof['format'] == 'mocha-passive-audio-trace-v1' and proof['image'] == field.NAME and
            proof['sha256'] == FIELD_SHA and proof['passive_board_sha256'] == field.BOARD_SHA and
            board['format'] == 'mocha-triad-r7-passive-board-v1' and layout == image.load(passive.BOARD / 'layout.json') and
            sha(passive.BOARD / 'firmware.nm') == board['nm_sha256'], 'Wrong passive layout or field provenance')
    src = unpack(FIELD, layout, work)
    require(src.sha256 == FIELD_SHA and src.disk_sha256 == proof['gpt_sha256'] and
            len(src.prefix) == layout['disk_offset'] and FIELD.stat().st_size == proof['bytes'], 'Not the exact field-run RAM image')
    src.gpt = media.check_disk(src.disk); src.vol = media.volume(src.disk)
    src.chain = media.boot_chain(src.vol); src.tree = checks.fat_tree(src.vol); src.tag = media.fat_read(src.vol, 'MOCHAPE.TAG')
    require(src.chain == proof['boot_chain'] and proof['storage'] == pe['storage'] == {'SanPolicy': 3, 'NoAutoMount': 1},
            'Unexpected field BCD or storage premise')
    src.wim = work / 'from-image.wim'; image.copy_wim(src.vol, src.wim)
    require(src.wim.stat().st_size == proof['wim_bytes'] and sha(src.wim) == proof['wim_sha256'] and
            media.wim_index(src.wim) == proof['index'] == pe['boot_index'], 'Wrong WIM from field GPT')
    media.run('wimlib-imagex', 'verify', src.wim)
    src.proof, src.layout, src.pe = proof, layout, pe
    src.inventory = media.ref.names(src.wim); src.names = pe['runtime_groups'] | {n:t[0] for n,t in field.TOOLS.items()}
    src.pins = proof['wim_delta']['unchanged_payload_sha256'] | {n:t[2] for n,t in field.TOOLS.items()}
    require(set(src.names) == set(src.pins) and set(pe['member_sha256']) == set(pe['runtime_groups']) | {MENU} and
            pe['loader_sha256'] == pe['member_sha256'][MENU] == proof['source_menu_rebuild_sha256'] == field.OLD_MENU and
            all(src.pins[n] == pe['member_sha256'][n] for n in pe['runtime_groups']) and
            all(src.pins[n] == proof['programs'][n]['sha256'] for n in field.TOOLS), 'Unexpected trace payload roster')
    src.field_menu = media.ref.file_in(src.wim, src.inventory, media.NAME + '/' + MENU)
    require(digest(src.field_menu) == proof['programs'][MENU]['sha256'], 'Wrong field launcher from field image')
    return src


def members(wim, inventory, src, app):
    app.mkdir()
    for n, pin in src.pins.items():
        data = media.ref.file_in(wim, inventory, media.NAME + '/' + n)
        require(digest(data) == pin, 'Changed pinned WIM member: ' + n)
        path = app / n; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)


def symbol_set(imports):
    return {(dll, name) for dll, names in imports.items() for name in names}


def import_names():
    return {dll:sorted(names.split()) for dll,names in TRIAL_IMPORTS.items()}


def compile_menu(src, work, *, trial):
    work.mkdir(); app = work / media.NAME; members(src.wim, src.inventory, src, app)
    providers = media.WinREProviders(work / 'providers', src.wim, src.inventory)
    menu = media.compile_loader(work, app, src.pe['runtime_groups'], providers)
    require(sha(menu) == field.OLD_MENU, 'No-flag PE1 launcher no longer reproduces')
    menu = media.compile_loader(work, app, src.names, providers, audio_field=True)
    require(menu.read_bytes() == src.field_menu, 'Field-only launcher no longer reproduces the field image bytes')
    original = media.audit_app(menu, providers)
    if not trial:
        return {k:{n:providers.resolve_import(k, n) for n in v} for k,v in import_names().items()}
    menu = media.compile_loader(work, app, src.names, providers, audio_field=True, audio_refresh=True)
    built = media.audit_app(menu, providers)
    baseline, actual, added = symbol_set(original['imports']), symbol_set(built['imports']), symbol_set(import_names())
    require(built['sha256'] != original['sha256'] and baseline <= actual and actual - baseline == added,
            'Trial imports are not exactly the reviewed field + trial set: ' + str(built['imports']))
    return menu, built, original['imports']


def wim_delta(base, inside):
    before, old_links = checks.details(base); after, new_links = checks.details(inside)
    require(set(before) == set(after) and MENU_KEY in after, 'WIM path added or removed')
    retained = set(before) - {MENU_KEY}
    bad = [n for n in sorted(retained) if after[n] != before[n]]
    require(not bad, 'Retained WIM data/path/short-name/attributes/ACL changed: ' + str(bad[:5]))
    require(after[MENU_KEY][:4] == before[MENU_KEY][:4] and after[MENU_KEY][4] != before[MENU_KEY][4],
            'Launcher metadata changed or launcher not replaced')
    links = checks.links(old_links, set(before))
    require(links == checks.links(new_links, set(after)) and all(MENU_KEY not in g for g in links),
            'WIM hard-link relationships changed or launcher has multiple links')
    acl_count = sum(before[n][3] is not None for n in retained)
    require(acl_count, 'WIM ACL listing absent')
    def fingerprint(rows):
        return digest(json.dumps(rows, ensure_ascii=True, separators=(',', ':')).encode('ascii'))
    return dict(baseline_entries=len(before), entries=len(after), added=[], removed=[], changed=[MENU_KEY],
                identical_stream_name_acl_attributes=len(retained), explicit_security_descriptors=acl_count,
                retained_row_manifest_sha256=fingerprint([before[n] for n in sorted(retained)]),
                retained_hardlink_groups=len(links), hardlink_manifest_sha256=fingerprint(links))


def inspect(path, src, work, expected, base_imports, expected_sha=None):
    final = unpack(path, src.layout, work)
    require(final.sha256 != FIELD_SHA and (expected_sha is None or final.sha256 == expected_sha), 'Wrong final image SHA-256')
    require((final.prefix, final.suffix) == (src.prefix, src.suffix), 'Not the actual field image exterior')
    publisher = passive.require_passive(passive.inspect_publisher(passive.BOARD, final.prefix))
    tables = image.table_bytes(final.prefix, board=passive.BOARD)
    require(publisher == src.proof['publisher'] and tables == src.proof['tables'], 'Passive publisher or AML changed')
    gpt = media.check_disk(final.disk); edges = checks.disk_edges(src.disk, final.disk)
    require(gpt == src.gpt and edges == src.proof['gpt_edges'], 'GPT or non-ESP sectors changed')
    vol = media.volume(final.disk); tree = checks.fat_tree(vol); chain = media.boot_chain(vol); tag = media.fat_read(vol,'MOCHAPE.TAG')
    require(tree == src.tree and chain == src.chain and tag == src.tag, 'FAT roster, EFI/BCD/SDI or marker changed')
    wim = work / 'from-image.wim'; image.copy_wim(vol, wim); media.run('wimlib-imagex', 'verify', wim)
    index = media.wim_index(wim); require(index == src.proof['index'], 'WIM boot index or ARM build changed')
    delta = wim_delta(src.wim, wim)
    require(delta['entries'] == src.proof['wim_delta']['entries'] and
            delta['retained_hardlink_groups'] == src.proof['wim_delta']['retained_hardlink_groups'], 'Field WIM roster mismatch')
    inventory = media.ref.names(wim); app = work / media.NAME; members(wim, inventory, src, app)
    menu = app / MENU; menu.write_bytes(media.ref.file_in(wim, inventory, media.NAME + '/' + MENU))
    providers = media.WinREProviders(work / 'providers', wim, inventory)
    audited = media.audit_app(menu, providers)
    require(audited == expected, 'Final extracted EXE, ARMNT imports or provider resolutions differ from field-WIM build')
    providers_sha = {dll:sha(p) for dll,p in sorted(providers.files.items())}
    packages = media.verify_packages(work, app); require(packages == src.pe['signed_packages'], 'Signed package proof changed')
    protected = {}
    for name, pin in src.proof['wim_delta']['protected_os_sha256'].items():
        data = media.ref.file_in(wim, inventory, name)
        require(digest(data) == pin and data == media.ref.file_in(src.wim, src.inventory, name), 'Protected OS member changed: ' + name)
        protected[name] = pin
    delta.update(unchanged_payload_sha256=src.pins, protected_os_sha256=protected)
    return dict(format='mocha-passive-audio-refresh-v1', image=NAME, bytes=path.stat().st_size, sha256=final.sha256,
                source_image=field.NAME, source_image_sha256=FIELD_SHA, source_receipt_sha256=FIELD_PROOF_SHA,
                source_gpt_sha256=src.disk_sha256, source_wim_sha256=src.proof['wim_sha256'],
                no_flag_menu_sha256=field.OLD_MENU, field_only_menu_sha256=digest(src.field_menu),
                passive_board_receipt_sha256=field.BOARD_SHA, prefix_sha256=digest(final.prefix), suffix_sha256=digest(final.suffix),
                publisher=publisher, tables=tables, gpt_sha256=final.disk_sha256, gpt=gpt, gpt_edges=edges, fat_tree=tree,
                boot_chain=chain, marker_sha256=digest(tag), storage=src.proof['storage'], wim_sha256=sha(wim),
                wim_bytes=wim.stat().st_size, index=index, wim_delta=delta, signed_packages=packages,
                runtime_groups=src.names, menu=audited, field_menu_imports=base_imports, trial_apis=import_names(),
                provider_sha256=providers_sha, hardware_executed=False, playback=None, refresh_runtime_result=None,
                gui_runtime_result=None, gpu_render=None, cpu_scheduling=None)


def publish_new(stage, dest):
    # os.rename may replace an empty directory raced into place. Publish the complete pair without replacement.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    if rename(-100, os.fsencode(stage), -100, os.fsencode(dest), 1) != 0:  # AT_FDCWD, RENAME_NOREPLACE (Linux)
        err = ctypes.get_errno(); raise OSError(err, os.strerror(err), str(dest))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--verify', action='store_true', help='Re-extract the published image and reproduce its complete receipt')
    mode.add_argument('--check-base', action='store_true', help='Verify the exact source, both legacy builds, and documented imports only')
    mode.add_argument('--check-menu', action='store_true', help='Compile and audit the integrated ARMNT candidate; do not pack or publish')
    parser.add_argument('--expected-sha256', help='Independent final image pin (required with --verify)')
    parser.add_argument('--expected-menu-sha256', help='Require the exact ARMNT menu hash from the coordinated compile-only run')
    parser.add_argument('--scratch', type=Path, default=Path('/var/tmp'))
    a = parser.parse_args(); scratch = a.scratch.resolve(strict=True)
    require(a.expected_menu_sha256 is None or (not a.check_base and re.fullmatch('[a-f0-9]{64}', a.expected_menu_sha256)), 'Invalid expected menu hash')
    require(a.expected_sha256 is not None or not a.verify, '--verify requires an independent --expected-sha256')
    require(a.expected_sha256 is None or (not a.check_base and not a.check_menu and re.fullmatch('[a-f0-9]{64}', a.expected_sha256)), 'Invalid final image hash')
    require(scratch.is_dir() and shutil.disk_usage(scratch).free >= 2 << 30, 'Need 2 GiB of scratch')
    if a.verify:
        require(OUT.is_dir() and not OUT.is_symlink() and {p.name for p in OUT.iterdir()} == {NAME, 'verification.json'},
                'Published directory missing, aliased or contains unexpected files')
    elif not a.check_base and not a.check_menu:
        require(not os.path.lexists(OUT), 'Refusing to replace existing output: ' + str(OUT))
        require(shutil.disk_usage(OUT.parent).free >= 300 << 20, 'Need 300 MiB on publication filesystem')
    with tempfile.TemporaryDirectory(dir=scratch, prefix='mocha-audio-refresh-') as t:
        work = Path(t); src = field_source(work / 'base')
        if a.check_base:
            apis = compile_menu(src, work / 'programs', trial=False)
            print(f'Field {src.sha256}; legacy menus {field.OLD_MENU} and {digest(src.field_menu)}; {sum(map(len,apis.values()))} trial API names resolve on ARM 15035.')
            return
        menu, built, original = compile_menu(src, work / 'programs', trial=True)
        require(a.expected_menu_sha256 is None or built['sha256'] == a.expected_menu_sha256, 'Coordinated ARMNT menu changed')
        if a.check_menu:
            print(f"{MENU} {built['machine']} {built['bytes']} bytes SHA256 {built['sha256']}; "
                  f"{len(symbol_set(built['imports']))} resolved direct imports; legacy controls reproduced. No image written.")
            return
        if a.verify:
            receipt = image.load(OUT / 'verification.json')
            result = inspect(OUT / NAME, src, work / 'readback', built, original, a.expected_sha256)
            require(result == receipt, 'Published receipt does not reproduce')
        else:
            disk, wim = work / 'candidate.gpt', work / 'candidate.wim'
            shutil.copyfile(src.disk, disk); shutil.copyfile(src.wim, wim)
            media.run('wimlib-imagex', 'update', wim, '1', '--rebuild', '--threads=2',
                      input=f'add "{menu}" /{media.NAME}/{MENU}\n'.encode())
            media.run('mcopy', '-o', '-i', media.volume(disk), wim, '::/sources/boot.wim')
            with tempfile.TemporaryDirectory(dir=OUT.parent, prefix='.audio-refresh-') as tstage:
                stage = Path(tstage) / 'result'; stage.mkdir()
                packed = image.pack_span(passive.BOARD, disk, 0, stage / NAME)
                result = inspect(stage / NAME, src, work / 'readback', built, original, a.expected_sha256 or packed['image_sha256'])
                require(result['sha256'] == packed['image_sha256'] and result['gpt_sha256'] == packed['disk_sha256'] and
                        result['wim_sha256'] == sha(wim), 'Image, GPT or WIM readback differs from staging')
                image.save(stage / 'verification.json', result); publish_new(stage, OUT)
    print(f"{OUT / NAME}  {result['bytes']} bytes  SHA256 {result['sha256']}")


if __name__ == '__main__':
    main()
