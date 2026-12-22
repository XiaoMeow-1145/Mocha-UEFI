#!/usr/bin/python3 -B
"""Link the split speaker DSDT into the field firmware and replay its ACPI publication."""
import argparse
from collections import defaultdict
from hashlib import file_digest
import importlib.util
import json
from pathlib import Path
import runpy
import struct
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
MP = TRIAD / 'cpu-mp-field'
sys.path.insert(0, str(MP))
import publish_query as query
import publisher

# Both the passive and observer board recipes are named build.py.
spec = importlib.util.spec_from_file_location('speaker_field_link', MP / 'build.py')
field_link = importlib.util.module_from_spec(spec)
spec.loader.exec_module(field_link)
fw = field_link.fw
require = fw.require
OUT = field_link.R7 / 'audio-stream-close-firmware'
BOOT = TRIAD / '2026-12-09T132337+0800-audio-live-1-boot.json'
BOOT_SHA = 'b67c50dfe99cefee8f0393c07aa2c1b93dbd0e58a88a368c998e62c57bc58ba4'
REVIEW = field_link.R7 / 'Mocha-15035-speaker-stream-close-publisher-review.zip'
REVIEW_SHA = 'b43825d151854b4fa604168c28f73f3cd6641243e765481f07b65c2c07b819a2'


class LinkedParts(query.fw.Packed):
    """Use the actual link map and both packed code extents without a Windows disk."""
    def __init__(self, nm, prefix, suffix, tree):
        self.symbols = defaultdict(list)
        for line in nm.splitlines():
            address, _, name = line.split()
            self.symbols[name].append(int(address, 16))
        self.base, self.lo, self.hi, self.end = map(
            self.sym, ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end'))
        kernel_size, = struct.unpack_from('<I', prefix, 8)
        require(prefix[:8] == b'ANDROID!' and struct.unpack_from('<I', prefix, 36)[0] == fw.PAGE and
                len(prefix) == fw.PAGE + self.lo - self.base and self.hi - self.lo == fw.DISK_SIZE and
                kernel_size == self.end - self.base + len(tree) and
                suffix[self.end-self.hi:] == tree + bytes(-kernel_size % fw.PAGE), 'Firmware parts geometry')
        self.head = prefix[fw.PAGE:]
        self.tail = suffix[:self.end-self.hi]


def published(view, tree, madt_sha, chip=0x4011):
    machine = query.Joined(view, 'gop_only', tree, madt_sha, chip=chip)
    main = '__wrap_main_loop'
    result = machine.run_to_dispatch(view.one_call(main, 'efi_init_obj_list'),
                                     view.one_call(main, 'do_bootefi_exec'))
    if not result.get('reached_windows_dispatch'):
        require(chip != 0x4011 and result['pages_allocated'] == 0, 'Unexpected board rejection')
        return {}, {}, result
    require(chip == 0x4011 and result['observations'] == ['published', 'query_entry', 'windows_dispatch'],
            'Missing EFI publication or dispatch observation')
    page = machine.stage_data['windows_dispatch'][0]
    offsets, tables = publisher.walk_page(page, query.TABLE)
    return offsets, tables, result


def field_bytes():
    host = query.pinned(BOOT, BOOT_SHA)['host_image']
    meta = query.pinned(TRIAD / host['media_audit'], host['media_audit_sha256'])
    image = query.fw.regular(TRIAD / host['path'])
    layout = meta['layout']
    with image.open('rb') as stream:
        require(file_digest(stream, 'sha256').hexdigest() == host['sha256'] == meta['sha256'] and
                image.stat().st_size == meta['bytes'] == host['bytes'], 'Field image identity')
        stream.seek(0)
        prefix = stream.read(layout['disk_offset'])
        stream.seek(layout['suffix_offset'])
        suffix = stream.read()
    require((fw.digest(prefix), fw.digest(suffix)) == (layout['prefix_sha256'], layout['suffix_sha256']),
            'Field firmware extents differ')
    return host['sha256'], meta, prefix, suffix


def verify_resources(work, folder, tables, driver_sha):
    """Feed each published AUD0 declaration into the same checked ARMNT resource parser."""
    import compare_build  # The split publisher uses this same audio-car-split source tree.

    aml = publisher.aml
    close = TRIAD / 'audio-stream-close'
    identity = query.pinned(close / 'receipt.json',
                            '139a4c5a918da4e852fe0ffbaca49961dcdd5e983f8648383f373b5cac1fecbc')['identity']
    builder = close / 'build_close.py'
    field_link.pin(builder, identity['builder_sha256'])
    field_link.pin(Path(compare_build.__file__), identity['recipe_sha256']['triad-r7/audio-car-split/compare_build.py'])
    canonical_map = runpy.run_path(str(builder))['canonical_map']
    program = aml.pinned(folder / compare_build.SYS, driver_sha)
    raw_map = query.fw.regular(folder / compare_build.MAP).read_bytes()
    require(driver_sha == identity['candidate'][compare_build.SYS] and
            fw.digest(canonical_map(compare_build, raw_map, program)) == identity['candidate_canonical_map_sha256'],
            'Resource parser SYS or map identity differs')
    pins = {compare_build.SYS: driver_sha, compare_build.MAP: fw.digest(raw_map),
            compare_build.LAYOUT: identity['candidate'][compare_build.LAYOUT]}
    aml.pinned(*aml.PINS['decoder'])
    decode = runpy.run_path(str(aml.PINS['decoder'][0]))['decode']
    resource_sets = {}
    for name, table in tables.items():
        scratch = work / ('decode-' + name)
        scratch.mkdir()
        audio = decode('DSDT', table, scratch)['AUD0']
        require(audio['hid'] == 'MOCH0002' and audio['level_high_exclusive_gsi'] == [136], 'Wrong audio node or IRQ')
        spans = [(int(base, 16), int(length, 16)) for base, length in audio['fixed_rw_base_length']]
        resource_sets[name] = spans, 136
    rows = aml.run_parser(folder, True, pins, resource_sets)
    # The split case deliberately fails synchronization event allocation after parsing.
    expected = {'original': ('0xc0000182', 0, 0, 0, '0xc0000182'),
                'split': ('0x00000000', 14, 14, 14, '0xc000009a')}
    fields = ('parser_status', 'attempted_maps', 'successful_maps', 'exact_unmaps', 'board_open_status')
    require(rows.keys() == expected.keys(), 'Expected both original and split resource controls')
    for name, row in rows.items():
        require(tuple(row[key] for key in fields) == expected[name], 'Unexpected ARMNT resource parser result for ' + name)
        print(name, 'parser', row['parser_status'], 'mapped', row['successful_maps'], 'released', row['exact_unmaps'])


def build(work, driver_build=None):
    image_sha, audit, field_prefix, field_suffix = field_bytes()
    parent = query.pinned(field_link.OUT / 'verification.json', query.BUILD)
    require(audit['source_receipt_sha256'] == query.BUILD and audit['layout'] == parent['layout'],
            'Wrong field firmware parent')
    madt_sha, = {row['madt_sha256'] for row in parent['passive_acpi_control_replay'] if row['installed']}
    source_meta = query.pinned(field_link.BASE / 'verification.json', publisher.FIELD_PIN)
    pair = query.pinned(publisher.aml.RECEIPT, publisher.PAIR_PIN)
    sources = publisher.publisher_sources(work, source_meta, pair)
    field_link.pin(REVIEW, REVIEW_SHA)
    with ZipFile(REVIEW) as archive:
        board = archive.read('DSDT-1cpu-audio-split.aml')
        driver_sha = fw.digest(archive.read('MochaAud.sys.unsigned.bin'))
    require(fw.digest(board) == pair['tables']['split']['reference_dsdt_fixture_sha256'], 'Driver/table pairing')
    inputs, wrappers, dt, _ = field_link.prepare_control(work)
    inputs, objects = field_link.insert_observer(work, inputs)
    require(len(inputs) == parent['link_inputs'] and objects == parent['objects'], 'Observer inputs differ')
    tree = dt.read_bytes()

    def link(name, objects):
        symbols = fw.link(work, objects, name, wrappers)
        binary = work / (name + '.bin')
        prefix, suffix = fw.package_parts(field_link.BASE / 'firmware-prefix.bin', binary, symbols, dt, 'winpe')
        nm = fw.run([field_link.pfx + 'nm', '-n', '--defined-only', work / (name + '.elf')])
        return LinkedParts(nm, prefix, suffix, tree), nm, fw.sha(binary), prefix, suffix

    original, nm, raw_sha, p0, s0 = link('field', inputs)
    require((p0, s0) == (field_prefix, field_suffix) and raw_sha == parent['raw_sha256'] and
            fw.digest(nm.encode()) == parent['map_sha256'], 'Control link differs from field firmware')
    old_offsets, old_tables, _ = published(original, tree, madt_sha)
    require(old_tables['DSDT'] == (field_link.BASE / 'dsdt-1cpu.aml').read_bytes() and
            old_tables['SSDT'] == publisher.aml.pinned(*publisher.aml.PINS['gpu']), 'Field AML control')

    include = work / 'cpu0-publisher.inc'
    require(include.read_text() == sources['original'], 'Unexpected field publisher source')
    include.write_text(sources['split'])
    obj = work / 'speaker-acpi.o'
    flags = ('-DCONFIG_MOCHA_R7=1', '-I' + str(work), '-I' + str(field_link.owner.GUARD.parent),
             '-I' + str(work / 'src' / fw.EFI), '-Werror')
    fw.compile_object(field_link.RECIPE, field_link.identity.OWNER / 'board-publisher.c', obj, flags)
    split_inputs = inputs.copy()
    fw.replace(split_inputs, work / 'ownerless-acpi.o', obj)
    candidate, nm, split_raw_sha, prefix, suffix = link('split', split_inputs)
    require(candidate.symbols.keys() == original.symbols.keys(), 'Defined symbol set changed')
    # These three complete A32 functions return zero immediately in the field link.
    return_zero = bytes.fromhex('0000a0e31eff2fe1')
    for name in ('__wrap_blk_dwrite', '__wrap_blk_derase', 'cpu_secondary_init_r'):
        for view in (original, candidate):
            start = view.sym(name) - view.base
            require(view.head[start:start + len(return_zero)] == return_zero, 'Unexpected stub: ' + name)
    offsets, tables, stages = published(candidate, tree, madt_sha)
    require(tables['DSDT'] == board and tables['SSDT'] == old_tables['SSDT'] and
            {name for name in tables if tables[name] != old_tables[name]} == {'RSDT', 'XSDT', 'DSDT'},
            'Split AML or another published table differs')
    require({name for name in offsets if offsets[name] != old_offsets[name]} == {'SSDT'} and
            offsets['SSDT'] == old_offsets['SSDT'] + 16, 'Unexpected table relocation')
    _, _, wrong_board = published(candidate, tree, madt_sha, chip=0x3511)
    if driver_build is not None:
        verify_resources(work, driver_build, {'original': old_tables['DSDT'], 'split': tables['DSDT']}, driver_sha)
    layout = dict(format='mocha-winpe-touch-parts-v1', page_bytes=fw.PAGE, disk_offset=len(prefix),
                  disk_bytes=fw.DISK_SIZE, suffix_offset=len(prefix) + fw.DISK_SIZE, suffix_bytes=len(suffix),
                  image_bytes=len(prefix) + fw.DISK_SIZE + len(suffix), prefix_sha256=fw.digest(prefix),
                  suffix_sha256=fw.digest(suffix))
    report = dict(scope='Host cross-link and ARM firmware replay through the Windows dispatch boundary',
                  field_image_sha256=image_sha, field_raw_sha256=raw_sha, field_map_sha256=parent['map_sha256'],
                  field_prefix_sha256=fw.digest(p0), field_suffix_sha256=fw.digest(s0),
                  review_zip_sha256=REVIEW_SHA, unsigned_driver_sha256=driver_sha,
                  link_inputs=len(inputs), changed_link_input='ownerless-acpi.o', publisher_sha256=fw.sha(obj),
                  raw_sha256=split_raw_sha, map_sha256=fw.digest(nm.encode()), dtb_sha256=fw.digest(tree),
                  field_ssdt_offset=old_offsets['SSDT'], offsets=offsets, tables=publisher.describe(tables),
                  modeled_observations=stages['observations'], modeled_enabled_giccs=stages['enabled_giccs'],
                  wrong_board=wrong_board, signed_driver_return=None, windows_assigned_resources=None,
                  speaker_endpoint_state=None, physical_playback=None)
    def encoded(value):
        return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode('ascii')
    return {'firmware-prefix.bin': prefix, 'firmware-suffix.bin': suffix, 'firmware.nm': nm.encode(),
            'layout.json': encoded(layout), 'verification.json': encoded(report)}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--build', action='store_true', help='publish independent firmware parts after verification')
    mode.add_argument('--verify', action='store_true', help='rebuild and compare every published byte')
    cli.add_argument('--driver-build', type=Path, help='also replay the paired ARMNT driver from a checked private build')
    args = cli.parse_args()
    with TemporaryDirectory(prefix='mocha-speaker-link-', dir='/var/tmp') as scratch:
        files = build(Path(scratch), args.driver_build)
    if args.build and not OUT.exists():
        with TemporaryDirectory(prefix='.speaker-parts-', dir=OUT.parent) as scratch:
            staged = Path(scratch) / 'parts'
            staged.mkdir()
            for name, data in files.items():
                (staged / name).write_bytes(data)
            try:
                staged.rename(OUT)
            except OSError:
                if not OUT.is_dir():
                    raise
    require(OUT.is_dir() and not OUT.is_symlink() and {p.name for p in OUT.iterdir()} == set(files),
            'Expected the complete speaker firmware parts directory')
    for name, data in files.items():
        require(query.fw.regular(OUT / name).read_bytes() == data, 'Published part differs: ' + name)
    print('Verified field control and split firmware parts:', OUT)
    print('Split raw SHA-256', json.loads(files['verification.json'])['raw_sha256'])


if __name__ == '__main__':
    main()
