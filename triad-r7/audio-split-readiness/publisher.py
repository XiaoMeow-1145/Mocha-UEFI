#!/usr/bin/python3 -B
"""Compile the passive field table writer with the split speaker declaration and walk its output."""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
sys.path.insert(0, str(TRIAD / 'passive-board'))
import table_checks
sys.path.insert(0, str(TRIAD / 'audio-car-split'))
import table_pair as aml

FIELD = aml.FIELD
PAIR_PIN = 'cf32d81da97602397b9d489e96f550da9ede4b5dc92510c99488a266152716b4'
FIELD_PIN = '75a6526f40bf1ed444d1970897a2fd18807cd2131fc7430fa00392395e4da0fa'
PHOTO_REPORT_PIN = '2d90cc10f1faad6beaa8045fb919480d0e1a68ab882df0167a5d024c627bd8b5'
READINESS_PIN = '43ebdbc0d100799ba0306b64aa2d8ce03785e3151bc36bf4f97f0c5cdb29cfff'
RECEIPT = HERE / 'publisher.json'
BASE = 0x84000000  # Translation used by the field native table fixture.
PAGE = 4096
ROOT_MEMBERS = ('FACP', 'APIC', 'GTDT', 'SSDT')

# The included translation unit contains the same firmware structs, checksum, header and fill
# functions checked by the archived native replay. Return raw memory for an independent reader.
CAPTURE = '''
#define main original_table_fixture
#include "native-passive-fill.c"
#undef main
int main(int argc, char **argv) {
    static union { struct winacpi_tables tables; u8 bytes[EFI_PAGE_SIZE]; } arena[2]
        __aligned(EFI_PAGE_SIZE);
    _Static_assert(sizeof(arena[0]) == EFI_PAGE_SIZE, "one-page publisher allocation");
    if (argc != 2 || (strcmp(argv[1], "0") && strcmp(argv[1], "1"))) return 1;
    unsigned slot = argv[1][0] - '0';
    struct winacpi_resources r = { .gicd = 0x50041000, .gicc = 0x50042000,
        .mpidr = 0, .pmu_gsiv = 176, .timer_gsiv = {29,30,27,26}, .timer_flags = {2,2,2,2} };
    memset(arena, 0xa5, sizeof(arena));
    memset(&arena[slot], 0, EFI_PAGE_SIZE);
    origin = (uintptr_t)arena;
    winacpi_fill(&arena[slot].tables, &r, 0x80800000);
    for (size_t i = 0; i < EFI_PAGE_SIZE; ++i)
        if (arena[1-slot].bytes[i] != 0xa5) return 2;
    return fwrite(arena[slot].bytes, 1, EFI_PAGE_SIZE, stdout) != EFI_PAGE_SIZE;
}
'''


def publisher_sources(work, field, pair):
    """Use the compiled speaker SSDT body as input. Firmware computes the DSDT header."""
    source = aml.pinned(FIELD / 'passive-acpi.c', field['generated_c_sha256']).decode('utf-8')
    field_table = aml.pinned(*aml.PINS['dsdt'])
    field_body = aml.body(field_table, b'DSDT')
    asl = aml.pinned(*aml.PINS['asl'])
    compiler, pin = aml.PINS['iasl']
    aml.pinned(compiler, pin)
    aml.need(asl.count(aml.OLD) == 1, 'Expected one field CAR declaration')
    split_asl = asl.replace(aml.OLD, aml.LOW + b'\n' + aml.HIGH)
    bodies = {}
    for name, variant in [('original', asl), ('split', split_asl)]:
        table = aml.compile_audio(work, name + '-audio', variant, compiler)
        row = pair['tables'][name]
        aml.need(aml.digest(variant) == row['asl_sha256'] and aml.digest(table) == row['audio_ssdt_sha256'],
                 'Speaker ASL or compiled SSDT differs for ' + name)
        bodies[name] = aml.body(table, b'SSDT')
    original = bodies['original']
    aml.need(field_body.endswith(original) and field_body.count(original) == 1, 'Cannot identify field speaker suffix')
    prefix = field_body[:-len(original)]
    aml.need(len(prefix) == pair['unchanged_dsdt_body_prefix_bytes'], 'Field namespace prefix length differs')

    def array(body):
        return 'static const u8 cpu_aml[] = {\n' + ','.join(map(hex, body)) + '\n};'

    old = array(field_body)
    aml.need(source.count(old) == 1, 'Field C does not contain exactly one matching DSDT literal')
    return {'original': source, 'split': source.replace(old, array(prefix + bodies['split']))}


def walk_page(page, base):
    """Start at the RSDP and follow only pointers in the captured allocation."""
    aml.need(len(page) == PAGE and page[:8] == b'RSD PTR ' and page[15] == 2 and
             struct.unpack_from('<I', page, 20)[0] == 36 and not (sum(page[:20]) & 255) and
             not (sum(page[:36]) & 255), 'RSDP header or checksum')
    offsets, tables = {'RSDP': 0}, {'RSDP': page[:36]}

    def read_table(name, address):
        offset = address - base
        aml.need(0 <= offset <= PAGE - 36 and offset % 16 == 0, name + ' address outside aligned allocation')
        aml.need(page[offset:offset + 4] == name.encode('ascii'), f'{name} signature at offset {offset:#x}')
        size, = struct.unpack_from('<I', page, offset + 4)
        aml.need(36 <= size <= PAGE - offset, name + ' table bounds')
        table = page[offset:offset + size]
        aml.body(table, name.encode('ascii'))
        offsets[name], tables[name] = offset, table
        return table

    rsdt = read_table('RSDT', struct.unpack_from('<I', page, 16)[0])
    xsdt = read_table('XSDT', struct.unpack_from('<Q', page, 24)[0])
    aml.need(len(rsdt) == 52 and len(xsdt) == 68, 'Root entry count')
    members = struct.unpack_from('<4I', rsdt, 36)
    aml.need(members == struct.unpack_from('<4Q', xsdt, 36), 'RSDT/XSDT member mismatch')
    for name, address in zip(ROOT_MEMBERS, members):
        read_table(name, address)
    fadt = tables['FACP']
    aml.need(len(fadt) == 268, 'FADT length')
    dsdt, = struct.unpack_from('<I', fadt, 40)
    aml.need(dsdt == struct.unpack_from('<Q', fadt, 140)[0], 'FADT DSDT/X_DSDT pointer mismatch')
    read_table('DSDT', dsdt)
    end = 0
    for name, offset in sorted(offsets.items(), key=lambda item: item[1]):
        aml.need(offset >= end and not any(page[end:offset]), 'Table overlap or nonzero allocation padding')
        end = offset + len(tables[name])
    aml.need(not any(page[end:]), 'Unexpected trailing data in table page')
    return offsets, tables


def describe(tables):
    return {name: {'bytes': len(data), 'sha256': aml.digest(data)} for name, data in tables.items()}


def wrong_pointers(page, base, offsets, previous_gpu):
    """Repair table checksums after each pointer edit so the reader must detect the bad target."""
    def change(data, table, position, form, address):
        start = offsets[table]
        size, = struct.unpack_from('<I', data, start + 4)
        struct.pack_into(form, data, start + position, address)
        data[start + 9] = 0
        data[start + 9] = -sum(data[start:start + size]) & 255

    old_gpu = bytearray(page)
    change(old_gpu, 'RSDT', 36 + 3 * 4, '<I', base + previous_gpu)
    change(old_gpu, 'XSDT', 36 + 3 * 8, '<Q', base + previous_gpu)
    wrong_dsdt = bytearray(page)
    change(wrong_dsdt, 'FACP', 140, '<Q', base + offsets['SSDT'])
    reasons = {}
    for name, bad, reason in [('stale_gpu_in_both_roots', old_gpu, f'SSDT signature at offset {previous_gpu:#x}'),
                              ('divergent_fadt_dsdt', wrong_dsdt, 'FADT DSDT/X_DSDT pointer mismatch')]:
        try:
            walk_page(bad, base)
        except ValueError as exc:
            aml.need(str(exc) == reason, f'Unexpected {name} rejection: {exc}')
            reasons[name] = str(exc)
        else:
            raise ValueError('Accepted invalid pointer: ' + name)
    return reasons


def native_check(work, field, pair):
    sources = publisher_sources(work, field, pair)
    gpu = aml.pinned(*aml.PINS['gpu'])
    rows, captured = {}, {}
    for name, source in sources.items():
        case = work / name
        case.mkdir()
        direct = table_checks.native_tables(case, source)
        if name == 'original':
            aml.need(describe(direct) == field['tables']['checksummed'], 'Field writer did not reproduce all seven SDTs')
        spec = pair['tables'][name]
        dsdt = direct['DSDT']
        aml.need((len(dsdt), aml.digest(dsdt)) == (spec['reference_dsdt_fixture_bytes'], spec['reference_dsdt_fixture_sha256'])
                 and direct['SSDT'] == gpu, 'Compiled DSDT or GPU SSDT identity')
        capture = table_checks.host.native(case, 'capture-page', CAPTURE)
        pages = []
        for slot in (0, 1):
            base = BASE + slot * PAGE
            page = subprocess.check_output([capture, str(slot)], timeout=5)
            offsets, tables = walk_page(page, base)
            if slot == 0:
                aml.need(all(tables[k] == v for k, v in direct.items()), 'RSDP walk differs from direct table emission')
            else:
                aml.need(offsets == pages[0]['offsets'] and all(tables[k] == direct[k] for k in ('DSDT','SSDT','APIC','GTDT')),
                         'Relocated allocation layout or address-independent tables differ')
            pages.append({'base': hex(base), 'page_sha256': aml.digest(page), 'offsets': offsets, 'tables': describe(tables)})
            captured[name, slot] = page, offsets, tables
        rows[name] = {'publisher_source_sha256': aml.digest(source.encode()), 'pages': pages}

    controls = []
    for slot in (0, 1):
        _, old, original = captured['original', slot]
        page, new, split = captured['split', slot]
        aml.need([k for k in old if old[k] != new[k]] == ['SSDT'] and new['SSDT'] - old['SSDT'] == 16,
                 'Unexpected target offset changes')
        changed = sorted(k for k in original if original[k] != split[k])
        aml.need(changed == ['DSDT', 'RSDT', 'XSDT'], 'Unexpected ACPI table byte changes')
        controls.append(wrong_pointers(page, BASE + slot * PAGE, new, old['SSDT']))
    return rows, controls, sources, {name: captured[name, 0][2]['DSDT'] for name in sources}


def photographed_image(field, original_dsdt, gpu):
    report = json.loads(aml.pinned(TRIAD / '2026-12-04-passive-audio-host-path.json', PHOTO_REPORT_PIN))
    image = (TRIAD / report['image']['path']).resolve(strict=True)
    layout, linked = field['layout'], field['linked']
    with image.open('rb') as stream:
        digest = file_digest(stream, 'sha256').hexdigest()
        aml.need(image.stat().st_size == layout['image_bytes'] and digest == report['image']['host_sha256'],
                 'Image differs from the photographed menu release reference')
        stream.seek(0)
        prefix = stream.read(layout['disk_offset'])
    aml.need(aml.digest(prefix) == layout['prefix_sha256'], 'Field control firmware prefix mismatch')
    for name, expected in [('aml_body', original_dsdt[36:]), ('gpu_ssdt', gpu)]:
        entry = linked[name]
        start, length = entry['image_offset'], entry['bytes']
        aml.need(length == len(expected) and prefix[start:start + length] == expected, 'Field linked ' + name)
    start = linked['installer_exterior_offset']
    installer = prefix[start:start + linked['installer_bytes']]
    aml.need(len(installer) == linked['installer_bytes'] and aml.digest(installer) == linked['installer_sha256'],
             'Field linked ACPI publisher mismatch')
    return {'report_sha256': PHOTO_REPORT_PIN, 'image': str(image.relative_to(aml.ROOT)), 'image_sha256': digest,
            'firmware_prefix_sha256': aml.digest(prefix), 'installer_sha256': aml.digest(installer),
            'installer_offset': start, 'installer_bytes': len(installer), 'dsdt_body_offset': linked['aml_body']['image_offset'],
            'gpu_ssdt_offset': linked['gpu_ssdt']['image_offset']}


def measure():
    from publisher_object import check_object

    field = json.loads(aml.pinned(FIELD / 'verification.json', FIELD_PIN))
    pair = json.loads(aml.pinned(aml.RECEIPT, PAIR_PIN))
    readiness = json.loads(aml.pinned(HERE / 'receipt.json', READINESS_PIN))['summary']
    aml.pinned(Path(table_checks.__file__), field['wrapper_sha256']['table_checks.py'])
    aml.pinned(Path(table_checks.host.__file__), field['input_sha256']['triad-r7/board/host_gates.py'])
    aml.pinned(Path(aml.__file__), pair['verifier_sha256'])
    with TemporaryDirectory(prefix='mocha-split-publisher-') as directory:
        work = Path(directory)
        rows, controls, sources, dsdts = native_check(work, field, pair)
        aml.need(aml.digest(dsdts['split']) == readiness['split_dsdt_sha256'], 'Different driver/board reference')
        gpu = aml.pinned(*aml.PINS['gpu'])
        field_image = photographed_image(field, dsdts['original'], gpu)
        for name, source in sources.items():
            dsdt = dsdts[name]
            obj = check_object(work / (name + '-object'), source, dsdt, gpu)
            header = obj['dsdt_header']
            offsets = rows[name]['pages'][0]['offsets']
            aml.need((header['destination_offset'], header['length'], header['revision']) ==
                     (offsets['DSDT'], len(dsdt), dsdt[8]), 'ARM header arguments differ from the FADT target')
            for symbol, offset, blob in [('cpu_aml', offsets['DSDT'] + 36, dsdt[36:]), ('gpu_ssdt', offsets['SSDT'], gpu)]:
                copy = obj['copies'][symbol]
                aml.need((copy['destination_offset'], copy['length'], copy['sha256']) ==
                         (offset, len(blob), aml.digest(blob)), 'ARM copy differs from the published bytes: ' + symbol)
            aml.need(obj['gpu_rsdt_entry_offset'] == offsets['RSDT'] + 36 + 3 * 4 and
                     obj['matches_field_link_input'] == (name == 'original'), 'ARM GPU root slot or field object identity')
            rows[name]['arm_object'] = obj
    checks = {p.name: aml.digest(p.read_bytes()) for p in (Path(__file__), HERE / 'publisher_object.py')}
    return {'schema': 'mocha-split-speaker-publisher/1', 'check_sha256': checks, 'field_receipt_sha256': FIELD_PIN,
            'pair_receipt_sha256': PAIR_PIN, 'readiness_receipt_sha256': READINESS_PIN,
            'paired_driver_sha256': readiness['split_sys_sha256'], 'photographed_release_control': field_image,
            'writers': rows, 'pointer_controls': controls,
            'efi_configuration_table_published_on_tablet': None, 'windows_assigned_split_resources': None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--record', action='store_true')
    action.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = measure()
    data = (json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n').encode('ascii')
    if args.record:
        with RECEIPT.open('xb') as stream:
            stream.write(data)
    else:
        aml.need(RECEIPT.read_bytes() == data, 'Publisher result differs from captured reference')
    for name, row in result['writers'].items():
        page = row['pages'][0]
        print(f"{name}: DSDT={page['tables']['DSDT']['bytes']} GPU SSDT offset={page['offsets']['SSDT']:#x}")
    print('sha256', aml.digest(data))


if __name__ == '__main__':
    main()
