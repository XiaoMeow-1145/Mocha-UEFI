#!/usr/bin/python3
"""Classify the MP GUID in the exact field firmware. No ARM code is executed."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from replay import GOP, MP, IMAGE, OUT, Packed, need, regular

HERE = Path(__file__).resolve().parent
BOOT = 'a907a29fffe73e8282d6455de30af1d3d90e5b0e5b3f3b2c70e33ae21df4cc5d'
HISTORY = '2f42a3b46052c879bb339924cc7be00bedc551ba0c1be95588e9c117ecf73706'
BUILD = '1a2a5d7446fe4d1de32e1e530bead21f2c9aea424b11f1af91e6a1ee68e993ff'


def pinned(path, digest):
    raw = regular(path).read_bytes()
    need(hashlib.sha256(raw).hexdigest() == digest, 'Receipt changed: ' + path.name)
    return json.loads(raw)


def classify():
    boot = pinned(HERE.parent / '2026-12-05-passive-cpu-mp-channel-boot.json', BOOT)
    screen = pinned(HERE.parent / '2026-12-05-passive-cpu-mp-channel-history.json', HISTORY)
    meta = pinned(OUT / 'verification.json', BUILD)
    p = Packed(OUT / IMAGE, OUT / 'firmware.nm')
    need(boot['host_image']['sha256'] == screen['same_session']['host_image_sha256'] == meta['sha256'] == p.digest
         and screen['same_session']['boot_receipt_sha256'] == BOOT and boot['host_image']['media_audit_sha256'] == BUILD
         and meta['map_sha256'] == p.map_hash and boot['action']['exit_code'] == 0, 'Unmatched transfer/build/map')
    field = screen['other_hardware_on_this_screen']
    need(all(field[k] is None for k in ('pre_Windows_GOP', 'pre_Windows_MP', 'windows_per_core_scheduling')),
         'Review updated physical observation before interpreting this report')

    def raw(a, n):
        need(p.base <= a <= p.lo - n, 'Read outside firmware prefix: ' + hex(a))
        return p.head[a-p.base:a-p.base+n]

    def w(a):
        return struct.unpack('<I', raw(a, 4))[0]

    def words(a, *expected):
        need(tuple(w(a+4*i) for i in range(len(expected))) == expected, 'Unexpected A32 at ' + hex(a))

    def lit(a):
        ins = w(a)
        need(ins >> 16 == 0xe59f, 'Expected positive A32 PC-relative LDR at ' + hex(a))
        return w(a + 8 + (ins & 0xfff))

    def bl(a, target):
        ins = w(a)
        off = (ins & 0x7fffff) - (ins & 0x800000)
        need(ins >> 24 == 0xeb and a+8+off*4 == p.sym(target), 'Wrong BL to ' + target)

    def hits(needle):
        result = []
        for va, data in ((p.base, p.head), (p.hi, p.tail)):
            i = data.find(needle)
            while i >= 0:
                result.append(va+i)
                i = data.find(needle, i+1)
        return result

    gop, mp = hits(GOP), hits(MP)
    data = lit(0x80a83098)
    need(gop == [0x80a85f30, data, p.sym('efi_gop_guid')] and mp == [data+16], 'GUID count or location')
    # Copy adjacent GUIDs to two distinct locals; each is an input to LocateProtocol.
    words(0x80a8309c, 0xe28de050, 0xe89c000f, 0xe28d5060, 0xe28cc010)
    words(0x80a830b4, 0xe88e000f, 0xe89c000f, 0xe885000f)
    for arg, move, name, slot, site in [(0x80a830c8, 0xe1a0200e, b'GOP', 0x80a830d0, 0x80a830d8),
                                        (0x80a83108, 0xe1a02005, b'MP', 0x80a83110, 0x80a83118)]:
        words(arg, move)
        need(raw(lit(arg+4), len(name)+1) == name + bytes(1), 'Protocol label does not match')
        words(slot, 0xe59410ac)
        bl(site, 'locate')
    words(0x80a82f28, 0xe1a0a001, 0xe1a00002, 0xe1a01006, 0xe1a02005)
    words(0x80a82f44, 0xe12fff3a)
    need(w(p.sym('efi_boot_services')+0xac) == p.sym('efi_locate_protocol'), 'Wrong LocateProtocol slot')
    # The ordinary GOP registration is the positive control for an installation.
    need(lit(0x80a6d40c) == p.sym('efi_gop_guid'), 'Wrong installed GOP GUID')
    words(0x80a6d410, 0xe2842018)
    bl(0x80a6d414, 'efi_add_protocol')
    bl(0x80a6bdd4, 'efi_gop_register')
    words(0x80a83164, 0xe59d603c)  # r6 = returned interface, not a new protocol object.
    slots = [('GetNumberOfProcessors', 0, 0x80a83194, 0x80a831a4),
             ('GetProcessorInfo', 4, 0x80a832e4, 0x80a832f0), ('WhoAmI', 24, 0x80a83244, 0x80a83378)]
    for _, offset, load, site in slots:
        words(load, 0xe5963000 | offset)
        words(site, 0xe12fff33)
    words(0x80a83248, 0xe3530000, 0x1a000047)
    need([a for a in range(p.sym('mocha_mp_inventory'), 0x80a83688, 4) if w(a)&0x0ffffff0 == 0x012fff30]
         == sorted(row[3] for row in slots), 'Extra indirect BLX before the query literal pool')
    bl(0x80a24174, 'cpu_secondary_init_r')
    words(p.sym('cpu_secondary_init_r'), 0xe3a00000, 0xe12fff1e)
    # Local Boot Services are published by this firmware, then cleared on successful EBS.
    init = p.sym('efi_initialize_system_table')
    need(lit(init+4) == p.sym('systab')+0x44 and lit(init+0x2c) == p.sym('efi_boot_services'), 'Local table literals')
    words(init+0x24, 0xe2440044)
    words(init+0x4c, 0xe580403c)
    need(lit(0x80a5ea18) == p.sym('systab'), 'EBS SystemTable literal')
    words(0x80a5eb18, 0xe3a04000)
    words(0x80a5eb3c, 0xe585403c)
    return {
        'scope': 'Static instructions in the host image acknowledged at 23:22, not a live protocol result.',
        'image_sha256': p.digest, 'map_sha256': p.map_hash, 'transfer_receipt_sha256': BOOT,
        'build_receipt_sha256': BUILD, 'field_history_sha256': HISTORY,
        'scanned_file_spans': [[2048, p.disk_offset], [p.hi-p.base+2048, p.end-p.base+2048]],
        'GOP_guid_link_VAs': list(map(hex, gop)), 'MP_guid_link_VAs': list(map(hex, mp)),
        'GOP_registration_call': '0x80a6d414', 'GOP_query_call': '0x80a830d8', 'MP_query_call': '0x80a83118',
        'observer_MP_calls': {name: {'table_offset': off, 'load_va': hex(load), 'call_va': hex(site)}
                              for name, off, load, site in slots},
        'secondary_hook': {'call_va': '0x80a24174', 'target_va': hex(p.sym('cpu_secondary_init_r')), 'returns_zero_only': True},
        'local_boot_services_store_va': hex(init+0x4c), 'successful_EBS_clear_va': '0x80a5eb3c',
        'physical_GOP': field['pre_Windows_GOP'], 'physical_MP': field['pre_Windows_MP'],
        'physical_scheduling_on_this_screen': field['windows_per_core_scheduling'],
        'limits': 'The MP constant is a lookup key. It neither installs a provider nor proves the live lookup failed. Clearing U-Boot Boot Services does not identify or remove an external monitor.'}


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--verify', action='store_true', help='compare the fresh report with the saved one')
    args = cli.parse_args()
    report = classify()
    if args.verify:
        need(report == json.loads((HERE / 'observer-role.json').read_bytes()), 'Saved report differs')
        print('PASS: transferred image, lookup vs registration, three MP methods, no-op hook and EBS clear')
    else:
        print(json.dumps(report, indent=2))
