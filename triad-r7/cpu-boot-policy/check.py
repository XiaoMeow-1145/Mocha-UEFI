#!/usr/bin/python3
"""Inspect the boot store of the exact CPU field image; never edit an input."""
import argparse
import copy
import json
from pathlib import Path
import struct
import sys
import tempfile
import uuid

import pefile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT/'windows-desktop/touch-pe'))
import media
from deploy_media import hive_node, hive_value, hivex_module
from deploy_bcd import BOOTMGR

FIELD = HERE.parent/'2026-12-02-passive-pe1-run2.json'
IMAGE = ROOT/'build/windows-triad-r7/ram-passive-pe1/mocha-triad-passive-pe1.img'
PINS = {'field': '7f329c6fb92065d324a86ca82147320da1354120e37c3f12a339b5d64500b39b',
        'proof': '75d65484daabd843e0f07ba313c24c0400b0348c01cb31ef313000a190c1dfc8',
        'bcdedit': '5c69cda046e769bc0602e7a181ead56eda3522ba4395c5eba3d7dbab9897147f'}
# (15035 table RVA, record type, full name suffix). Short and full names must
# both resolve through the same record; many unrelated rows contain integers.
OS = 'BCDE_OSLOADER_TYPE_'
LIB = 'BCDE_LIBRARY_TYPE_'
BM = 'BCDE_BOOTMGR_TYPE_'
ROWS = {
    'onecpu': (0x3a90, OS, 'BOOT_PROCESSOR_ONLY'), 'numproc': (0x3aac, OS, 'NUMBER_OF_PROCESSORS'),
    'maxproc': (0x3ac8, OS, 'MAXIMUM_PROCESSORS'), 'maxgroup': (0x3ae4, OS, 'MAXIMIZE_GROUPS_CREATED'),
    'groupsize': (0x3b00, OS, 'GROUP_SIZE'), 'groupaware': (0x3b1c, OS, 'FORCE_GROUP_AWARENESS'),
    'loadoptions': (0x3080, LIB, 'LOAD_OPTIONS_STRING'), 'kernel': (0x380c, OS, 'KERNEL_PATH'),
    'hal': (0x3828, OS, 'HAL_PATH'), 'inherit': (0x2d70, LIB, 'INHERIT'),
    'displayorder': (0x3588, BM, 'DISPLAY_ORDER'), 'bootsequence': (0x35a4, BM, 'BOOT_SEQUENCE'),
    'default': (0x35dc, BM, 'DEFAULT_OBJECT'), 'detecthal': (0x37f0, OS, 'DETECT_KERNEL_AND_HAL'),
    'winpe': (0x3898, OS, 'WINPE')}
CHECK = ('onecpu', 'numproc', 'maxproc', 'maxgroup', 'groupsize', 'groupaware', 'loadoptions', 'kernel', 'hal')
need = media.require


def pinned_json(path, pin):
    data = path.read_bytes()
    need(media.digest(data) == pin, 'Wrong input: '+path.name)
    return json.loads(data)


def definitions(data):
    need(media.digest(data) == PINS['bcdedit'], 'Wrong BCDEdit')
    out = {}
    with pefile.PE(data=data) as pe:
        h = pe.OPTIONAL_HEADER
        ver = pe.VS_FIXEDFILEINFO[0]
        need((pe.FILE_HEADER.Machine, h.Magic, ver.FileVersionMS, ver.FileVersionLS) ==
             (0x1c4, 0x10b, 10 << 16, 15035 << 16), 'Not build 15035 ARMNT PE32')
        for name, (rva, prefix, suffix) in ROWS.items():
            code, full, owner, alias = struct.unpack('<4I', pe.get_data(rva, 16))
            need(owner == {OS: 0x10000003, LIB: 0, BM: 0x10000002}[prefix], 'Wrong option class: '+name)
            for ptr, expected in ((full, prefix+suffix), (alias, name)):
                s = (expected+'\0').encode('utf-16le')
                need(pe.get_data(ptr-h.ImageBase, len(s)) == s, 'Wrong option name: '+expected)
            out[name] = f'{code:08x}'
    return out


def objects(h):
    result = {}
    for obj in h.node_children(hive_node(h, 'Objects')):
        name = h.node_name(obj).lower()
        need(guid(name) == name and name not in result, 'Invalid object')
        elems = h.node_get_child(obj, 'Elements')
        need(elems, 'Missing Elements: '+name)
        items = {}
        for key in h.node_children(elems):
            code = h.node_name(key).lower()
            vals = [v for v in h.node_values(key) if h.value_key(v).lower() == 'element']
            need(len(vals) == 1 and code not in items and len(code) == 8 and int(code, 16) >= 0,
                 'Invalid BCD element: '+code)
            items[code] = h.value_value(vals[0])
        result[name] = items
    return result


def guid(s):
    canon = '{'+str(uuid.UUID(s))+'}'
    need(canon == s.lower(), 'Not a braced GUID: '+s)
    return canon


def references(elem, multi):
    typ, data = elem
    need(typ == (7 if multi else 1), 'Wrong object reference type')
    s = data.decode('utf-16le')
    end = '\0\0' if multi else '\0'
    need(s.endswith(end), 'Unterminated object reference')
    parts = s[:-len(end)].split('\0')
    need(multi or len(parts) == 1, 'Not a single reference')
    return [guid(part) for part in parts]


def inheritance(store, root, ids):
    seen, path, ordered = set(), set(), []
    def visit(name):
        need(name not in path and name in store, 'Cyclic or missing BCD parent: '+name)
        if name in seen:
            return
        seen.add(name); path.add(name); ordered.append(name)
        parent = store[name].get(ids['inherit'])
        if parent is not None:
            for guid_ in references(parent, True):
                visit(guid_)
        path.remove(name)
    visit(root)
    return ordered


def settings(store, members, ids):
    # Presence, even a false/zero value. Whether an option limits CPUs is a separate question.
    return [(name, key, typ, data.hex()) for name in members for key in CHECK
            if ids[key] in store[name] for typ, data in [store[name][ids[key]]]]


def controls(store, loader, ids):
    members = inheritance(store, loader, ids)
    parent = members[-1]
    outside = next(n for n in store if n not in members and n != BOOTMGR)
    tests = []
    for where, key, value, reachable in [(loader, 'onecpu', b'\1', True),
            (parent, 'numproc', (1).to_bytes(8,'little'), True), (parent, 'onecpu', b'\0', True),
            (outside, 'onecpu', b'\1', False), (parent, 'loadoptions', 'ONECPU\0'.encode('utf-16le'), True)]:
        tmp = copy.deepcopy(store); typ = 1 if key == 'loadoptions' else 3
        tmp[where][ids[key]] = (typ, value)
        match = [(where, key, typ, value.hex())]
        need(settings(tmp, inheritance(tmp, loader, ids), ids) == (match if reachable else []) and
             settings(tmp, tmp, ids) == match, 'Missed injected option: '+key)
        tests.append([where, key, value.hex(), reachable])
    for label, elem in [('cycle', (7, (loader+'\0\0').encode('utf-16le'))),
            ('missing', (7, ('{00000000-0000-0000-0000-000000000000}\0\0').encode('utf-16le'))),
            ('type', (1, (loader+'\0').encode('utf-16le'))), ('truncated', (7, (parent+'\0').encode('utf-16le')))]:
        tmp = copy.deepcopy(store); tmp[loader][ids['inherit']] = elem
        try:
            inheritance(tmp, loader, ids)
        except ValueError:
            tests.append(label)
        else:
            raise ValueError('Accepted invalid parent: '+label)
    return tests


def inspect():
    field = pinned_json(FIELD, PINS['field'])
    proof = pinned_json(IMAGE.with_name('verification.json'), PINS['proof'])
    need(media.sha(IMAGE) == proof['sha256'] == field['image']['sha256'], 'Wrong field image')
    with tempfile.TemporaryDirectory(prefix='mocha-field-bcd-') as d:
        tmp = Path(d); disk = tmp/'embedded.gpt'; wim = tmp/'embedded.wim'; storefile = tmp/'store'
        gpt = media.extract_disk(IMAGE, proof['firmware_layout']['disk_offset'], disk)
        need(gpt == proof['recovered_pe']['mocha-triad-r7.gpt'], 'Wrong embedded GPT')
        vol = media.volume(disk); chain = media.boot_chain(vol)
        blob = media.fat_read(vol, 'efi/microsoft/boot/bcd'); bcd = media.digest(blob)
        need(bcd == chain['files']['efi/microsoft/boot/bcd'], 'Wrong EFI store')
        storefile.write_bytes(blob); h = hivex_module().Hivex(str(storefile))
        store = objects(h); media.copy_wim(vol, wim)
        need(media.sha(wim) == proof['recovered_pe']['boot.wim'] and media.wim_index(wim)['build'] == '15035', 'Wrong boot WIM')
        ids = definitions(media.wim_file(wim, 'Windows/System32/bcdedit.exe'))
        mgr = store[BOOTMGR]; loader, = references(mgr[ids['default']], False)
        need(chain['default_loader'] == loader and references(mgr[ids['displayorder']], True) == [loader] and
             ids['bootsequence'] not in mgr, 'Unexpected default, menu or one-time boot sequence')
        need(hive_value(h, 'Objects\\'+loader+'\\Description', 'Type') == 0x10200003, 'Not an OS loader')
        positive = [key for key in ('winpe','detecthal') if store[loader].get(ids[key]) == (3, b'\1')]
        members = inheritance(store, loader, ids)
        local, anywhere = settings(store, members, ids), settings(store, store, ids)
        need(len(members) == 6 and len(store) == 8 and positive == ['winpe','detecthal'], 'Wrong object controls')
        need(not local and not anywhere, 'CPU, loader text, or image override present')
        synthetic = controls(store, loader, ids)
    return {'image_sha256': proof['sha256'], 'gpt_sha256': gpt, 'boot_wim_sha256': proof['recovered_pe']['boot.wim'],
            'efi_store_sha256': bcd, 'bcdedit_sha256': PINS['bcdedit'], 'from_15035_option_table': ids,
            'default': loader, 'stored_objects': len(store), 'loader_and_inherited_objects': members,
            'loader_true_controls': positive, 'queried': list(CHECK), 'hits_in_loader_graph': local,
            'hits_anywhere_in_store': anywhere, 'in_memory_controls': synthetic,
            'prior_field_record_only': field['cpu'], 'tested_on_device': False}


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--verify', action='store_true', help='Compare a fresh readback against the saved receipt')
    args = cli.parse_args()
    out = inspect()
    if args.verify:
        need(out == json.loads((HERE/'receipt.json').read_text()), 'Receipt differs')
        print('PE1 field boot store matched; 6 reachable and 8 total objects, 9 in-memory controls passed.')
    else:
        print(json.dumps(out, sort_keys=True, indent=2))
