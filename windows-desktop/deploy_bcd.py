"""Bind a copy of the installed Microsoft BCD-Template to this disk's GPT IDs."""
from pathlib import Path
import shutil
import struct
import uuid

from deploy_media import hive_node, hive_value, hivex_module

BOOTMGR = '{9dea862c-5cdd-4e70-acc1-f32b344d4795}'
BOOT_PATH = r'\EFI\Microsoft\Boot\bootmgfw.efi'
LOADER_PATH = r'\Windows\System32\winload.efi'


def partition_device(disk_id, partition_id):
    # OS BCD device element = optional object ID + device descriptor. A GPT
    # partition descriptor stores its partition ID first, then the parent disk ID.
    return (bytes(16) + struct.pack('<4I', 6, 0, 0x48, 0) + partition_id.bytes_le
            + bytes(8) + disk_id.bytes_le + bytes(16))


def string_data(value):
    return (value + '\0').encode('utf-16le')


def value(hive, obj, element):
    return hive_value(hive, rf'Objects\{obj}\Elements\{element}', 'Element')


def put(hive, obj, code, data_type, data):
    elements = hive_node(hive, rf'Objects\{obj}\Elements')
    key = hive.node_get_child(elements, code) or hive.node_add_child(elements, code)
    hive.node_set_value(key, {'key': 'Element', 't': data_type, 'value': data})


def create_bootstrap(template, dest, ids, locale, description='Windows RT'):
    # Keep default global/platform settings supplied by the same OS. A new
    # concrete boot application avoids selecting the RAM disk/OEM recovery or
    # leaving template-only (40000000 family) elements on the active loader.
    shutil.copyfile(template, dest)
    hive = hivex_module().Hivex(str(dest), write=True)
    objects = hive_node(hive, 'Objects')
    if not objects or not hive_node(hive, rf'Objects\{BOOTMGR}\Elements'):
        raise ValueError('The WIM does not contain a Microsoft boot manager BCD template')
    loader = '{' + str(uuid.uuid5(ids['disk'], 'installed RT EFI loader')) + '}'
    node = hive.node_add_child(objects, loader)
    desc = hive.node_add_child(node, 'Description')
    hive.node_set_value(desc, {'key': 'Type', 't': 4, 'value': struct.pack('<I', 0x10200003)})
    hive.node_add_child(node, 'Elements')

    # If present, carry inherit/locale/NX or boot menu policy from the EFI
    # installed-OS template (winload.efi, no template boot.wim parameter).
    for candidate in hive.node_children(objects):
        name = hive.node_name(candidate)
        path = value(hive, name, '42000002')
        if isinstance(path, str) and path.lower().endswith('winload.efi') and not value(hive, name, '42000003'):
            for code in ('14000006', '17000077', '25000020', '250000C2'):
                key = hive_node(hive, rf'Objects\{name}\Elements\{code}')
                if key:
                    put(hive, loader, code, *hive.value_value(hive.node_get_value(key, 'Element')))
            break
    for obj, partition in ((BOOTMGR, ids['esp']), (loader, ids['windows'])):
        put(hive, obj, '11000001', 3, partition_device(ids['disk'], partition))
        put(hive, obj, '12000005', 1, string_data(locale or 'en-US'))
    put(hive, BOOTMGR, '12000002', 1, string_data(BOOT_PATH))
    put(hive, BOOTMGR, '23000003', 1, string_data(loader))
    put(hive, BOOTMGR, '24000001', 7, string_data(loader + '\0'))
    put(hive, loader, '21000001', 3, partition_device(ids['disk'], ids['windows']))
    put(hive, loader, '12000002', 1, string_data(LOADER_PATH))
    put(hive, loader, '12000004', 1, string_data(description))
    put(hive, loader, '22000002', 1, string_data(r'\Windows'))
    hive.commit(None)
    return check_store(dest, ids)


def check_store(path, ids):
    hive = hivex_module().Hivex(str(path))
    loader = value(hive, BOOTMGR, '23000003')
    if not isinstance(loader, str):
        raise ValueError('BCD has no default boot application')
    try:
        uuid.UUID(loader)
    except ValueError as err:
        raise ValueError(f'Invalid default boot application ID {loader}') from err
    kind = hive_value(hive, rf'Objects\{loader}\Description', 'Type')
    if kind != 0x10200003 or any(value(hive, loader, '26000022') or b''):
        raise ValueError('Default BCD entry must be an installed Windows loader with WinPE mode off')
    for obj, code, expected in ((BOOTMGR, '12000002', BOOT_PATH), (loader, '12000002', LOADER_PATH),
                                (loader, '22000002', r'\Windows')):
        actual = value(hive, obj, code)
        if not isinstance(actual, str) or actual.casefold() != expected.casefold():
            raise ValueError(f'Unexpected BCD element {obj}/{code} = {actual!r}')
    for obj, code, partition in ((BOOTMGR, '11000001', 'esp'), (loader, '11000001', 'windows'),
                                 (loader, '21000001', 'windows')):
        if value(hive, obj, code) != partition_device(ids['disk'], ids[partition]):
            raise ValueError(f'BCD {obj}/{code} is not bound to this GPT {partition} partition')
    return {'bootmgr': BOOT_PATH, 'default': loader, 'loader': LOADER_PATH,
            'osdevice': str(ids['windows']), 'esp': str(ids['esp']), 'disk': str(ids['disk'])}
