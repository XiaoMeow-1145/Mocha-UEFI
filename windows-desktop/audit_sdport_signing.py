"""Inventory the archived 15035 WIM and BCD without mounting or booting a disk."""
import hashlib
import json
from pathlib import Path
import re
import struct
import tempfile

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
import pefile

from deploy_bcd import BOOTMGR, value as bcd_value
from deploy_media import hashes, hive_node, hivex_module, run


ROOT = Path(__file__).resolve().parents[1]
WIM = ROOT / '.deps/windows-media/15035-arm32/sources/install.wim'
CARD = ROOT / 'build/win15035-qemu/card-62534975488/card.raw'
INF2CAT = ROOT / '.deps/wdk-rs5-catalog/x86/Inf2Cat.exe'
POLICY_CODES = {
    '12000030': 'Library.LoadOptionsString',
    '16000048': 'Library.DisableIntegrityChecks',
    '16000049': 'Library.AllowPrereleaseSignatures',
    '1600007e': 'Library.AllowFlightSignatures',
    '26000027': 'OSLoader.AllowPrereleaseSignatures',
}


def wim_inventory(temp):
    listing = run('wimlib-imagex', 'dir', WIM, '1').stdout.decode().splitlines()
    drivers = [p for p in listing if p.lower().endswith('.sys')]
    infs = [p for p in listing if p.lower().startswith('/windows/system32/driverstore/filerepository/')
            and p.lower().endswith('.inf')]
    paths = temp / 'wim-paths.txt'
    paths.write_text('\n'.join(drivers + infs) + '\n', encoding='utf-8')
    run('wimlib-imagex', 'extract', WIM, '1', '@' + str(paths), '--no-acls',
        '--preserve-dir-structure', '--dest-dir=' + str(temp))

    seen = set()
    machines = {}
    port_consumers = []
    for name in drivers:
        path = temp / name.lstrip('/')
        content = path.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        with pefile.PE(data=content, fast_load=True) as pe:
            machine = f'0x{pe.FILE_HEADER.Machine:04x}'
            machines[machine] = machines.get(machine, 0) + 1
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                                                  pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
            for table in ('DIRECTORY_ENTRY_IMPORT', 'DIRECTORY_ENTRY_DELAY_IMPORT'):
                for module in getattr(pe, table, []):
                    if module.dll.lower() == b'sdport.sys' or any(
                            symbol.name == b'SdPortInitialize' for symbol in module.imports):
                        port_consumers.append({'path': name, 'table': table, 'module': module.dll.decode()})

    sdhost_infs = []
    board_id = re.compile(r'(?:ACPI\\|\*)(?:PNP0D40|NVDA(?:01|02)12|MOCH0003)\b', re.I)
    host_class = re.compile(r'class\s*=\s*SDHost|classguid\s*=\s*\{a0a588a4-c46f-4b37-b7ea-c82fe89870c6\}', re.I)
    for name in infs:
        data = (temp / name.lstrip('/')).read_bytes()
        encoding = 'utf-16' if data.startswith((b'\xff\xfe', b'\xfe\xff')) else 'cp1252'
        text = data.decode(encoding, errors='replace')
        lines = [line.partition(';')[0].strip() for line in text.splitlines()]
        models = [line for line in lines if any(board_id.search(field) for field in
                  line.partition('=')[2].split(',')[1:])]
        if models or any(host_class.fullmatch(line) or 'sdport.sys' in line.lower() for line in lines):
            sdhost_infs.append({'inf': name, 'sha256': hashlib.sha256(data).hexdigest(), 'models': models})
    return {'sha256': hashes(WIM)['sha256'], 'index': 1, 'sys_paths': len(drivers),
            'unique_sys_sha256': len(seen), 'pe_machines': machines, 'sdport_importers': port_consumers,
            'driverstore_inf_paths': len(infs), 'sdhost_or_board_infs': sdhost_infs}


def boot_policy(temp):
    with CARD.open('rb') as image:
        image.seek(512)
        gpt = image.read(512)
        if gpt[:8] != b'EFI PART':
            raise ValueError('Expected GPT in the archived regular-file disk image')
        image.seek(struct.unpack_from('<Q', gpt, 72)[0] * 512)
        first = image.read(128)
        esp_offset = struct.unpack_from('<Q', first, 32)[0] * 512
    bcd = temp / 'BCD'
    run('mcopy', '-i', f'{CARD}@@{esp_offset}', '::/EFI/Microsoft/Boot/BCD', bcd)
    hive = hivex_module().Hivex(str(bcd))
    objects = [hive.node_name(n) for n in hive.node_children(hive_node(hive, 'Objects'))]
    default = bcd_value(hive, BOOTMGR, '23000003')
    present = []
    for oid in objects:
        for code, label in POLICY_CODES.items():
            raw = bcd_value(hive, oid, code)
            if raw is not None:
                present.append({'object': oid, 'element': code, 'name': label,
                                'value': raw.hex() if isinstance(raw, bytes) else raw})
    return {'sha256': hashes(bcd)['sha256'], 'esp_offset': esp_offset, 'objects_checked': len(objects),
            'default': default, 'path': bcd_value(hive, default, '12000002'),
            'policy_elements_checked': POLICY_CODES, 'policy_elements_present': present}


def firmware_evidence():
    directory = ROOT / 'build/mocha15035-storage'
    images = (
        ('mocha15035-sd-windows-ramboot.img', 0x681f4,
         'ecc9dc4c8ef6af751612bf0568542bde62b19e2fe4b9447a96460b76aaca9f09'),
        ('slot-write/mocha15035-sd-slot-write-ramboot.img', 0x685c0,
         '476682f3d51286b4d4c5433df931fabb408f232e1cabae3d706b71841617e8cf'),
    )
    # Each pinned image wraps ARM U-Boot at file offset 2048, linked at 0x80a00000.
    file_to_arm = 0x80a00000 - 2048
    decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    results = []
    for name, offset, expected in images:
        data = (directory / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f'Firmware changed, re-locate the linked state routine in {name}')
        start = file_to_arm + offset
        instructions = [f'{i.address - start:#04x} {i.mnemonic} {i.op_str}'
                        for i in decoder.disasm(data[offset:offset + 0x74], start)]
        names = []
        for relative in (0x40, 0x6c):
            # The two LDR r0,[pc,+imm12] instructions load the UTF-16 variable names.
            location = offset + relative
            instruction = struct.unpack_from('<I', data, location)[0]
            if instruction >> 12 != 0xe59f0:
                raise ValueError(f'Unexpected variable name load at {name}+{location:#x}')
            literal = location + 8 + (instruction & 0xfff)
            pointer = struct.unpack_from('<I', data, literal)[0] - file_to_arm
            names.append(data[pointer:pointer + 40].decode('utf-16le').split(chr(0), 1)[0])
        results.append({'image': name, 'sha256': expected, 'routine_file_offset': hex(offset),
                        'variable_names_in_call_order': names, 'initialization_instructions': instructions})
    return results


def main():
    if not CARD.is_file() or not WIM.is_file():
        raise FileNotFoundError('Expected the archived regular-file project inputs')
    with tempfile.TemporaryDirectory(prefix='mocha-sdport-audit-') as work:
        temp = Path(work)
        report = {'wim': wim_inventory(temp), 'bcd': boot_policy(temp), 'firmware': firmware_evidence()}
    data = INF2CAT.read_bytes()
    tokens = ('10_ARM', '10_RS2_ARM', '10_RS2_X86', '10_RS2_X64', '6_3_ARM', '10_RS3_ARM64')
    identifiers = {m.group().decode('ascii') for m in re.finditer(rb'[A-Za-z0-9_]{4,}', data)}
    identifiers.update(m.group().decode('utf-16le') for m in re.finditer(rb'(?:[A-Za-z0-9_]\x00){4,}', data))
    report['inf2cat'] = {'sha256': hashlib.sha256(data).hexdigest(),
                         'identifier_strings_present': {token: token in identifiers for token in tokens}}
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
