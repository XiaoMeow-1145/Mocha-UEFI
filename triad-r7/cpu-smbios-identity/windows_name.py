#!/usr/bin/python3
"""Read only the observed PE1 image, its matching WIM, and CPU inventory code."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import uuid

import capstone
import pefile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = ROOT / 'build/windows-triad-r7'
sys.path.insert(0, str(ROOT / 'windows-desktop/touch-pe'))
import media
from deploy_media import program

IMAGE = BASE / 'ram-passive-pe1/mocha-triad-passive-pe1.img'
WIM = BASE / 'media/pe1/boot.wim'
RECEIPT = HERE / 'windows-name-15035.json'
IMAGE_SHA = '718ad9c168f1756993665a41f25f6f14e1b4e21549359e0e13427976a63031cb'
WIM_SHA = '51d4b423ac29b2a128248dee001813e587df6607d237d3339d335934d679e561'
KERNEL_SHA = '4d543dcdce34d2dbc110e7d9e3c579d19574b2c68bdc75a205df3c9e0f8756d1'
LOADER_SHA = '0fc4f922df4c3ce979ae371ad12fafd5094b67ff89a6ed1fe5dcb251bc8e82af'
KEY = r'\Registry\Machine\HARDWARE\DESCRIPTION\System\CentralProcessor'
SMBIOS3 = 'f2fd1544-9794-4a2c-992e-e5bbcf20e394'
SMBIOS2 = 'eb9d2d31-2d88-11d3-9a16-0090273fc14d'


def need(condition, label):
    if not condition:
        raise ValueError(label)


class CpuSites:
    """Render only selected Thumb instructions; resolve PC literals and PE exports."""

    def __init__(self, member, pin):
        data = media.wim_file(WIM, 'Windows/System32/' + member)
        need(media.digest(data) == pin, 'Unexpected field ' + member)
        self.pe = pefile.PE(data=data)
        ver = self.pe.VS_FIXEDFILEINFO[0]
        need((self.pe.FILE_HEADER.Machine, self.pe.OPTIONAL_HEADER.Magic,
              ver.FileVersionMS, ver.FileVersionLS) == (0x1c4, 0x10b, 10 << 16, 15035 << 16),
             'Not ARMNT PE32 10.0.15035.0: ' + member)
        self.code = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
        table = getattr(self.pe, 'DIRECTORY_ENTRY_EXPORT', None)
        self.exports = {} if not table else {e.address & ~1: e.name.decode() for e in table.symbols if e.name}

    def insns(self, start, end):
        rows = list(self.code.disasm(self.pe.get_data(start, end - start), start))
        need(rows and rows[-1].address + rows[-1].size == end, 'Incomplete code at ' + hex(start))
        return rows

    def literal(self, at):
        ins = next(self.code.disasm(self.pe.get_data(at, 4), at, count=1))
        need(ins.mnemonic == 'ldr' and '[pc, #' in ins.op_str, 'Not a PC literal at ' + hex(at))
        displacement = int(ins.op_str.split('#')[1].rstrip(']'), 0)
        addr = ((at + 4) & ~3) + displacement
        return struct.unpack('<I', self.pe.get_data(addr, 4))[0]

    def literal_data(self, at, expected):
        target = self.literal(at) - self.pe.OPTIONAL_HEADER.ImageBase
        need(self.pe.get_data(target, len(expected)) == expected, 'Wrong literal at ' + hex(at))
        return hex(target)

    def text(self, at, expected):
        target = self.literal_data(at, (expected + '\0').encode('utf-16le'))
        return f'{at:#x} -> {target}: {expected}'

    def evidence(self, spans):
        out = []
        for start, end in spans:
            ops = []
            for ins in self.insns(start, end):
                op = ins.mnemonic + ' ' + ins.op_str
                if ins.mnemonic == 'bl':
                    name = self.exports.get(int(ins.op_str[1:], 0))
                    if name:
                        op += ' (' + name + ')'
                ops.append(op)
            out.append(f'{start:#x}: ' + '; '.join(ops))
        return out


def field_image():
    field = json.loads((HERE.parent / '2026-12-02-passive-pe1-run2.json').read_text())
    need(media.sha(IMAGE) == field['image']['sha256'] == IMAGE_SHA, 'Wrong physical field image')
    vol = media.fat_volume(IMAGE, 968704)
    # Hash the fragmented file from the image; do not assume a contiguous WIM.
    with subprocess.Popen([program('mcopy'), '-i', vol, '::/sources/boot.wim', '-'],
                          env=dict(os.environ, MTOOLSRC=os.devnull), stdout=subprocess.PIPE) as proc:
        embedded_sha = hashlib.file_digest(proc.stdout, 'sha256').hexdigest()
        need(proc.wait() == 0, 'Could not read boot.wim in the field image')
    need(embedded_sha == WIM_SHA == media.sha(WIM), 'Archived WIM differs from field image')
    return {'image_sha256': IMAGE_SHA, 'embedded_and_archived_wim_sha256': WIM_SHA,
            'wim': media.wim_index(WIM), 'ntoskrnl_sha256': KERNEL_SHA, 'winload_sha256': LOADER_SHA,
            'pe_machine': 'ARMNT (0x1c4)', 'file_version': '10.0.15035.0'}


def producer(nt):
    name_literals = [nt.text(0x386882, KEY), nt.text(0x386918, 'VendorIdentifier'),
                     nt.text(0x38693a, 'ProcessorNameString')]
    return {'inputs': 'Firmware table address and size supplied to kernel; first matching record of type 4.',
            'loader_input_then_call': nt.evidence([(0x52c5a6, 0x52c5b8), (0x542f68, 0x542f7e)]),
            'type4_selection': nt.evidence([(0x38682a, 0x38683c), (0x386a06, 0x386a0e),
                                            (0x386a3e, 0x386a50), (0x386a64, 0x386a6c)]),
            'processor_type_and_string_indices': nt.evidence([(0x38683c, 0x386852), (0x386852, 0x38687c)]),
            'one_based_ansi_string_set_to_unicode': nt.evidence([(0xe0ebc, 0xe0ec8), (0xe0ed6, 0xe0ee6),
                                                                  (0xe0ef2, 0xe0f02)]),
            'version_without_vendor_is_allowed': nt.evidence([(0x38687c, 0x386882), (0x3e47d8, 0x3e47e2)]),
            'registry_paths': name_literals,
            'open_root_enumerate_open_child': nt.evidence([(0x3868aa, 0x3868ae), (0x3868c4, 0x3868c8),
                                                          (0x38690e, 0x386916), (0x386970, 0x386974)]),
            'vendor_and_name_REG_SZ_writes': nt.evidence([(0x386916, 0x38693a), (0x38693a, 0x38695a)]),
            'result': 'Type at +0x05 must be 3 (Central Processor). +0x10 Processor Version supplies ProcessorNameString. '
                      '+0x07 Manufacturer separately supplies VendorIdentifier. Index 0 skips that write. '
                      'Successful lookup and an existing enumerable/openable subkey are required; write success was not observed.',
            'not_inputs_to_this_name_write': ['processor ID/MIDR', 'socket populated/status', 'core/thread counts']}


def initializer(nt):
    return {'literals': [nt.text(0x54d9c2, KEY.replace('HARDWARE', 'Hardware').replace('DESCRIPTION', 'Description')),
                         nt.text(0x54da58, 'Not Available'), nt.text(0x54da60, 'VendorIdentifier'),
                         nt.text(0x54da80, 'ProcessorNameString'), nt.text(0x54da98, 'Identifier')],
            'call_and_name_dataflow': nt.evidence([(0x54b7c0, 0x54b7c4), (0x54da0e, 0x54da12),
                                                   (0x54da58, 0x54da80), (0x54da80, 0x54da98)]),
            'result': 'A distinct writer uses the literal Not Available, not a CP15-derived brand. '
                      'Its execution, ordering and final registry contents on Mocha were not observed.'}


def loader(ld):
    cases = {}
    for selector, guid in ((10, SMBIOS3), (2, SMBIOS2)):
        table = 0x15f26
        dest = table + 2 * ld.pe.get_data(table + selector - 1, 1)[0]
        at = ld.literal_data(dest, uuid.UUID(guid).bytes_le)
        cases[str(selector)] = {'code_rva': hex(dest), 'guid_rva': at, 'guid': guid}
    need(struct.pack('<I', ld.literal(0x4cd64)) == b'_SM3', 'SMBIOS3 signature differs')
    return {'guid_selector': cases,
            'dispatch_and_preference': ld.evidence([(0x15f1c, 0x15f26), (0x15f3a, 0x15f48),
                                                   (0x4cd1c, 0x4cd3e)]),
            'SMBIOS3_entry_point': ld.evidence([(0x4cd64, 0x4cd76), (0x4cdca, 0x4cdda)]),
            'result': 'The field loader tries SMBIOS3 first, retries the legacy GUID on lookup failure; '
                      'accepts the _SM3_ anchor with length at least 0x18 and verifies the 8-bit entry checksum. '
                      'Recognition is not proof the field firmware table was delivered to the kernel.'}


def field_consumers():
    inf = media.wim_file(WIM, 'Windows/INF/c_processor.inf')
    driver = media.wim_file(WIM, 'Windows/INF/cpu.inf')
    lines = [line for line in inf.decode('utf-16').splitlines() if '$ProcessorName' in line or
             line.startswith(r'HKR,Variables\ProcessorName')]
    binds = [line for line in driver.decode('utf-16').splitlines() if r'ACPI\Processor' in line]
    need(len(lines) == 5 and lines[-1].endswith('"ProcessorNameString"') and len(binds) == 1, 'Wrong CPU INF evidence')
    return {'c_processor_inf_sha256': media.digest(inf), 'class_configuration': lines,
            'cpu_inf_sha256': media.digest(driver), 'separate_cpu_model_binding': binds}


def inspect():
    image = field_image()
    nt = CpuSites('ntoskrnl.exe', KERNEL_SHA)
    ld = CpuSites('winload.efi', LOADER_SHA)
    replay = json.loads((HERE.parent / 'cpu-field-inventory/receipt.json').read_text())
    need(replay['images']['observed_pe1'] == IMAGE_SHA, 'Different field firmware in prior replay')
    rec = bytes.fromhex(replay['cases']['as_packed']['cpu']['formatted_hex'])
    need(len(rec) == rec[1] and rec[0] == 4, 'Not a formatted Type 4 record')
    return {'scope': 'Offline static evidence: exact physical PE1 image identified by its host-side hash. No code run on target.',
            'field_identity': image, 'kernel_producer': producer(nt), 'separate_initializer': initializer(nt),
            'ordinary_loader_table_support': loader(ld), 'field_inf_consumers': field_consumers(),
            'original_firmware_replay_not_device_memory': {'type4_length': len(rec), 'processor_type_at_05': rec[5],
                'manufacturer_index_at_07': rec[7], 'version_index_at_10': rec[0x10],
                'passes_cpu_type_gate': rec[5] == 3, 'has_version_index': bool(rec[0x10])},
            'actual_mocha_ProcessorNameString': None,
            'limit': 'Changing Type 4 can change this registry value; no boot-time call/write, final name or Device Manager '
                     'refresh was measured. A name is neither a driver match nor evidence of additional scheduled CPUs.'}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--verify', action='store_true', help='Compare fresh results with the archived receipt')
    args = ap.parse_args()
    result = inspect()
    if args.verify:
        need(result == json.loads(RECEIPT.read_text()), 'CPU-name receipt differs')
        print('PE1 15035 verified: Type 4 [+05]=3, [+10] Version -> ProcessorNameString; original gates: 2 / 0. No live registry read.')
    else:
        print(json.dumps(result, indent=2))
