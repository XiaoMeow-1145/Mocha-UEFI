#!/usr/bin/env python3
"""Build the RAM-only Mocha UEFI paired with the board SDPORT driver."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile

from build_sd_diagnostic import (
    BASE, BASE_SHA, HERE, OBJECTS, PAGE, ROOT, USR,
    compile_object, original_link, require, run, sha,
)

ROUTE = BASE / 'wp-native-candidate/src'
DRIVER = HERE / 'sdmmc3-driver'
IMAGE = 'mocha15035-sdport-ramboot.img'
BCB_IMAGE = 'mocha15035-sdport-bcb-ramboot.img'
MSC_FIRST = 69632
MSC_SECTORS = 4
EXPANDED_NODE = struct.pack('<BBHIII', 2, 2, 27, 0, 3, 0x0D4041D0) + b'MOCH0003\0\0\0'


def board_acpi(work):
    iasl = ROOT / '.deps/acpica/usr/bin/iasl'
    run([iasl, '-D', 'MOCHA_SD_DSDT', '-p', work / 'board', DRIVER / 'SDC3.asl'])
    aml = (work / 'board.aml').read_bytes()
    require(aml[:4] == b'DSDT' and len(aml) == struct.unpack_from('<I', aml, 4)[0]
            and sum(aml) % 256 == 0, 'Invalid board DSDT')
    run([iasl, '-d', '-p', work / 'decoded', work / 'board.aml'])
    dsl = (work / 'decoded.dsl').read_text()
    require(re.findall(r'\bDevice\s*\((\w+)\)', dsl) == ['CPU0', 'SDC3'], 'Unexpected ACPI device list')
    for item in ('ACPI0007', 'MOCH0003', 'PNP0D40', 'nvidia,tegra124-sdhci',
                 '0x700B0400', '0x00000200', '0x6000D504', '0x600061BC', 'Method (MCDS', 'Method (MCKH'):
        require(item in dsl, 'Missing board DSDT element ' + item)
    require(re.search(r'Interrupt\s*\([^)]*\)\s*\{\s*(0x0*33|51),?\s*\}', dsl)
            and re.search(r'Name\s*\(_UID,\s*(0x0*3|3)\)', dsl), 'Incorrect SD IRQ or UID')
    source = (OBJECTS / 'acpi.c').read_text()
    old = (OBJECTS / 'sdmmc3.aml').read_bytes()[36:]
    declaration = 'static const u8 cpu_aml[] = {\n'
    old_table = declaration + ','.join(hex(b) for b in old) + '\n};'
    require(source.count(old_table) == 1, 'Reference DSDT differs from its board object source')
    table = declaration + ','.join(hex(b) for b in aml[36:]) + '\n};'
    (work / 'acpi.c').write_text(source.replace(old_table, table))
    return aml


def link_firmware(work, bcb=False):
    reference = BASE / 'mocha15035-sd-windows-ramboot.img'
    board = json.loads((BASE / 'firmware.json').read_text())['images']['sd-windows']
    dtb = BASE / 'mocha-sdmmc3.dtb'
    require(sha(reference) == BASE_SHA and sha(dtb) == board['dtb_sha256'], 'Unexpected reference firmware')
    payload = reference.read_bytes()
    fdt = dtb.read_bytes()
    require(payload[board['dtb_offset']:][:len(fdt)] == fdt, 'Reference FDT differs')
    get = USR / 'bin/fdtget'
    require(run([get, dtb, '/sdhci@700b0400', 'status']).strip() == 'okay'
            and run([get, dtb, '/sdhci@700b0600', 'status']).strip() == 'disabled', 'Wrong storage configuration')
    inputs = [line[5:] for line in (OBJECTS / 'sd-windows.map').read_text().splitlines()
              if line.startswith('LOAD ') and line.endswith(('.o', '.a'))]
    original_link(work, inputs, 'reference')
    require((work / 'reference.bin').read_bytes() == payload[PAGE:board['dtb_offset']],
            'The physical firmware baseline could not be reproduced')

    if bcb:
        dtb = work / 'mocha-sdmmc3-bcb.dtb'
        dtb.write_bytes((BASE / 'mocha-sdmmc3.dtb').read_bytes())
        run([USR / 'bin/fdtput', '-t', 's', dtb, '/sdhci@700b0600', 'status', 'okay'])
        fdt = dtb.read_bytes()
        require(run([get, dtb, '/sdhci@700b0400', 'status']).strip() == 'okay'
                and run([get, dtb, '/sdhci@700b0600', 'status']).strip() == 'okay',
                'Unexpected BCB storage configuration')

    aml = board_acpi(work)
    targets = [
        ('efi_device_path.o', 'lib/efi_loader/.efi_device_path.o.cmd', ROUTE / 'efi_device_path.c', []),
        ('windows.o', 'common/.main.o.cmd', ROUTE / 'windows.c', []),
        ('acpi.o', 'common/.main.o.cmd', work / 'acpi.c', []),
        ('sd-windows.o', 'common/.main.o.cmd', HERE / 'sd_writable.c',
         ['-DSTART_WINDOWS', '-DMOCHA_SD_BOARD_DRIVER', '-I'+str(BASE), '-Werror']
         + (['-DMOCHA_EMMC_BCB'] if bcb else [])),
    ]
    for name, recipe, source, flags in targets:
        original = str(OBJECTS / name)
        require(inputs.count(original) == 1, 'Unexpected board link input ' + name)
        compile_object(recipe, source, work / name, flags)
        inputs[inputs.index(original)] = str(work / name)
    original_link(work, inputs, 'board')
    code = (work / 'board.bin').read_bytes()
    symbols = {line.split()[-1] for line in run([USR / 'bin/arm-linux-gnueabihf-nm', work / 'board.elf']).splitlines()}
    require({'start_windows', 'start_checked_sd', '__wrap_mmc_send_cmd', '__wrap_blk_dwrite', '__wrap_blk_derase'} <= symbols
            and not {'sd_crash_read', 'mocha_sd_prepare_wp', 'probe_write'} & symbols, 'Unexpected SD boot path')
    require(('mocha_clear_bcb' in symbols) == bcb, 'Unexpected BCB clear symbol')
    require(aml[36:] in code and EXPANDED_NODE in code and b'AcpiEx(HID=MOCH0003' in code,
            'Linked image lacks the board DSDT or the physical SD device path')
    require(b'SD SLOT WRITE / READ / RESTORE PASS' not in code, 'Diagnostic scratch write is active')
    body = code + fdt
    header = bytearray(payload[:PAGE])
    struct.pack_into('<I', header, 8, len(body))
    packed = bytes(header) + body + bytes(-len(body) % PAGE)
    record = dict(firmware=BCB_IMAGE if bcb else IMAGE, image_bytes=len(packed),
                  image_sha256=hashlib.sha256(packed).hexdigest(),
                  base_image_sha256=BASE_SHA, dtb_offset=PAGE+len(code), dtb_sha256=sha(dtb),
                  dsdt_sha256=hashlib.sha256(aml).hexdigest(), dsdt_bytes=len(aml), hardware_id=r'ACPI\MOCH0003',
                  uid=3, compatible_id='PNP0D40', slot=0, acpi_node_hex=EXPANDED_NODE.hex(),
                  controller='0x700b0400', irq=51, card_detect='MCDS', base_clock_hz_method='MCKH',
                  boot_file=r'\EFI\BOOT\BOOTARM.EFI', efi_writable_partitions=[1, 3],
                  emmc='bcb-clear' if bcb else 'disabled',
                  emmc_node='/sdhci@700b0600' if bcb else None,
                  bcb_partition=10 if bcb else None, bcb_start=MSC_FIRST if bcb else None,
                  bcb_sectors=MSC_SECTORS if bcb else None)
    return packed, record


def build(output, bcb=False):
    output = output.absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='mocha-sdport-') as tmp:
        image, record = link_firmware(Path(tmp), bcb)
    manifest = Path(record['firmware']).with_suffix('.json').name
    files = {record['firmware']: image, manifest: (json.dumps(record, indent=2) + '\n').encode()}
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        staged = Path(tmp) / 'firmware'
        staged.mkdir()
        for name, data in files.items():
            (staged / name).write_bytes(data)
        try:
            os.rename(staged, output)
        except OSError as error:
            if error.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                raise
            require(all((output / name).is_file() and (output / name).read_bytes() == data
                        for name, data in files.items()), 'Existing firmware output differs')
    return record


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='directory for the firmware and build record')
    parser.add_argument('--bcb', action='store_true', help='clear the misc BCB before starting Windows')
    arguments = parser.parse_args()
    print(json.dumps(build(arguments.output, arguments.bcb), indent=2))
