#!/usr/bin/env python3
"""Build the R7 RAM WinPE candidate: same frozen PE media, new firmware.

The R6 RAM WinPE image already carries the serviced WIM and GPT/ESP. This
script rebuilds only the firmware exterior with -DCONFIG_MOCHA_R7=1 and the AP
reset objects, then repacks it around that same disk. It is a temporary
`fastboot boot` image: nothing is written to the card or the installed system.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from build_sd_diagnostic import ROOT, USR, compile_object, require, run, sha
from build_firmware import compile_efi, inputs_for, link, package_parts
from board_namespace import join
from pack_winpe import DISK_SIZE, pack
from build_r7 import R7_FLAGS, verify_tables

R6_PE = ROOT / 'build/windows-touch-15035-0.2.1.0-r6/board/mocha-pe-r6.img'
R6_PE_SHA = 'b89e6d015c1087e8614abe8317c105366a0b28f9cad2b7dca8bdb24157bb62fa'
R6_DISK_OFFSET = 968704
R6_DISK_SHA = '722f2b5f56720db27b22241fa7556ab491a49ab529971033aa5a39fb3271368a'
AP_ENTRY = HERE / 'ap_entry.S'
PARKING_V1 = ROOT / 'cpu-r6/firmware/parking_v1.S'
IMAGE_NAME = 'mocha-pe-r7.img'


def extract_disk(image, work):
    disk = work / 'ram-gpt.bin'
    with image.open('rb') as source, disk.open('xb') as target:
        source.seek(R6_DISK_OFFSET)
        remaining = DISK_SIZE
        while remaining:
            data = source.read(min(4 << 20, remaining))
            require(data, 'Short R6 RAM GPT')
            target.write(data)
            remaining -= len(data)
    require(sha(disk) == R6_DISK_SHA, 'R6 RAM GPT differs from its receipt')
    return disk


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--keep-work', type=Path)
    args = parser.parse_args()
    dest = args.out.absolute()
    require(not os.path.lexists(dest), f'Output already exists: {dest}')
    require(sha(R6_PE) == R6_PE_SHA, 'R6 RAM WinPE image differs')

    with tempfile.TemporaryDirectory(prefix='mocha-r7-pe-') as scratch:
        work = Path(args.keep_work) if args.keep_work else Path(scratch)
        if args.keep_work:
            work.mkdir()
        disk = extract_disk(R6_PE, work)
        inputs, wrappers, aml = inputs_for(work, 'winpe')
        joined = join(work, aml, 'winpe', True, publisher=ROOT / 'mocha_winacpi.c')
        compile_object('common/.main.o.cmd', work / 'board-namespace.c', work / 'acpi.o', R7_FLAGS)
        compile_object('arch/arm/lib/.crt0.o.cmd', AP_ENTRY, work / 'ap_entry.o')
        compile_object('arch/arm/lib/.crt0.o.cmd', PARKING_V1, work / 'parking_v1.o')
        inputs[len(inputs) - 2:len(inputs) - 2] = [str(work / 'ap_entry.o'),
                                                   str(work / 'parking_v1.o')]
        dtb, staged = compile_efi(work, inputs)
        symbols = link(work, inputs, 'firmware', wrappers)
        binary = work / 'firmware.bin'
        prefix, suffix = package_parts(R6_PE, binary, symbols, dtb, 'winpe')
        gpu, extra, devices = verify_tables(work, joined[36:])

        names = {name: symbols[name] for name in
                 ('_start', '_end', 'diagnostic_media', 'diagnostic_media_end',
                  'winprobe_early_stack_top', 'mocha_ap_entry', 'mocha_ap_entry_params',
                  'parking_v1', 'parking_v1_end', 'tegra_powergate_power_on')}
        require(names['diagnostic_media_end'] - names['diagnostic_media'] == DISK_SIZE,
                'RAM GPT reservation changed')
        sections = run([USR / 'bin/arm-linux-gnueabihf-size', '-A',
                        work / 'ap_entry.o', work / 'parking_v1.o'])
        sizes = {line.split()[0]: int(line.split()[1], 0) for line in sections.splitlines()
                 if line.strip().startswith('.')}
        require(sizes['.text.mocha_ap'] <= 0x400, 'AP reset entry too large')
        require(sizes['.text.park'] <= 0x800, 'Parking code does not fit below mailbox +0x800')
        require(prefix.count(gpu) == 1 and prefix.count(extra) == 1,
                'Firmware lacks the GPU SSDT or CPU AML')

        layout = dict(format='mocha-winpe-touch-parts-v1', page_bytes=2048,
                      disk_offset=len(prefix), disk_bytes=DISK_SIZE,
                      suffix_offset=len(prefix) + DISK_SIZE, suffix_bytes=len(suffix),
                      prefix_sha256=sha_bytes(prefix), suffix_sha256=sha_bytes(suffix),
                      image_bytes=len(prefix) + DISK_SIZE + len(suffix))
        dest.parent.mkdir(parents=True, exist_ok=True)
        staged_dir = Path(tempfile.mkdtemp(dir=dest.parent))
        bundle = staged_dir / 'bundle'
        bundle.mkdir()
        (bundle / 'firmware-prefix.bin').write_bytes(prefix)
        (bundle / 'firmware-suffix.bin').write_bytes(suffix)
        (bundle / 'layout.json').write_text(json.dumps(layout, indent=2) + '\n')
        (bundle / 'r7-dsdt.aml').write_bytes((work / 'dsdt.aml').read_bytes())
        (bundle / 'r7-gpu.aml').write_bytes(gpu)
        (bundle / 'firmware.nm').write_text(
            run([USR / 'bin/arm-linux-gnueabihf-nm', '-n', '--defined-only', work / 'firmware.elf']))
        image = bundle / IMAGE_NAME
        packed = pack(bundle, disk, image)
        require(packed['image_sha256'] == sha(image) and packed['image_bytes'] == layout['image_bytes'],
                'Packed image differs from the layout')
        with image.open('rb') as f:
            require(f.read(len(prefix)) == prefix, 'Prefix readback differs')
            require(sha_bytes(f.read(DISK_SIZE)) == R6_DISK_SHA, 'RAM GPT readback differs')
            require(f.read() == suffix, 'Suffix readback differs')
        record = dict(
            format='mocha-cpu-gpu-r7-pe-v1', mode='winpe', image=IMAGE_NAME,
            image_bytes=packed['image_bytes'], image_sha256=packed['image_sha256'],
            disk_offset=layout['disk_offset'], disk_bytes=DISK_SIZE, disk_sha256=R6_DISK_SHA,
            r6_source_sha256=R6_PE_SHA, dtb_sha256=sha(dtb), gpu_ssdt_sha256=sha_bytes(gpu),
            gpu_ssdt_bytes=len(gpu), cpu_extra_aml_bytes=len(extra), dsdt_devices=devices,
            gpu_hardware_id=r'ACPI\MOCH0016', gpu_resource_windows=2, gpu_gsiv=[189, 190],
            acpi_publisher_sha256=sha(ROOT / 'mocha_winacpi.c'),
            acpi_compiled_source_sha256=sha(work / 'board-namespace.c'), runtime_cpu_count=None,
            cpu_gic_count=4, symbols={name: hex(value) for name, value in names.items()},
            staged_source_sha256=staged, hardware_tested=False,
            limitations=('Temporary fastboot boot only; no card or system write. D3D still needs a '
                         'GK20A KMD/UMD that this repository does not provide. CPU1-3 are published '
                         'only when all three AP witnesses pass, otherwise the image stays single-core.'))
        (bundle / 'verification.json').write_text(json.dumps(record, indent=2) + '\n')
        os.rename(bundle, dest)
        os.rmdir(staged_dir)

    print(dest / IMAGE_NAME, sha(dest / IMAGE_NAME), flush=True)


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


if __name__ == '__main__':
    main()
