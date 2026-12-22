#!/usr/bin/env python3
"""Build the R7 candidate: four gated GICCs plus the GK20A ACPI node.

This reuses the R6 desktop link recipe and the already validated touch/board
namespace, but compiles the ACPI publisher with -DCONFIG_MOCHA_R7=1 and adds the
AP reset entry and parking protocol objects. It never claims D3D support: the
GK20A node is resource enumeration only until a KMD/UMD exists.
"""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from build_sd_diagnostic import OBJECTS, ROOT, USR, compile_object, require, run, sha
from build_sdport_firmware import ROUTE, board_acpi
from build_firmware import DESKTOP, DESKTOP_SHA, LOGO, compile_efi, link, package_parts
from board_namespace import join

AP_ENTRY = HERE / 'ap_entry.S'
PARKING_V1 = ROOT / 'cpu-r6/firmware/parking_v1.S'
GPU_ASL = ROOT / 'gpu-r6/board-acpi/Gk20aPresent.asl'
CPU_ASL = ROOT / 'cpu-r6/topology/Cpu1to3.asl'
IASL = ROOT / '.deps/acpica/usr/bin/iasl'
IMAGE_NAME = 'mocha15035-sd-desktop-portrait-r7.img'
R7_FLAGS = ('-DCONFIG_MOCHA_R7=1',)


def parse_array(source, name):
    text = (ROOT / source).read_text()
    start = text.index(f'static const u8 {name}[] = {{')
    end = text.index('};', start)
    tokens = re.findall(r'0x[0-9a-fA-F]+|\b\d+\b', text[start:end])
    return bytes(int(token, 0) for token in tokens)


def table(body, signature=b'DSDT'):
    header = bytearray(36)
    header[:4] = signature
    header[8] = 2
    header[10:16] = b'MOCHAL'
    header[16:24] = b'R7CHECK '
    struct.pack_into('<I', header, 24, 1)
    struct.pack_into('<I', header, 4, 36 + len(body))
    header[9] = 0
    header[9] = -(sum(header) + sum(body)) & 255
    return bytes(header) + body


def decompile(work, name, data):
    path = work / name
    path.write_bytes(data)
    run([IASL, '-d', path])
    return path.with_suffix('.dsl').read_text()


def verify_tables(work, joined_body):
    gpu = parse_array('mocha_winacpi.c', 'gpu_ssdt')
    extra = parse_array('mocha_winacpi.c', 'cpu_extra_aml')
    run([IASL, '-we', '-p', work / 'gpu-check', GPU_ASL])
    run([IASL, '-we', '-p', work / 'cpu-check', CPU_ASL])
    require((work / 'gpu-check.aml').read_bytes() == gpu, 'Embedded GPU SSDT differs from its ASL')
    require((work / 'cpu-check.aml').read_bytes()[36:] == extra, 'Embedded CPU AML differs from its ASL')
    dsl = decompile(work, 'gpu.aml', gpu)
    for item in ('G20A', 'MOCH0016', '_STA', '0x0F', '0x57000000', '0x58000000',
                 '0x01000000', '0x000000BD', '0x000000BE'):
        require(item in dsl, 'GPU SSDT lacks ' + item)
    require(dsl.count('Memory32Fixed') == 2 and dsl.count('Interrupt') >= 2,
            'GPU SSDT resource shape changed')
    dsdt = decompile(work, 'dsdt.aml', table(joined_body + extra))
    require(re.findall(r'\bDevice\s*\((\w+)\)', dsdt) ==
            ['CPU0', 'SDC3', 'MTCH', 'CPU1', 'CPU2', 'CPU3'], 'Unexpected R7 DSDT devices')
    require(dsdt.count('"ACPI0007"') == 4, 'DSDT lacks one ACPI0007 processor per CPU')
    return gpu, extra, dsdt.count('Device (')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--keep-work', type=Path)
    args = parser.parse_args()
    dest = args.out.absolute()
    require(not os.path.lexists(dest), f'Output already exists: {dest}')
    require(sha(DESKTOP) == DESKTOP_SHA, 'Desktop baseline hash differs')

    with tempfile.TemporaryDirectory(prefix='mocha-r7-') as scratch:
        work = Path(args.keep_work) if args.keep_work else Path(scratch)
        if args.keep_work:
            work.mkdir()
        inputs = [line[5:] for line in (OBJECTS / 'sd-windows.map').read_text().splitlines()
                  if line.startswith('LOAD') and line.endswith(('.o', '.a'))]
        aml = board_acpi(work)
        joined = join(work, aml, 'desktop', True, publisher=ROOT / 'mocha_winacpi.c')
        compile_object('common/.main.o.cmd', work / 'board-namespace.c', work / 'acpi.o', R7_FLAGS)
        for name, recipe, source in [('windows', 'common/.main.o.cmd', ROUTE / 'windows.c'),
                                      ('efi_device_path', 'lib/efi_loader/.efi_device_path.o.cmd',
                                       ROUTE / 'efi_device_path.c')]:
            compile_object(recipe, source, work / (name + '.o'))
        for name in ('acpi', 'windows', 'efi_device_path'):
            old = str(OBJECTS / (name + '.o'))
            require(inputs.count(old) == 1, 'Unexpected link input ' + old)
            inputs[inputs.index(old)] = str(work / (name + '.o'))
        sys.path.insert(0, str(LOGO))
        from prepare_pixels import prepare
        prepare(work / 'boot_logo_pixels.h')
        compile_object('common/.main.o.cmd', LOGO / 'boot_logo.c', work / 'boot_logo.o',
                       ('-I' + str(work), '-DMOCHA_WRAP_WINDOWS_DISPATCH', '-Werror'))
        inputs.insert(inputs.index(str(work / 'windows.o')) + 1, str(work / 'boot_logo.o'))
        compile_object('arch/arm/lib/.crt0.o.cmd', AP_ENTRY, work / 'ap_entry.o')
        compile_object('arch/arm/lib/.crt0.o.cmd', PARKING_V1, work / 'parking_v1.o')
        # Keep the ARM start object first and eabi_compat/lib.a last.
        inputs[len(inputs) - 2:len(inputs) - 2] = [str(work / 'ap_entry.o'),
                                                   str(work / 'parking_v1.o')]

        dtb, staged = compile_efi(work, inputs)
        symbols = link(work, inputs, 'firmware', ('do_bootefi_exec',))
        binary = work / 'firmware.bin'
        prefix, _ = package_parts(DESKTOP, binary, symbols, dtb, 'desktop')
        gpu, extra, devices = verify_tables(work, joined[36:])

        names = {name: symbols[name] for name in
                 ('_start', '_end', 'mocha_ap_entry', 'mocha_ap_entry_end',
                  'mocha_ap_entry_params', 'parking_v1', 'parking_v1_end',
                  'tegra_powergate_power_on')}
        size = binary.stat().st_size
        require(names['_start'] == 0x80a00000 and names['_start'] + size == names['_end'],
                'Image bounds changed')
        sections = run([USR / 'bin/arm-linux-gnueabihf-size', '-A',
                        work / 'ap_entry.o', work / 'parking_v1.o'])
        sizes = {line.split()[0]: int(line.split()[1], 0) for line in sections.splitlines()
                 if line.strip().startswith('.')}
        require(sizes['.text.mocha_ap'] <= 0x400, 'AP reset entry too large')
        require(sizes['.text.park'] <= 0x800,
                'Parking code does not fit below mailbox +0x800')
        require(names['mocha_ap_entry_end'] == names['mocha_ap_entry_params'] + 12,
                'Mailbox parameter block changed')
        require(prefix.count(gpu) == 1 and prefix.count(extra) == 1,
                'Linked image lacks the GPU SSDT or CPU AML')
        for value in (names['mocha_ap_entry'], names['parking_v1'], names['mocha_ap_entry_params']):
            require(names['_start'] <= value < names['_end'], 'AP code outside the loaded image')

        dest.parent.mkdir(parents=True, exist_ok=True)
        staged_dir = Path(tempfile.mkdtemp(dir=dest.parent))
        bundle = staged_dir / 'bundle'
        bundle.mkdir()
        (bundle / IMAGE_NAME).write_bytes(prefix)
        (bundle / 'r7-dsdt.aml').write_bytes(table(joined[36:] + extra))
        (bundle / 'r7-gpu.aml').write_bytes(gpu)
        record = dict(
            image=IMAGE_NAME, image_bytes=len(prefix), image_sha256=sha(bundle / IMAGE_NAME),
            baseline_sha256=DESKTOP_SHA, dtb_sha256=sha(dtb), dsdt_sha256=sha(bundle / 'r7-dsdt.aml'),
            gpu_ssdt_sha256=sha(bundle / 'r7-gpu.aml'), gpu_ssdt_bytes=len(gpu),
            cpu_extra_aml_bytes=len(extra), dsdt_devices=devices,
            gpu_hardware_id=r'ACPI\MOCH0016', gpu_resource_windows=2, gpu_gsiv=[189, 190],
            acpi_publisher_sha256=sha(ROOT / 'mocha_winacpi.c'),
            acpi_compiled_source_sha256=sha(work / 'board-namespace.c'), runtime_cpu_count=None,
            cpu_gic_count=4, hardware_tested=False,
            limitations=('D3D requires a GK20A KMD/UMD that this repository does not provide; '
                         'the GPU node is enumeration-only. CPU1-3 are published only when all '
                         'three AP witnesses pass at runtime, otherwise the image stays single-core.'),
            symbols={name: hex(value) for name, value in names.items()},
            staged_source_sha256=staged)
        (bundle / 'verification.json').write_text(json.dumps(record, indent=2) + '\n')
        os.rename(bundle, dest)
        os.rmdir(staged_dir)

    image = dest / IMAGE_NAME
    print(image, sha(image), flush=True)
    print(json.dumps(dict(image=IMAGE_NAME, sha256=sha(image), hardware_tested=False), indent=2))


if __name__ == '__main__':
    main()
