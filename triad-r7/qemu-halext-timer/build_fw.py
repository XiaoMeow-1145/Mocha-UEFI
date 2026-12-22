#!/usr/bin/python3 -B
"""Build two QEMU-only U-Boot images for the HAL-extension timer experiment (host only; no device).

Both come from the ACPI source snapshot that built build/win15035-qemu/firmware-usb/u-boot.bin (the firmware
that booted the 15035 PE in QEMU before), with that build's .config and USB boot command:
  ctl   the snapshot unchanged: RSDT/XSDT = FADT, MADT, GTDT, EHCI SSDT;
  csrt  entry 2 is a CSRT instead of the GTDT: one resource group NVDA / device 0x000A with five timer
        descriptors (type 2, subtype 0, UID 0..4). No GTDT is published.
Neither is a Mocha board firmware. Output: fw-ctl/u-boot.bin, fw-csrt/u-boot.bin, firmware.json.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
ORIGINAL = PROJECT / 'build/u-boot-src'
OLD = PROJECT / 'build/win15035-qemu'
PINS = {
    OLD / 'firmware-src/cmd/mocha_winacpi.c': '',
    OLD / 'usb_boot.c': '',
    OLD / 'firmware-usb/.config': '',
}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def once(text, old, new):
    if text.count(old) != 1:
        raise SystemExit(f'FAIL: anchor not found exactly once: {old!r}')
    return text.replace(old, new)


def csrt_body():
    desc = b''.join(struct.pack('<IHHI', 12, 2, 0, uid) for uid in range(5))
    group = struct.pack('<I4sIHHHHI', 24 + len(desc), b'NVDA', 0, 0x000a, 0, 0, 0, 0) + desc
    return group


def csrt_source(text):
    body = csrt_body()
    data = ', '.join(f'0x{b:02x}' for b in body)
    text = once(text, 'struct winacpi_tables {',
                f'static const u8 csrt_body[] = {{ {data} }};\n\nstruct winacpi_tables {{')
    text = once(text, '\tstruct acpi_gtdt gtdt __aligned(16);\n',
                '\tstruct acpi_gtdt gtdt __aligned(16);\n'
                '\tu8 csrt[sizeof(struct acpi_table_header) + sizeof(csrt_body)] __aligned(16);\n')
    text = once(text, '\ttables->rsdt.entry[2] = nomap_to_sysmem(&tables->gtdt);\n',
                '\tmemcpy(tables->csrt + sizeof(struct acpi_table_header), csrt_body, sizeof(csrt_body));\n'
                '\twinacpi_header((struct acpi_table_header *)tables->csrt, "CSRT", sizeof(tables->csrt), 0);\n'
                '\ttables->rsdt.entry[2] = nomap_to_sysmem(tables->csrt);\t/* no GTDT is published */\n')
    return text


IASL = PROJECT / '.deps/acpica/usr/bin/iasl'
# Inside the 225 MiB the firmware keeps out of its own use and out of the EFI memory map (CFG_PRAM), so
# neither U-Boot nor Windows writes there. 0x40100000 was tried first: U-Boot's console buffer lives there.
PARK_BASE, PARK_TABLE, PARK_LOOP = 0xbff00000, 0x100, 0x200
CPU_ASL = """DefinitionBlock ("", "DSDT", 2, "MOCHA ", "MOCHAWPE", 1)
{
    Scope (\\_SB)
    {
        Device (CPU0) { Name (_HID, "ACPI0007") Name (_UID, 0) }
        Device (CPU1) { Name (_HID, "ACPI0007") Name (_UID, 1) }
        Device (CPU2) { Name (_HID, "ACPI0007") Name (_UID, 2) }
        Device (CPU3) { Name (_HID, "ACPI0007") Name (_UID, 3) }
    }
}
"""


def park(work):
    """Assemble park.S: (boot part for QEMU's loader, parking loop for the firmware to copy)."""
    usr = PROJECT / '.deps/sysroot/usr'
    env = dict(os.environ, LD_LIBRARY_PATH=str(usr / 'lib/x86_64-linux-gnu'))
    tool = lambda n: str(usr / 'bin' / ('arm-linux-gnueabihf-' + n))
    subprocess.run([tool('as'), '-o', work / 'park.o', HERE / 'park.S'], env=env, check=True)
    subprocess.run([tool('objcopy'), '-O', 'binary', '-j', '.text', work / 'park.o', work / 'park.bin'], env=env, check=True)
    raw = (work / 'park.bin').read_bytes()
    boot, loop = raw[:PARK_LOOP], raw[PARK_LOOP:]
    if not (raw[PARK_TABLE:PARK_TABLE + 16] == bytes(16) and 0 < len(loop) <= 2048 and len(loop) % 4 == 0):
        raise SystemExit('FAIL: park.S layout')
    (HERE / 'park-boot.bin').write_bytes(boot)
    return boot, loop


def cpu4_aml(work):
    (work / 'cpu4.asl').write_text(CPU_ASL)
    subprocess.run([IASL, '-p', work / 'cpu4', work / 'cpu4.asl'], check=True, stdout=subprocess.DEVNULL)
    return (work / 'cpu4.aml').read_bytes()[36:]


def smp4_source(text, work):
    """Four GICCs (parking protocol v1, one page each), four processor devices, CPU1-3 released into their pages."""
    _, loop = park(work)
    arr = lambda b: ', '.join(f'0x{x:02x}' for x in b)
    a, b = text.index('static const u8 cpu_aml[] = {'), text.index('static const u8 ehci_aml[]')
    text = (text[:a] + f'static const u8 cpu_aml[] = {{ {arr(cpu4_aml(work))} }};\n\n'
            f'static const u8 park_loop[] = {{ {arr(loop)} }};\n\n' + text[b:])
    text = once(text, '\t\tu8 gicc[GICC_V51_SIZE];\n', '\t\tu8 gicc[4][GICC_V51_SIZE];\n')
    text = once(text, '\tmemcpy(tables->madt.gicc, &gicc, GICC_V51_SIZE);\n',
                '\tfor (int n = 0; n < 4; ++n) {\n'
                '\t\tgicc.cpu_if_num = n;\n\t\tgicc.processor_id = n;\n\t\tgicc.mpidr = n;\n'
                '\t\tgicc.parked_addr = parking + n * EFI_PAGE_SIZE;\n'
                '\t\tmemcpy(tables->madt.gicc[n], &gicc, GICC_V51_SIZE);\n\t}\n')
    # HAL 15035 takes the MADT header's Local Interrupt Controller Address as the GICC base shared by all
    # CPUs (hal 0x80018cdc). With 0 there, each CPU looks its GICC entry up in the MADT again (0x8002172a),
    # and the second secondary does so after the table accessor has been dropped (0x800456fc): it stops
    # with IRQL_NOT_LESS_OR_EQUAL. Seen in the first four-CPU runs (runs-first-smp4/).
    text = once(text, '\ttables->madt.gicd.type = ACPI_APIC_GICD;\n',
                '\ttables->madt.header.lapic_addr = res->gicc;\n\ttables->madt.gicd.type = ACPI_APIC_GICD;\n')
    text = once(text, 'EFI_RESERVED_MEMORY_TYPE,\n\t\t\t\t    1, &parking_address);',
                'EFI_RESERVED_MEMORY_TYPE,\n\t\t\t\t    4, &parking_address);')
    if text.count('efi_free_pages(parking_address, 1)') != 1 or text.count('efi_free_pages(acpi->parking, 1)') != 1:
        raise SystemExit('FAIL: parking free anchors')
    text = text.replace('efi_free_pages(parking_address, 1)', 'efi_free_pages(parking_address, 4)')
    text = text.replace('efi_free_pages(acpi->parking, 1)', 'efi_free_pages(acpi->parking, 4)')
    text = once(text,
                '\tmemset(parking, 0, sizeof(*parking));\n'
                '\tparking->cpu_id = ACPI_PP_CPU_ID_INVALID;\n'
                '\tflush_dcache_range((ulong)parking, (ulong)(parking + 1));\n',
                '\t_Static_assert(sizeof(park_loop) <= sizeof(parking->spinning_code), "parking loop size");\n'
                '\tmemset(parking, 0, 4 * sizeof(*parking));\n'
                '\tfor (int n = 0; n < 4; ++n) {\n'
                '\t\tparking[n].cpu_id = ACPI_PP_CPU_ID_INVALID;\n'
                '\t\tif (n)\n\t\t\tmemcpy(parking[n].spinning_code, park_loop, sizeof(park_loop));\n\t}\n'
                '\tflush_dcache_range((ulong)parking, (ulong)(parking + 4));\n'
                '\tfor (int n = 1; n < 4; ++n) {\n'
                f'\t\tvolatile u32 *slot = (volatile u32 *)(uintptr_t)(0x{PARK_BASE + PARK_TABLE:x} + 4 * n);\n\n'
                '\t\t*slot = (u32)(uintptr_t)parking[n].spinning_code;\n'
                '\t\tflush_dcache_range((ulong)slot & ~63UL, ((ulong)slot & ~63UL) + 64);\n'
                '\t\tprintf("WINPROBE QEMU CPU%d parked at %x\\n", n, (u32)(uintptr_t)&parking[n]);\n\t}\n')
    return text


def build(work, name, acpi):
    source, obj = work / f'src-{name}', work / f'obj-{name}'
    (source / 'cmd').mkdir(parents=True)
    (obj / 'cmd').mkdir(parents=True)
    for folder in (Path('.'), Path('cmd')):
        for original in (ORIGINAL / folder).iterdir():
            dst = source / folder / original.name
            if dst == source / 'cmd' or dst == source / 'cmd/mocha_winacpi.c':
                continue
            dst.symlink_to(OLD / 'usb_boot.c' if dst == source / 'cmd/mocha_winprobe.c' else original)
    (source / 'cmd/mocha_winacpi.c').write_text(acpi)
    (obj / 'cmd/mocha_winprobe_disk.gz').touch()
    shutil.copyfile(OLD / 'firmware-usb/.config', obj / '.config')
    usr = PROJECT / '.deps/sysroot/usr'
    env = dict(os.environ, PATH=str(usr / 'bin') + ':' + os.environ['PATH'],
               LD_LIBRARY_PATH=str(usr / 'lib/x86_64-linux-gnu'), SOURCE_DATE_EPOCH=BUILD_EPOCH)
    make = ['make', '-C', str(source), f'O={obj}', 'CROSS_COMPILE=arm-linux-gnueabihf-',
            'KCFLAGS=-DCFG_PRAM=0x38400', '-j4']
    (HERE / 'logs').mkdir(exist_ok=True)
    with (HERE / 'logs' / f'fw-{name}-build.log').open('w') as log:
        for target in ('olddefconfig', 'u-boot.bin'):
            subprocess.run(make + [target], env=env, check=True, stdout=log, stderr=subprocess.STDOUT)
    out = HERE / f'fw-{name}'
    out.mkdir(exist_ok=True)
    shutil.copyfile(obj / 'u-boot.bin', out / 'u-boot.bin')
    raw = (out / 'u-boot.bin').read_bytes()
    return dict(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw), acpi_source_sha256=hashlib.sha256(acpi.encode()).hexdigest(),
                has_GTDT_string=b'GTDT' in raw, has_CSRT_string=b'CSRT' in raw, has_csrt_body=csrt_body() in raw)


# U-Boot embeds its build time. The single-CPU firmwares used on 2026-12-20 (0b078580..., 8b918bed...) were
# built without a fixed time and were overwritten by the first four-CPU build; from here on the time is fixed.
BUILD_EPOCH = '1480000000'


def main():
    pins = {str(p.relative_to(PROJECT)): sha(p) for p in PINS}
    snapshot = (OLD / 'firmware-src/cmd/mocha_winacpi.c').read_text()
    with tempfile.TemporaryDirectory(prefix='mocha-halext-fw-', dir='/var/tmp') as tmp:
        work = Path(tmp)
        result = dict(pinned=pins, reference_firmware_sha256=sha(OLD / 'firmware-usb/u-boot.bin'),
                      csrt_body_hex=csrt_body().hex(),
                      ctl=build(work, 'ctl', snapshot), csrt=build(work, 'csrt', csrt_source(snapshot)))
        result['ctl4'] = build(work, 'ctl4', smp4_source(snapshot, work))
        result['csrt4'] = build(work, 'csrt4', smp4_source(csrt_source(snapshot), work))
        result['park'] = dict(source_sha256=sha(HERE / 'park.S'), boot_sha256=sha(HERE / 'park-boot.bin'),
                              loop_bytes=len(park(work)[1]), load_address=hex(PARK_BASE))

    if not (result['ctl']['has_GTDT_string'] and not result['ctl']['has_csrt_body'] and
            result['csrt']['has_csrt_body'] and result['csrt']['has_CSRT_string'] and
            result['ctl4']['has_GTDT_string'] and not result['ctl4']['has_csrt_body'] and
            result['csrt4']['has_csrt_body']):
        raise SystemExit(f'FAIL: table markers: {result}')
    (HERE / 'firmware.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
