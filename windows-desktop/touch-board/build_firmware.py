#!/usr/bin/env python3
"""Build current Mocha firmware for the 0.2.0.10 RAM WinPE or portrait SD desktop."""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from build_sd_diagnostic import (BASE, BOARD, BOARD_DSDT_SHA, FASTBOOT_MAX_DOWNLOAD, OBJECTS,
                                 PAGE, ROOT, SOURCE, USR, WRAP, board_pe_objects, compile_object,
                                 require, run, sha)
from build_sdport_firmware import ROUTE, board_acpi
# Only the disposable overlay staging and two-property DT delta are shared.
# The active storage objects, sources and reference binaries are selected below.
from build_sd_touch import CORE, DRIVERS, EFI, device_tree, stage
from board_namespace import join
from release_inputs import RELEASE_ROOTS, frozen_source, release_source, windows_payload
from pack_winpe import DISK_SIZE, copy_span, digest, pack, regular

PIO = BASE / 'pio-1m'
LOGO = PIO / 'boot-logo'
DESKTOP = LOGO / 'mocha15035-sd-windows-logo-portrait-ramboot.img'
DESKTOP_SHA = 'cd9bef014eee65238b9d9f52ed67d0b3cc2d578974e93052262aefb390af7bbe'
WINPE = Path('/var/tmp/mocha-7813-miniport-etw-v10-1000/desktop-7813-miniport-etw-v10.img')
WINPE_SHA = '3da86dfc5f1d0dabbafd5a417908d596a6fa8a6f6ef19a7c2f10986ffe1517bc'
OLD_OFFSET = 948224
DTB_SHA = 'd8a9f5049e1bd7b864b931de72745ab822704c17b148a6f04afcdfcef0514f54'
CARD_SHA = 'd42749576ca27bc5861a466dd99a7018a5d1c2eb9bd8be951dd03b4ab9a359b0'
TOUCH_FLAGS = ('-DCONFIG_MOCHA_TOUCH=1', '-DCONFIG_MOCHA_TOUCH_BOARD=1')
TOUCH_CONFIG = '\nCONFIG_MOCHA_TOUCH=y\nCONFIG_MOCHA_TOUCH_BOARD=y\n'
OUTPUT = PIO / 'touch-current'


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')


def replace(inputs, old, new):
    require(inputs.count(str(old)) == 1, f'Need one link input {old}')
    inputs[inputs.index(str(old))] = str(new)


def link(work, inputs, name, extra_wrap):
    # Use the committed link order and original options but keep all writable
    # outputs (including map and ELF) within this build's private directory.
    args = shlex.split((BOARD / '.u-boot.cmd').read_text().split(';')[1])
    flags = args[:args.index('arch/arm/cpu/armv7/start.o')]
    flags[flags.index('-o') + 1] = work / (name + '.elf')
    require(not any(str(flag).startswith('-Map') for flag in flags), 'Unexpected linker map option')
    require(inputs[0] == 'arch/arm/cpu/armv7/start.o' and inputs[-2:] == ['arch/arm/lib/eabi_compat.o', 'arch/arm/lib/lib.a'],
            'Unexpected ARM start or end objects')
    run([flags[0], *(f'--wrap={s}' for s in (*WRAP, *extra_wrap)), *flags[1:], inputs[0], '--whole-archive',
         *inputs[1:-2], '--no-whole-archive', *inputs[-2:]])
    objcopy = shlex.split((BOARD / '.u-boot-nodtb.bin.cmd').read_text().split(' := ', 1)[1])
    run([*objcopy[:-2], work / (name + '.elf'), work / (name + '.bin')])
    text = run([USR / 'bin/arm-linux-gnueabihf-nm', '-n', '--defined-only', work / (name + '.elf')])
    return {p[2]: int(p[0], 16) for line in text.splitlines() if len(p := line.split()) == 3}


def record_symbols(work, bundle, binary, symbols):
    table = bundle / 'firmware.nm'
    table.write_text(run([USR / 'bin/arm-linux-gnueabihf-nm', '-n', '--defined-only', work / 'firmware.elf']))
    return dict(file=table.name, sha256=sha(table), elf_start=hex(symbols['_start']), image_code_offset=PAGE,
                linked_binary_bytes=binary.stat().st_size, elf_sha256=sha(work / 'firmware.elf'))


def inputs_for(work, mode):
    inputs = [line[5:] for line in (OBJECTS / 'sd-windows.map').read_text().splitlines()
              if line.startswith('LOAD ') and line.endswith(('.o', '.a'))]
    if mode == 'desktop':
        aml = board_acpi(work)
        for name, recipe, source in [('acpi', 'common/.main.o.cmd', work / 'acpi.c'),
                                      ('windows', 'common/.main.o.cmd', ROUTE / 'windows.c'),
                                      ('efi_device_path', 'lib/efi_loader/.efi_device_path.o.cmd', ROUTE / 'efi_device_path.c')]:
            target = work / (name + '.o')
            compile_object(recipe, source, target)
            replace(inputs, OBJECTS / target.name, target)
        sys.path.insert(0, str(LOGO))
        from prepare_pixels import prepare
        prepare(work / 'boot_logo_pixels.h')
        compile_object('common/.main.o.cmd', LOGO / 'boot_logo.c', work / 'boot_logo.o',
                       ('-I' + str(work), '-DMOCHA_WRAP_WINDOWS_DISPATCH', '-Werror'))
        inputs.insert(inputs.index(str(work / 'windows.o')) + 1, str(work / 'boot_logo.o'))
        return inputs, ('do_bootefi_exec',), aml
    aml = board_pe_objects(work, inputs)
    compile_object('common/.main.o.cmd', HERE.parent / 'sd_diagnostic.c', work / 'diagnostic.o',
                   ('-DMOCHA_SD_BOARD_PE', '-Werror'))
    for name in ('blkmap', 'blkmap_helper'):
        compile_object('drivers/block/.blk-uclass.o.cmd', SOURCE / f'drivers/block/{name}.c',
                       work / (name + '.o'), ('-DCONFIG_BLKMAP=1',))
    # Its contents come from the caller's RAM GPT. Reserve the full original
    # PROGBITS section at link time so every following address/relocation is real.
    asm = work / 'media.S'
    asm.write_text('.section .data.mocha_diag_disk,"aw",%progbits\n.balign 4096\n.global diagnostic_media, diagnostic_media_end\n'
                   f'diagnostic_media:\n.space {DISK_SIZE}\ndiagnostic_media_end:\n')
    compile_object('arch/arm/lib/.crt0.o.cmd', asm, work / 'media.o')
    i = inputs.index(str(OBJECTS / 'windows.o'))
    inputs[i:i+1] = [str(work / (s + '.o')) for s in ('diagnostic', 'blkmap', 'blkmap_helper', 'media')]
    return inputs, (), aml


def compile_namespace(work, inputs, aml, mode, touch):
    joined = join(work, aml, mode, touch)
    compile_object('common/.main.o.cmd', work / 'board-namespace.c', work / 'acpi.o')
    require(inputs.count(str(work / 'acpi.o')) == 1, 'Unlinked current board ACPI')
    return joined


def staged_sources(work, efi):
    sources = [efi / (name + '.c') for name in (*CORE, *DRIVERS)]
    sources.extend(efi / name for name in ('mocha_touch.h', 'mocha_touch_hw.h', 'mocha_touch_platform.h'))
    sources.append(work / 'src/arch/arm/dts/mocha_touch_platform.dtsi')
    return {p.name: sha(p) for p in sources}


def compile_efi(work, inputs):
    efi = stage(work)
    dtb = device_tree(work, work / 'src/arch/arm/dts')
    out = work / EFI
    out.mkdir(parents=True)
    # Keep the existing FADT/RSDT/XSDT installer. The opt-in, probe-gated
    # SSDT path is unused because MTCH is already in the primary board DSDT.
    flags = (*TOUCH_FLAGS, '-I' + str(efi), '-Werror')
    for name in (*CORE, *DRIVERS):
        ref = name if name in CORE else 'efi_var_common'
        target = out / (name + '.o')
        compile_object(EFI / ('.' + ref + '.o.cmd'), efi / (name + '.c'), target, flags)
        if name in CORE:
            old = (OBJECTS if name == 'efi_runtime' else EFI) / (name + '.o')
            replace(inputs, old, target)
    i = inputs.index(str(out / 'efi_runtime.o')) + 1
    inputs[i:i] = [str(out / (s + '.o')) for s in DRIVERS]
    (work / '.config').write_text((BOARD / '.config').read_text() + TOUCH_CONFIG)
    return dtb, staged_sources(work, efi)


def package_parts(image, binary, symbols, dtb, mode):
    start = symbols['_start']
    n = binary.stat().st_size
    with image.open('rb') as f:
        header = bytearray(f.read(PAGE))
    _, _, rd, _, second, _, _, page, version = struct.unpack_from('<9I', header, 8)
    require(header[:8] == b'ANDROID!' and (rd, second, page, version) == (0, 0, PAGE, 0), 'Unexpected boot header')
    payload_size = n + dtb.stat().st_size
    require(PAGE + payload_size + (-payload_size % PAGE) <= FASTBOOT_MAX_DOWNLOAD, 'Exceeds board download limit')
    stack = symbols['winprobe_early_stack_top']
    require(start == 0x80a00000 and start < stack - 0x40000 < stack <= symbols['__image_copy_end'] and
            start + n == symbols['_end'] and max(symbols['__bss_end'], start + payload_size) < 0xf1f00000,
            'Entry, early stack, image or reserved RAM bounds')
    struct.pack_into('<I', header, 8, payload_size)
    tail = dtb.read_bytes() + bytes(-payload_size % PAGE)
    if mode == 'desktop':
        return bytes(header) + binary.read_bytes() + tail, b''
    low, high = symbols['diagnostic_media'], symbols['diagnostic_media_end']
    require(high - low == DISK_SIZE and low % 4096 == 0 and (stack <= low or stack - 0x40000 >= high), 'RAM GPT overlap')
    with binary.open('rb') as f:
        prefix = bytes(header) + f.read(low - start)
        f.seek(high - start)
        suffix = f.read() + tail
    return prefix, suffix


def control(work, image, inputs, wrappers, aml, mode):
    compile_namespace(work, inputs, aml, mode, False)
    symbols = link(work, inputs, 'control', wrappers)
    prefix, suffix = package_parts(image, work / 'control.bin', symbols, BASE / 'mocha-sdmmc3.dtb', mode)
    with image.open('rb') as f:
        require(f.read(len(prefix)) == prefix, 'Reference relink has different prefix')
        if mode == 'winpe':
            require(len(prefix) == OLD_OFFSET, 'Reference RAM GPT offset mismatch')
            f.seek(DISK_SIZE, os.SEEK_CUR)
        require(f.read() == suffix, 'Reference relink has different suffix')
    return dict(reference=image.name, reference_sha256=sha(image), exterior_byte_match=True,
                reference_disk_offset=OLD_OFFSET if mode == 'winpe' else None,
                control_prefix_sha256=digest(prefix), control_suffix_sha256=digest(suffix) if suffix else None)


def build(work, bundle, mode, image, parts_only=False, revision=None):
    payload = windows_payload(RELEASE_ROOTS[6]/'serviced') if revision == 6 else None
    require(not parts_only or mode == 'winpe', 'Only RAM WinPE has replaceable disk parts')
    require(sha(regular(image)) == (WINPE_SHA if mode == 'winpe' else DESKTOP_SHA), 'Selected baseline hash differs')
    require(sha(OBJECTS / 'sd-windows.o') == CARD_SHA and sha(BASE / 'mocha-sdmmc3.dtb') == DTB_SHA,
            'Physical SD policy object or board DT differs')
    inputs, wrappers, aml = inputs_for(work, mode)
    require(digest(aml) == BOARD_DSDT_SHA, 'Unexpected board namespace')
    proof = control(work, image, inputs, wrappers, aml, mode)
    print(f'{mode} baseline byte comparison passed', flush=True)
    joined = compile_namespace(work, inputs, aml, mode, True)
    dtb, staged = compile_efi(work, inputs)
    if revision is not None:
        proof.update(revision=revision, source_list_sha256=release_source(revision, staged))
    if payload:
        proof['paired_winpe'] = payload
    symbols = link(work, inputs, 'firmware', wrappers)
    (work / 'u-boot').symlink_to(work / 'firmware.elf')
    binary = work / 'firmware.bin'
    prefix, suffix = package_parts(image, binary, symbols, dtb, mode)
    from board_checks import verify
    proof.update(verify(work, mode, symbols, binary, joined, revision))
    from handoff_check import check as check_handoff
    installed, handoff = check_handoff(work, mode, dtb, joined, revision)
    (bundle / 'installed-dsdt.aml').write_bytes(installed)
    write_json(bundle / 'board-handoff.json', handoff)
    for source, name in [(dtb, 'board-touch.dtb'), (work / 'SDC3.aml', 'board-touch.aml'), (work / 'namespace.dsl', 'board-touch.dsl')]:
        shutil.copyfile(source, bundle / name)
    proof.update(mode=mode, dtb_sha256=sha(dtb), dsdt_sha256=digest(joined), board_aml_bytes=len(aml),
                 final_aml_bytes=len(joined), dtb_offset=PAGE + binary.stat().st_size, card_policy_sha256=CARD_SHA,
                 staged_source_sha256=staged, symbols=record_symbols(work, bundle, binary, symbols), hardware_tested=False)
    if mode == 'winpe':
        (bundle / 'firmware-prefix.bin').write_bytes(prefix)
        (bundle / 'firmware-suffix.bin').write_bytes(suffix)
        layout = dict(format='mocha-winpe-touch-parts-v1', page_bytes=PAGE, disk_offset=len(prefix), disk_bytes=DISK_SIZE,
                      suffix_offset=len(prefix) + DISK_SIZE, suffix_bytes=len(suffix), prefix_sha256=digest(prefix),
                      suffix_sha256=digest(suffix), image_bytes=len(prefix) + DISK_SIZE + len(suffix))
        write_json(bundle / 'layout.json', layout)
        disk = work / 'baseline-ram-gpt.bin'
        with image.open('rb') as f, (open(os.devnull, 'wb') if parts_only else disk.open('xb')) as out:
            original_disk_hash = copy_span(f, out, OLD_OFFSET, DISK_SIZE)
        proof.update(disk_sha256=original_disk_hash, layout=layout)
        if not parts_only:
            name = 'mocha15035-ram-winpe-v10-touch.img'
            packed = pack(bundle, disk, bundle / name)
            require(packed['disk_sha256'] == original_disk_hash, 'RAM GPT changed during packaging')
            proof.update(packed, image=name, original_ram_gpt_byte_identical=True)
    else:
        name = 'mocha15035-sd-desktop-portrait-touch.img'
        (bundle / name).write_bytes(prefix)
        proof.update(image=name, image_bytes=len(prefix), image_sha256=digest(prefix))
    write_json(bundle / 'verification.json', proof)
    return proof


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('winpe', 'desktop'))
    p.add_argument('--baseline', type=Path, help='Pinned baseline in a different location')
    p.add_argument('--revision', type=int, choices=RELEASE_ROOTS, help='Build the frozen firmware parts for this RAM PE revision')
    p.add_argument('--out', type=Path, help='New output directory')
    p.add_argument('--parts-only', action='store_true', help='Publish only firmware parts for a separately serviced RAM PE')
    p.add_argument('--keep-work', type=Path, help='Keep build objects and ELF in a new directory')
    a = p.parse_args()
    if a.revision and a.mode != 'winpe':
        p.error('Use windows-desktop/avwifi-board/build_board.py --revision for TF desktop releases')
    if a.revision is not None:
        frozen_source(a.revision)
    default = RELEASE_ROOTS[a.revision]/'pe-firmware' if a.revision else OUTPUT/a.mode
    dest = (a.out or default).absolute()
    require(not os.path.lexists(dest), f'Output already exists: {dest}')
    dest.parent.mkdir(parents=True, exist_ok=True)
    image = a.baseline or (WINPE if a.mode == 'winpe' else DESKTOP)
    with tempfile.TemporaryDirectory(prefix='mocha-board-touch-') as scratch, tempfile.TemporaryDirectory(dir=dest.parent) as stage_dir:
        work = Path(scratch)
        if a.keep_work:
            work = a.keep_work.absolute()
            work.mkdir()
        bundle = Path(stage_dir) / 'bundle'
        bundle.mkdir()
        proof = build(work, bundle, a.mode, image, a.parts_only or a.revision is not None, a.revision)
        require(not os.path.lexists(dest), f'Output appeared during build: {dest}')
        bundle.rename(dest)
    output = dest / proof.get('image', 'verification.json')
    print(output, sha(output), flush=True)


if __name__ == '__main__':
    main()
