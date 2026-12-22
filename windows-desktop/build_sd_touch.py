#!/usr/bin/env python3
"""Relink a verified external-SD/PCC2 startup with the Mocha board digitizer."""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from build_sd_diagnostic import (BASE, BOARD, ENV, HERE, OBJECTS, PAGE, ROOT, SOURCE, USR,
                                 compile_object, original_link, require, run, sha)

TOUCH = ROOT / 'touch-efi'
PCC2 = BASE / 'pcc2-input/mocha15035-sd-wp-pin-ramboot.json'
VIEW = ROOT / 'build/win15035-qemu/ntfs-0ed-audit/crashcontrol-overlay'
NAME = 'mocha15035-sd-touch-ramboot.img'
EFI = Path('lib/efi_loader')
CORE = ('efi_setup', 'efi_var_common', 'efi_variable', 'efi_runtime')
DRIVERS = ('mocha_touch', 'mocha_touch_map', 'mocha_touch_platform', 'mocha_touch_packet', 'mocha_touch_decoder')
DEFINES = ('-DCONFIG_MOCHA_TOUCH=1', '-DCONFIG_MOCHA_TOUCH_BOARD=1', '-DCONFIG_MOCHA_TOUCH_ACPI_SOURCE=1')


def local_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reconstruct(work, manifest, view):
    record = json.loads(manifest.read_text())
    folder = manifest.parent
    image = folder / record['firmware']
    require(image.is_file() and image.resolve().parent == folder and sha(image) == record['image_sha256'],
            'Selected firmware does not match its storage record')
    require(record['boot_source'] == 'physical-sdmmc3' and record['wp_input']['pin'] == 'PCC2' and
            record['sd_write_check']['restore_before_efi'], 'Expected the verified SDMMC3/PCC2 storage recipe')
    require(sha(view/'sector-manifest.json') == record['sector_manifest_sha256'] and
            sha(view/'crashcontrol_read_view.h') == record['view_header_sha256'], 'Storage read view has changed')
    storage = local_module('selected_sd_recipe', HERE/'build_sd_crash_params.py')
    private = work/'storage-src'
    private.mkdir()
    sources = {}
    for name in ('sd_wp_pin.c', 'sd_writable.c', 'sd_crash_params.c'):
        selected = folder/name
        if name != 'sd_wp_pin.c' and not selected.exists():
            selected = HERE/name
        require(selected.is_file(), f'Missing storage input {selected}')
        shutil.copyfile(selected, private/name)
        sources[name] = sha(private/name)
    storage.HERE = private
    inputs = []
    wrappers = []

    def capture_link(scratch, paths, name, extra_wrap=()):
        original_link(scratch, paths, name, extra_wrap)
        if name != 'baseline':
            require(not inputs, 'Unexpected second final storage link')
            wrappers.extend(extra_wrap)
            for path in paths:
                obj = Path(path)
                if obj.is_relative_to(scratch):
                    obj = Path(shutil.copyfile(obj, work/obj.name))
                inputs.append(str(obj))

    # Preserve the input objects before the original recipe releases its own temporary directory.
    storage.original_link = capture_link
    with contextlib.redirect_stdout(io.StringIO()):
        storage.build(view, work/'control', writable=True, wp_pin=True)
    control = work/'control/mocha15035-sd-wp-pin-ramboot.img'
    require(inputs and wrappers == ['start_windows'] and control.read_bytes() == image.read_bytes(),
            'Storage reconstruction differs from the selected image. Check its frozen source inputs.')
    require(sha(BASE/'mocha-sdmmc3.dtb') == record['dtb_sha256'], 'Unexpected storage control tree')
    return inputs, wrappers, image, sources


def stage(work):
    tree = work/'src'
    overlay = local_module('board_touch_overlay', TOUCH/'apply.py')
    files = [EFI/'Kconfig', EFI/'Makefile', 'cmd/Makefile', overlay.BOARD_DTS, *(EFI/(s+'.c') for s in CORE)]
    for rel in files:
        target = tree/rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SOURCE/rel, target)
    overlay.apply(tree, 'board')
    return tree/EFI


def device_tree(work, staged):
    dtc = BOARD/'scripts/dtc/dtc'
    get, put = (USR/'bin'/s for s in ('fdtget', 'fdtput'))
    original = BASE/'mocha-sdmmc3.dtb'
    dtb = work/'sd-touch.dtb'
    base = run([dtc, '-q', '-I', 'dtb', '-O', 'dts', original])
    anchor = '	gpio@6000d000 {'
    require(base.count(anchor) == 1, 'Unexpected root GPIO on stored SD control tree')
    src = work/'board.dts'
    src.write_text('#include <dt-bindings/gpio/gpio.h>\n#include <dt-bindings/gpio/tegra-gpio.h>\n' +
                   base.replace(anchor, '\tgpio: gpio@6000d000 {') + '\n#include "mocha_touch_platform.dtsi"\n')
    plain = work/'board.pre.dts'
    run(['cc', '-E', '-P', '-x', 'assembler-with-cpp', '-nostdinc', '-undef', '-D__DTS__',
         '-I'+str(SOURCE/'dts/upstream/include'), '-I'+str(SOURCE/'include'), '-I'+str(staged), src, '-o', plain])
    run([dtc, '-q', '-q', '-I', 'dts', '-O', 'dtb', '-o', dtb, plain])
    owner, master = '/mocha-touch-firmware', '/i2c@7000c700'
    def prop(path, key, kind='s'):
        return run([get, '-t', kind, dtb, path, key]).split()
    gpio = prop('/gpio@6000d000', 'phandle', 'u')
    car = prop('/clock@60006000', 'phandle', 'u')
    require(prop(owner, 'compatible') == ['xiaomi,mocha-touch-firmware'] and
            prop(owner, 'reset-gpios', 'u') == gpio + ['84','1'] and prop(owner, 'irq-gpios', 'u') == gpio + ['143','1'] and
            prop(master, 'status') == ['disabled'] and prop(master, 'clock-frequency', 'u') == ['400000'] and
            prop(master,'clocks','u') == prop(master,'resets','u') == car + ['103'], 'Wrong hardware ownership')
    require(prop('/sdhci@700b0400','status') == ['okay'] and prop('/sdhci@700b0600','status') == ['disabled'],
            'External SD controller or internal eMMC status changed')
    # Normalize both flattened trees after removing exactly the two additions. This includes USB, memory and aliases.
    stripped = work/'sd-roundtrip.dtb'
    shutil.copyfile(dtb, stripped)
    run([put, '-r', stripped, owner]); run([put, '-d', stripped, master, 'clock-frequency'])
    for path in (original, stripped):
        run([dtc,'-q','-s','-I','dtb','-O','dtb','-o',work/(path.stem+'.sorted'),path])
    require((work/(original.stem+'.sorted')).read_bytes() == (work/(stripped.stem+'.sorted')).read_bytes(),
            'Device tree contains another change outside the touch additions')
    return dtb


def replace_input(inputs, old, new):
    require(inputs.count(str(old)) == 1, f'Expected exactly one board object {old}')
    inputs[inputs.index(str(old))] = str(new)


def compile_touch(work, inputs, staged):
    out = work/EFI
    out.mkdir(parents=True)
    flags = (*DEFINES, '-I'+str(staged), '-I'+str(work))
    for name in (*CORE, *DRIVERS):
        ref = name if name in CORE else 'efi_var_common'
        target = out/(name+'.o')
        compile_object(str(EFI/('.'+ref+'.o.cmd')), staged/(name+'.c'), target, flags)
        if name in CORE:
            replace_input(inputs, (OBJECTS if name == 'efi_runtime' else EFI)/(name+'.o'), target)
    i = inputs.index(str(out/'efi_runtime.o'))
    inputs[i+1:i+1] = [str(out/(name+'.o')) for name in DRIVERS]
    generated = work/'mocha_touch_source_generated'
    run([ROOT/'.deps/acpica/usr/bin/iasl', '-we', '-tc', '-p', generated, TOUCH/'overlay/mocha_touch_source.asl'])
    generated.with_suffix('.hex').rename(generated.with_suffix('.c'))
    aml = generated.with_suffix('.aml')
    compile_object('common/.main.o.cmd', OBJECTS/'acpi.c', work/'touch-acpi.o', flags)
    replace_input(inputs, OBJECTS/'acpi.o', work/'touch-acpi.o')
    compile_object('common/.main.o.cmd', HERE/'sd_touch_probe.c', work/'touch-probe.o', (*flags,'-Werror'))
    inputs.insert(inputs.index(str(work/'touch-acpi.o')) + 1, str(work/'touch-probe.o'))
    return aml


def package(code, dtb, image):
    payload = code.read_bytes() + dtb.read_bytes()
    header = bytearray(image.read_bytes()[:PAGE])
    require(header[:8] == b'ANDROID!' and struct.unpack_from('<I', header, 36)[0] == PAGE and
            struct.unpack_from('<I', header, 16)[0] == 0, 'Unexpected native board header or ramdisk')
    struct.pack_into('<I', header, 8, len(payload))
    return bytes(header) + payload + bytes(-len(payload) % PAGE)


def build(manifest, view):
    manifest = manifest.resolve(strict=True)
    require(manifest.is_file() and manifest.is_relative_to(BASE), 'Select a storage record from the board build')
    with tempfile.TemporaryDirectory(prefix='mocha-sd-touch-') as scratch:
        work = Path(scratch)
        inputs, wrap, image, sources = reconstruct(work, manifest, view.resolve(strict=True))
        efi = stage(work)
        dtb = device_tree(work, work/'src/arch/arm/dts')
        aml = compile_touch(work, inputs, efi)
        original_link(work, inputs, 'combined', [*wrap,'winprobe_install_acpi'])
        code = work/'combined.bin'
        packed = package(code, dtb, image)
        (work/'u-boot').symlink_to(work/'combined.elf')
        (work/'.config').write_text((BOARD/'.config').read_text() + '\n' + '\n'.join(s[2:-2]+'=y' for s in DEFINES) + '\n')
        pyenv = dict(ENV, PYTHONDONTWRITEBYTECODE='1', PYTHONPATH=str(USR/'lib/python3/dist-packages'))
        audit = subprocess.check_output([sys.executable, TOUCH/'tests/audit.py', work], text=True, env=pyenv).strip()
        result = subprocess.check_output([sys.executable, HERE/'verify_sd_touch.py', work], text=True, env=pyenv)
        proof = dict(firmware=NAME, bytes=len(packed), sha256=hashlib.sha256(packed).hexdigest(),
                     storage_record=str(manifest.relative_to(ROOT)), storage_sha256=sha(image),
                     storage_control_byte_identical=True, frozen_storage_sources=sources,
                     dtb_sha256=sha(dtb), dtb_offset=PAGE+code.stat().st_size,
                     sd_dsdt_sha256=sha(OBJECTS/'sdmmc3.aml'), touch_ssdt_sha256=sha(aml),
                     resident_audit=audit, verification=json.loads(result), hardware_tested=False)
        output = BASE/'sd-touch'/proof['storage_sha256'][:12]
        output.parent.mkdir(parents=True, exist_ok=True)
        if output.exists():
            require((output/NAME).read_bytes() == packed and json.loads((output/'verification.json').read_text()) == proof,
                    f'Existing result differs at {output}')
        else:
            with tempfile.TemporaryDirectory(dir=output.parent) as temp:
                bundle = Path(temp)/'bundle'
                bundle.mkdir()
                (bundle/NAME).write_bytes(packed)
                (bundle/'verification.json').write_text(json.dumps(proof,indent=2)+'\n')
                try:
                    bundle.rename(output)
                except OSError:
                    if not output.is_dir() or not (output/NAME).is_file() or not (output/'verification.json').is_file():
                        raise
                    require((output/NAME).read_bytes() == packed and json.loads((output/'verification.json').read_text()) == proof,
                            f'Concurrent build differs at {output}')
        print(output/NAME, proof['sha256'], audit, sep='\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--storage-manifest', type=Path, default=PCC2, help='PCC2 firmware manifest with frozen source alongside')
    parser.add_argument('--view', type=Path, default=VIEW, help='matching crash-control read view')
    args = parser.parse_args()
    build(args.storage_manifest, args.view)
