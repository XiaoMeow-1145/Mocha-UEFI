#!/usr/bin/env python3
"""Build a RAM-only Mocha board image around the verified Windows desktop disk."""
import argparse
import hashlib
from importlib import import_module
import json
import mmap
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

media = import_module('make-media')
ROOT = media.ROOT
USR = ROOT / '.deps/sysroot/usr'
TEMPLATE = ROOT / 'desktop-boot/mocha-fastboot-v0.header'
TEMPLATE_SHA = '8f48fa625ad8652f3f83469b9c6f15e75f2c11b9f9de246578d3d69d7032ddec'
OUT = ROOT / 'build/mocha-winpe-desktop'
PAGE = 2048


def check_board(config, with_touch, native_acpi):
    lines = set(config.read_text().splitlines())
    enabled = ('ENV_IS_NOWHERE', 'EFI_VARIABLE_NO_STORE', 'MOCHA_WINPROBE_FB32',
               'MOCHA_WINPROBE_RUNTIME_MAP', 'MOCHA_WINPROBE_RUNTIME_FB', 'CMD_MOCHA_WINPROBE')
    disabled = ('MMC_SDHCI_TEGRA', 'CMD_MMC', 'USB_STORAGE', 'FASTBOOT_FLASH',
                'CMD_EBTUPDATE', 'EFI_VARIABLE_FILE_STORE', 'ENV_IS_IN_MMC')
    expected = {f'CONFIG_{name}=y' for name in enabled}
    expected.update(f'# CONFIG_{name} is not set' for name in disabled)
    expected.add('CONFIG_BOOTCOMMAND="winprobe acpi-timer"')
    media.require(expected <= lines, f'Unexpected board configuration: {sorted(expected - lines)}')
    media.require('CONFIG_MOCHA_WINPROBE_USB1=y' not in lines, 'Unexpected OTG build configuration')
    media.require(('CONFIG_MOCHA_TOUCH_BOARD=y' in lines) == with_touch, 'Wrong board touch profile')
    media.require('CONFIG_MOCHA_TOUCH_QEMU=y' not in lines, 'Synthetic input enabled in board firmware')
    media.require(('CONFIG_MOCHA_TOUCH_ACPI_SOURCE=y' in lines) == native_acpi, 'Wrong native touch ACPI profile')


def build(work, disk, self_check, with_touch, native_acpi=False):
    media.require(media.sha(TEMPLATE) == TEMPLATE_SHA, 'Board header template digest changed')
    disk_sha = media.sha(disk)
    if not self_check:
        manifest = json.loads(disk.with_suffix('.json').read_text())
        media.require(disk_sha == manifest['gzip_sha256'] and manifest['raw_bytes'] == 256 * media.MIB,
                      'Desktop disk digest or size differs from its WIM verification record')
        native_acpi = manifest.get('input_profile') == 'native-vhf'
        additions = manifest['system32_additions']
        media.require('MochaDesktop.exe' in additions, 'MochaDesktop.exe missing from verified media')
        if native_acpi:
            driver = manifest['native_driver']
            media.require('MochaTouch.exe' not in additions and driver['inf'] in driver['files'] and
                          any(name.lower().endswith('.sys') for name in driver['files']),
                          'Expected exclusive native digitizer driver profile')
        else:
            media.require('MochaTouch.exe' in additions, 'MochaTouch.exe missing from verified media')
    env = dict(os.environ, PATH=f"{ROOT}/.deps/acpica/usr/bin:{USR}/bin:{os.environ['PATH']}",
               LD_LIBRARY_PATH=f'{USR}/lib/x86_64-linux-gnu:{USR}/lib', SWIG_LIB=f'{USR}/share/swig4.0',
               PYTHONPATH=f'{USR}/lib/python3/dist-packages', PYTHONDONTWRITEBYTECODE='1',
               LC_ALL='C', SOURCE_DATE_EPOCH='1761264000')
    src, board = work / 'src', work / 'out/mocha'
    base_config = ROOT / 'winprobe-acpi-fb32-runtime-fb.config'
    make = ['make', '-j6', f'BUILD={work / "build"}', f'UBOOT={src}',
            f'WINPROBE_OUT={board.parent}', f'WINPROBE_DISK={disk}',
            f'CROSS_COMPILE={USR}/bin/arm-linux-gnueabihf-', 'PYTHON=/usr/bin/python3']
    commands = [[*make, str(src / '.source')]]
    fragment = base_config
    if with_touch:
        firmware = ROOT / 'touch-efi'
        fragment = work / 'desktop.config'
        text = base_config.read_text().rstrip() + '\n' + (firmware / 'configs/board.config').read_text()
        if native_acpi:
            text += '\nCONFIG_MOCHA_TOUCH_ACPI_SOURCE=y\n'
        fragment.write_text(text)
        commands.append(['/usr/bin/python3', firmware / 'apply.py', '--tree', src, '--profile', 'board'])
    commands.append([*make, f'WINPROBE_EXTRA_CONFIG={fragment}', 'winprobe-mocha'])
    log = work / 'compile.log'
    with log.open('w') as stream:
        for cmd in commands:
            result = subprocess.run(cmd, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT)
            if result.returncode:
                stream.flush()
                lines = log.read_text(errors='replace').splitlines()
                errors = [line for line in lines if 'error:' in line.lower() or 'undefined reference' in line]
                raise RuntimeError('\n'.join(errors[-16:] + lines[-40:]))
    check_board(board / '.config', with_touch, native_acpi)
    raw = board / 'u-boot-dtb.bin'
    dtb = board / 'arch/arm/dts/tegra124-xiaomi-mocha.dtb'
    for kind, node, prop, expected in [('s', '/', 'compatible', 'xiaomi,mocha nvidia,tegra124'),
                                      ('x', '/memory', 'reg', '80000000 80000000'),
                                      ('s', '/host1x@50000000/dsi@54300000/panel@0', 'compatible', 'sharp,lq079l1sx01')]:
        actual = subprocess.check_output([USR / 'bin/fdtget', '-t', kind, dtb, node, prop], env=env, text=True).strip()
        media.require(actual == expected, f'Unexpected {node} {prop}: {actual}')
    runtime_symbols = {}
    if with_touch:
        fdtget = USR / 'bin/fdtget'
        def integers(node, prop):
            output = subprocess.check_output([fdtget, '-t', 'x', dtb, node, prop], env=env, text=True)
            return tuple(int(word, 16) for word in output.split())

        owner = '/mocha-touch-firmware'
        gpio, = integers('/gpio@6000d000', 'phandle')
        media.require(integers(owner, 'reset-gpios') == (gpio, 84, 1), 'Unexpected touch reset GPIO')
        media.require(integers(owner, 'irq-gpios') == (gpio, 143, 1), 'Unexpected touch interrupt GPIO')
        media.require(integers('/i2c@7000c700', 'clock-frequency') == (400000,), 'Unexpected I2C4 clock')
        status = subprocess.check_output([fdtget, '-t', 's', dtb, '/i2c@7000c700', 'status'], env=env, text=True)
        media.require(status.strip() == 'disabled', 'Firmware touch transport requires exclusive I2C4 access')
        listing = subprocess.check_output([USR / 'bin/arm-linux-gnueabihf-nm', '-n', board / 'u-boot'], env=env, text=True)
        symbols = {parts[2]: int(parts[0], 16) for line in listing.splitlines()
                   if len(parts := line.split()) == 3}
        start, stop = symbols['__efi_runtime_start'], symbols['__efi_runtime_stop']
        for name in ('mocha_touch_matches', 'mocha_touch_get', 'mocha_touch_virtual_map', 'mocha_touch_poll',
                     'mocha_touch_xfer', 'mocha_touch_irq'):
            media.require(start <= symbols[name] < stop, f'{name} lies outside resident EFI code')
            runtime_symbols[name] = hex(symbols[name])
    touch_ssdt = None
    if native_acpi:
        aml = (board / 'cmd/mocha_touch_source_generated.aml').read_bytes()
        media.require(aml[:4] == b'SSDT' and struct.unpack_from('<I', aml, 4)[0] == len(aml) and
                      sum(aml) % 256 == 0 and aml[16:24] == b'TOUCHSRC', 'Invalid touch source SSDT')
        with raw.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as kernel:
            media.require(b'MCHA0001\0' in aml and kernel.find(aml) >= 0, 'Native source missing in linked image')
        touch_ssdt = dict(bytes=len(aml), sha256=hashlib.sha256(aml).hexdigest(), hid='MCHA0001')
    with TEMPLATE.open('rb') as inp:
        original_header = inp.read(PAGE)
    media.require(original_header[:8] == b'ANDROID!' and struct.unpack_from('<I', original_header, 36)[0] == PAGE,
                  'Invalid original Fastboot header')
    size = raw.stat().st_size
    header = bytearray(original_header)
    struct.pack_into('<I', header, 8, size)
    image = work / 'mocha-winpe-desktop-ramboot.img'
    with image.open('xb') as out, raw.open('rb') as inp:
        out.write(header)
        shutil.copyfileobj(inp, out, media.MIB)
        out.write(bytes(-size % PAGE))
    with image.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as blob:
        media.require(blob[:PAGE] == header and len(blob) == PAGE + size + (-size % PAGE), 'Bad Android image bounds')
        media.require(not any(blob[PAGE + size:]), 'Bad Android image padding')
        with disk.open('rb') as src_disk:
            prefix = src_disk.read(256)
        offset = blob.find(prefix, PAGE, PAGE + size)
        end = offset + disk.stat().st_size
        media.require(offset >= PAGE and end <= PAGE + size and blob.find(prefix, offset + 1, PAGE + size) == -1,
                      'Ambiguous embedded disk')
        media.require(hashlib.sha256(memoryview(blob)[offset:end]).hexdigest() == disk_sha, 'Embedded disk SHA mismatch')
        dt = dtb.read_bytes()
        dt_offset = blob.find(dt, PAGE, PAGE + size)
        media.require(dt_offset >= PAGE and blob.find(dt, dt_offset + 1, PAGE + size) == -1, 'Ambiguous embedded board DTB')
    subprocess.run([USR / 'bin/unpack_bootimg', '--boot_img', image, '--out', work / 'unpacked'], env=env,
                   check=True, stdout=subprocess.DEVNULL)
    raw_sha = media.sha(raw)
    media.require(media.sha(work / 'unpacked/kernel') == raw_sha, 'Android unpacked kernel differs from linker output')
    proof = dict(self_check=self_check, board_touch=with_touch, runtime_symbols=runtime_symbols,
                 template_sha256=TEMPLATE_SHA, image_bytes=image.stat().st_size,
                 image_sha256=media.sha(image), kernel_bytes=size, kernel_sha256=raw_sha,
                 disk_offset=offset, disk_bytes=disk.stat().st_size, disk_sha256=disk_sha,
                 dtb_offset=dt_offset, dtb_sha256=media.sha(dtb), config_sha256=media.sha(board / '.config'))
    if not self_check:
        proof['input_profile'] = manifest.get('input_profile', 'win32-bridge')
    if touch_ssdt:
        proof['touch_ssdt'] = touch_ssdt
    record = work / 'board.json'
    record.write_text(json.dumps(proof, indent=2) + '\n')
    if not self_check:
        output = OUT.with_name('mocha-winpe-native-desktop') if native_acpi else OUT
        output.mkdir(parents=True, exist_ok=True)
        media.atomic_copy(image, output / image.name)
        media.atomic_copy(board / '.config', output / 'board.config')
        media.atomic_copy(record, output / record.name)
    print(record.read_text(), end='')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disk', type=Path, default=OUT / 'desktop.img.gz')
    parser.add_argument('--self-check', action='store_true', help='exercise the packager using the small existing EFI control disk')
    parser.add_argument('--check-touch', action='store_true', help='include board touch firmware in the small-disk self-check')
    parser.add_argument('--check-native', action='store_true', help='also link and validate the native touch ACPI source in the control image')
    args = parser.parse_args()
    if args.check_native and not args.self_check:
        parser.error('--check-native is for --self-check. Published images use the input profile in the disk manifest.')
    if args.check_touch and not args.self_check:
        parser.error('--check-touch is for --self-check. Published images include board touch firmware.')
    disk = ROOT / 'build/winprobe-control.img.gz' if args.self_check else args.disk.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='mocha-desktop-board-') as tmp:
        build(Path(tmp), disk, args.self_check, with_touch=not args.self_check or args.check_touch or args.check_native,
              native_acpi=args.check_native)


if __name__ == '__main__':
    main()
