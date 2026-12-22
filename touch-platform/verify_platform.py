#!/usr/bin/env python3
"""Build the exclusive I2C4 transport, check runtime references and the final control DT.

Inputs are the existing U-Boot tree, configured Mocha build and workspace cross tools.
All outputs are temporary. Host tests execute a register model only.
"""
import os
from pathlib import Path
import subprocess
import tempfile

PLATFORM = Path(__file__).resolve().parent
BASE = PLATFORM.parent
UBOOT = Path(os.getenv('MOCHA_UBOOT_SRC', BASE / 'build/u-boot-src')).resolve()
BUILD = Path(os.getenv('MOCHA_UBOOT_BUILD', BASE / 'build/winprobe/mocha')).resolve()
TOOLS = BASE / '.deps/sysroot/usr'
CC = TOOLS / 'bin/arm-linux-gnueabihf-gcc'
NM = TOOLS / 'bin/arm-linux-gnueabihf-nm'
READELF = TOOLS / 'bin/arm-linux-gnueabihf-readelf'


def output(args, env, **kwargs):
    return subprocess.check_output(args, env=env, text=True, **kwargs).strip()


def compile_and_audit(temp, env):
    gccinc = output([CC, '-print-file-name=include'], env)
    inc = [BUILD / 'include', UBOOT / 'include', UBOOT / 'arch/arm/include',
           UBOOT / 'dts/upstream/include', PLATFORM]
    flags = ['-nostdinc', '-isystem', gccinc, '-include', UBOOT / 'include/linux/kconfig.h',
             '-D__KERNEL__', '-D__UBOOT__', '-D__ARM__', '-D__LINUX_ARM_ARCH__=7',
             '-std=gnu11', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
             '-fno-common', '-fshort-wchar', '-marm', '-march=armv7-a', '-msoft-float',
             '-mgeneral-regs-only', '-ffixed-r9', '-mno-unaligned-access', '-fno-PIE',
             '-fno-pic', '-mword-relocations', '-ffunction-sections', '-fdata-sections',
             '-Os', '-Wall', '-Werror', '-Wno-address-of-packed-member']
    flags.extend('-I' + str(p) for p in inc)
    for name in ('mocha_touch_platform', 'mocha_touch_packet'):
        subprocess.run([CC, *flags, '-c', PLATFORM / (name + '.c'), '-o', temp / (name + '.o')],
                       env=env, check=True)
    packet = temp / 'mocha_touch_packet.o'
    if output([NM, '-u', packet], env):
        raise ValueError('runtime called an external function or accessed external data')
    sections = output([READELF, '-SW', packet], env)
    seen = {}
    for line in sections.splitlines():
        fields = line.split(']', 1)[-1].split()
        if fields and fields[0] in {'.text', '.data', '.rodata', '.bss', '.text.efi_runtime', '.data.efi_runtime'}:
            seen[fields[0]] = int(fields[4], 16)
    if not seen.get('.text.efi_runtime') or not seen.get('.data.efi_runtime'):
        raise ValueError('missing EFI runtime code or data')
    if any(seen.get(s) for s in ('.text', '.data', '.bss', '.rodata')):
        raise ValueError(f'runtime object contains nonresident sections: {seen}')
    reloc = output([READELF, '-Wr', packet], env)
    targets = [line.split()[-1] for line in reloc.splitlines() if ' R_ARM_' in line]
    if not targets or set(targets) - {'mocha_touch_hw', 'mt_idle', 'mt_idle_state', 'mt_clock_live', 'mt_transfer',
                                      '.text.efi_runtime', '.data.efi_runtime'}:
        raise ValueError(f'unexpected runtime relocation: {targets}')
    print(f'ARM transport objects compiled. Runtime text {seen[".text.efi_runtime"]} bytes, '
          f'data {seen[".data.efi_runtime"]} bytes, {len(targets)} intra-runtime relocations.')
    # Cross-check the actual peers' private ABI when the parent worktree contains them.
    peer = BASE / 'touch/mocha_touch_decoder.c'
    glue = BASE / 'touch-efi/overlay/mocha_touch_map.c'
    if peer.is_file() and glue.is_file():
        peerinc = '-I' + str(glue.parent)
        for path in (peer, glue):
            subprocess.run([CC, *flags, peerinc, '-c', path, '-o', temp / (path.stem + '.o')],
                           env=env, check=True)
        linked = temp / 'private-touch.o'
        objects = [temp / (s + '.o') for s in ('mocha_touch_platform', 'mocha_touch_packet', peer.stem, glue.stem)]
        subprocess.run([TOOLS / 'bin/arm-linux-gnueabihf-ld', '-r', '-o', linked, *objects], env=env, check=True)
        required = {'mocha_touch_platform_init', 'mocha_touch_platform_stage', 'mocha_touch_platform_fault',
                    'mocha_touch_platform_seal', 'mocha_touch_platform_i2c_trace',
                    'mocha_touch_boot_xfer', 'mocha_touch_boot_delay_ms',
                    'mocha_touch_decoder_evidence',
                    'mocha_touch_xfer', 'mocha_touch_irq', 'mocha_touch_add_mmio', 'mocha_touch_decoder_init',
                    'mocha_touch_poll'}
        found = {line.split()[-1] for line in output([NM, '--defined-only', linked], env).splitlines()}
        if required - found:
            raise ValueError(f'missing platform / EFI / decoder interfaces: {required - found}')
        print('Linked actual ARM decoder, platform, runtime transfers and EFI virtual-map objects.')


def check_tree(temp, env):
    inc = [UBOOT / 'arch/arm/dts', UBOOT / 'include', UBOOT / 'dts/upstream/include', PLATFORM]
    src, tree = temp / 'touch.dts', temp / 'touch.dtb'
    includes = '#include "tegra124-xiaomi-mocha.dts"\n#include "mocha_touch_platform.dtsi"\n'
    subprocess.run(['cc', '-E', '-P', '-x', 'assembler-with-cpp', '-nostdinc', '-undef', '-D__DTS__',
                    *['-I' + str(p) for p in inc], '-o', src, '-'], input=includes, text=True, env=env, check=True)
    subprocess.run([BUILD / 'scripts/dtc/dtc', '-q', '-q', '-I', 'dts', '-O', 'dtb', '-o', tree, src],
                   env=env, check=True)
    reader = TOOLS / 'bin/fdtget'
    master, owner = '/i2c@7000c700', '/mocha-touch-firmware'

    def numbers(node, prop):
        return [int(n) for n in output([reader, '-t', 'u', tree, node, prop], env).split()]

    car = numbers('/clock@60006000', 'phandle')[0]
    gpio = numbers('/gpio@6000d000', 'phandle')[0]
    assert output([reader, tree, master, 'status'], env) == 'disabled'
    assert output([reader, tree, owner, 'compatible'], env) == 'xiaomi,mocha-touch-firmware'
    assert numbers(master, 'reg') == [0x7000c700, 0x100]
    assert numbers(master, 'interrupts') == [0, 120, 4]
    assert numbers(master, 'clock-frequency') == [400000]
    assert numbers(master, 'clocks') == numbers(master, 'resets') == [car, 103]
    assert numbers(owner, 'scl-gpios') == [gpio, 172, 0]
    assert numbers(owner, 'sda-gpios') == [gpio, 173, 0]
    assert numbers(owner, 'reset-gpios') == [gpio, 84, 1]
    assert numbers(owner, 'irq-gpios') == [gpio, 143, 1]
    print('Mocha control DT verified: I2C4 0x7000c700/0x100, 400 kHz, SPI 120, CAR 103, PV4/PV5 DDC, PK4/PR7 active-low.')


def main():
    env = os.environ.copy()
    env['LD_LIBRARY_PATH'] = str(TOOLS / 'lib/x86_64-linux-gnu') + ':' + env.get('LD_LIBRARY_PATH', '')
    env['PATH'] = str(TOOLS / 'bin') + ':' + env['PATH']
    with tempfile.TemporaryDirectory(prefix='mocha-i2c4-check-') as scratch:
        temp = Path(scratch)
        exe = temp / 'test-packet'
        subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-DMOCHA_TOUCH_HOST_TEST',
                        '-I' + str(PLATFORM), '-I' + str(PLATFORM / 'tests'), PLATFORM / 'mocha_touch_packet.c',
                        PLATFORM / 'tests/test_packet.c', '-o', exe], env=env, check=True)
        subprocess.run([exe], env=env, check=True)
        boot = temp / 'test-boot'
        subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-ffunction-sections',
                        '-fdata-sections', '-Wl,--gc-sections,--wrap=mt_transfer', '-DMOCHA_TOUCH_HOST_TEST',
                        '-I' + str(PLATFORM / 'tests'), PLATFORM / 'tests/test_boot.c',
                        PLATFORM / 'mocha_touch_packet.c', '-o', boot], env=env, check=True)
        subprocess.run([boot], env=env, check=True)
        compile_and_audit(temp, env)
        check_tree(temp, env)


if __name__ == '__main__':
    main()
