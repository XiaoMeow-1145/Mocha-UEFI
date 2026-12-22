#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0+
"""Stage the fixed digitizer API in a disposable, prepared U-Boot 2025.10 tree."""
import argparse
import os
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
EFI = Path("lib/efi_loader")
BOARD_DTS = Path("arch/arm/dts/tegra124-xiaomi-mocha.dts")
INCLUDE = '#include <efi_loader.h>\n'
GUARDED_INCLUDE = INCLUDE + '#ifdef CONFIG_MOCHA_TOUCH\n#include "mocha_touch.h"\n#endif\n'


def guarded(code):
    return '#ifdef CONFIG_MOCHA_TOUCH\n' + code + '#endif\n'


def apply(tree, profile):
    tree = tree.resolve(strict=True)
    for protected in (PROJECT / 'build/u-boot-src', PROJECT / '.deps/sources', HERE):
        protected = protected.resolve()
        if tree == protected or protected in tree.parents or tree in protected.parents:
            raise ValueError(f'expected a disposable copy, got protected path {tree}')
    staged = {}

    def dest(rel):
        f = tree / rel
        if f.resolve() != f:
            raise ValueError(f'refusing symlink target {f}')
        return f

    def change(rel, old, new, count=1):
        f = dest(rel)
        text = staged[f] if f in staged else f.read_text()
        if text.count(old) != count:
            raise ValueError(f'{f}: expected {count} matching source anchors for {old!r}')
        staged[f] = text.replace(old, new)

    def install(src, rel):
        f = dest(rel)
        if f.exists():
            raise ValueError(f'already staged: {f}; start with a fresh prepared copy')
        staged[f] = src.read_text()

    kconfig = (HERE / 'overlay' / f'Kconfig.{profile}').read_text()
    kconfig += (HERE / 'overlay/Kconfig.acpi').read_text()
    change(EFI / 'Kconfig', '\nif EFI_LOADER\n', '\nif EFI_LOADER\n\n' + kconfig + '\n')
    install(HERE / 'overlay/mocha_touch_source.asl', 'cmd/mocha_touch_source.asl')
    anchor = '$(obj)/mocha_winprobe.o: $(obj)/mocha_winprobe_disk.gz\n'
    change('cmd/Makefile', anchor, anchor + (HERE / 'overlay/Makefile.acpi').read_text())
    objects = ('mocha_touch_platform.o mocha_touch_packet.o mocha_touch_decoder.o'
               if profile == 'board' else 'mocha_touch_fixture.o')
    anchor = 'obj-y += efi_runtime.o\n'
    change(EFI / 'Makefile', anchor, anchor + 'obj-$(CONFIG_MOCHA_TOUCH) += mocha_touch.o mocha_touch_map.o\n'
           + f'obj-$(CONFIG_MOCHA_TOUCH_{profile.upper()}) += {objects}\n')
    for name in ('efi_var_common.c', 'efi_variable.c', 'efi_setup.c', 'efi_runtime.c'):
        change(EFI / name, INCLUDE, GUARDED_INCLUDE)
    common = EFI / 'efi_var_common.c'
    get = 'mocha_touch_get(var, attributes, data_size, data)'
    for call, guid, result in [('efi_get_variable_int', 'vendor', f'EFI_EXIT({get})'),
                               ('efi_get_variable_mem', 'guid', get)]:
        anchor = '\tret = ' + call + '(variable_name, ' + guid + ', attributes,'
        change(common, anchor, guarded(
            '\t{\n' + f'\t\tenum mocha_touch_variable var = mocha_touch_lookup(variable_name, {guid});\n\n'
            + f'\t\tif (var != MOCHA_TOUCH_NONE)\n\t\t\treturn {result};\n\t}}\n') + anchor)
    anchor = '\t/* Make sure that the EFI_VARIABLE_READ_ONLY flag is not set */'
    change(common, anchor, guarded('\tif (mocha_touch_lookup(variable_name, vendor) != MOCHA_TOUCH_NONE)\n\t\treturn EFI_EXIT(EFI_WRITE_PROTECTED);\n') + anchor)
    anchor = '\tu64 time = 0;\n\n\tif (!IS_ENABLED(CONFIG_EFI_RT_VOLATILE_STORE))'
    change(EFI / 'efi_variable.c', anchor, '\tu64 time = 0;\n\n' + guarded(
        '\tif (mocha_touch_lookup(variable_name, vendor) != MOCHA_TOUCH_NONE)\n\t\treturn EFI_WRITE_PROTECTED;\n')
        + '\tif (!IS_ENABLED(CONFIG_EFI_RT_VOLATILE_STORE))')
    anchor = '\t/* Initialize variable services */\n\tret = efi_init_variables();\n\tif (ret != EFI_SUCCESS)\n\t\tgoto out;\n'
    change(EFI / 'efi_setup.c', anchor, anchor + '\n' + guarded('\tmocha_touch_init();\n'))
    runtime = EFI / 'efi_runtime.c'
    if profile == 'qemu':
        # Reuse the prepared tree's resident ARM32 map code. Keep the normal
        # qemu_arm_defconfig behavior when the fixture is disabled.
        change(runtime, '#ifdef CONFIG_MOCHA_WINPROBE_RUNTIME_MAP\n',
               '#if defined(CONFIG_MOCHA_WINPROBE_RUNTIME_MAP) || defined(CONFIG_MOCHA_TOUCH_QEMU)\n', 3)
        change(runtime, '#ifndef CONFIG_MOCHA_WINPROBE_RUNTIME_MAP\n',
               '#if !defined(CONFIG_MOCHA_WINPROBE_RUNTIME_MAP) && !defined(CONFIG_MOCHA_TOUCH_QEMU)\n')
        change(runtime, 'IS_ENABLED(CONFIG_MOCHA_WINPROBE_RUNTIME_MAP) &&',
               '(IS_ENABLED(CONFIG_MOCHA_WINPROBE_RUNTIME_MAP) || IS_ENABLED(CONFIG_MOCHA_TOUCH_QEMU)) &&')
    # Bound collection of ARM REL targets before EBS; the unmodified profile
    # retains its original storage. The ELF audit checks this limit at build time.
    anchor = '#define WINPROBE_RUNTIME_FIXUPS 128\n'
    change(runtime, anchor, '#ifdef CONFIG_MOCHA_TOUCH\n#define WINPROBE_RUNTIME_FIXUPS 256\n#else\n' + anchor + '#endif\n')
    anchor = '\twinprobe_runtime_map.ready = winprobe_prepare_runtime_map();\n'
    change(runtime, anchor, guarded('\tmocha_touch_exit_boot_services();\n') + anchor)
    anchor = '\twinprobe_runtime_map.ready = false;\n'
    change(runtime, anchor, anchor + guarded('\tmocha_touch_virtual_map(virtmap, count, stride);\n'))
    for name in ('mocha_touch.c', 'mocha_touch.h', 'mocha_touch_map.c'):
        install(HERE / 'overlay' / name, EFI / name)
    if profile == 'qemu':
        name = 'mocha_touch_fixture.c'
        install(HERE / 'overlay' / name, EFI / name)
    else:
        for name in ('mocha_touch_platform.c', 'mocha_touch_packet.c', 'mocha_touch_hw.h', 'mocha_touch_platform.h'):
            install(PROJECT / 'touch-platform' / name, EFI / name)
        install(PROJECT / 'touch/mocha_touch_decoder.c', EFI / 'mocha_touch_decoder.c')
        dtsi = 'mocha_touch_platform.dtsi'
        install(PROJECT / 'touch-platform' / dtsi, BOARD_DTS.with_name(dtsi))
        f = dest(BOARD_DTS)
        staged[f] = f.read_text() + f'\n#ifdef CONFIG_MOCHA_TOUCH_BOARD\n#include "{dtsi}"\n#endif\n'

    # Validate all inputs before publishing. Replace names to avoid writing
    # through a caller's hard-linked source copy.
    for path, text in staged.items():
        with tempfile.NamedTemporaryFile(dir=path.parent, mode='w', delete=False) as tmp:
            tmp.write(text)
        os.chmod(tmp.name, (path.stat().st_mode & 0o777) if path.exists() else 0o644)
        os.replace(tmp.name, path)
    print(f'Staged {profile} digitizer overlay in {tree}. Merge configs/{"board" if profile == "board" else "qemu-fixture"}.config.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, required=True)
    parser.add_argument('--profile', choices=('board', 'qemu'), required=True)
    args = parser.parse_args()
    try:
        apply(args.tree, args.profile)
    except (OSError, ValueError) as error:
        parser.exit(1, f'apply.py: {error}\n')
