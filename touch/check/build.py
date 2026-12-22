#!/usr/bin/env python3
"""Build the native ARM touch observer using the exports in the target Windows PE."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parent
PROJECT = SOURCE.parents[1]
DESKTOP = PROJECT / 'desktop'
LLVM = DESKTOP / '.build/tools/usr'
WIMTOOLS = PROJECT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
PE = runpy.run_path(str(DESKTOP / 'build.py'))['PE']


def run(*args, **options):
    return subprocess.run(args, check=True, **options)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wim', type=Path, default=PROJECT / '.deps/windows-media/15035-arm32/sources/boot.wim')
    parser.add_argument('--index', default='2')
    parser.add_argument('--output-dir', type=Path, default=PROJECT / 'build/windows-touch-15035')
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, LD_LIBRARY_PATH=str(WIMTOOLS / 'lib/x86_64-linux-gnu'))
    linker = LLVM / 'lib/llvm-18/bin/lld-link'
    with tempfile.TemporaryDirectory(dir=args.output_dir) as tmp:
        work = Path(tmp)
        arch = '/machine:arm'
        libraries = []
        exports = {}
        for name in ('kernel32', 'user32', 'gdi32', 'advapi32', 'cfgmgr32'):
            dll = name + '.dll'
            with (work / dll).open('wb') as stream:
                run(WIMTOOLS / 'bin/wimlib-imagex', 'extract', args.wim, args.index,
                    '/Windows/System32/' + dll, '--to-stdout', env=env, stdout=stream)
            reference = PE(work / dll)
            if reference.machine != 0x1c4:
                raise ValueError(f'Expected ARMNT target library {dll}')
            exports[dll] = reference.exports()
            definition = work / (name + '.def')
            definition.write_text(f'LIBRARY {dll}\nEXPORTS\n' + '\n'.join(sorted(exports[dll])) + '\n')
            library = work / (name + '.lib')
            run(linker, '/lib', arch, f'/def:{definition}', f'/out:{library}')
            libraries.append(library)
        objects = []
        for source in (SOURCE / 'touch_check.c', SOURCE / 'health.c', SOURCE / 'firmware.c',
                       SOURCE / 'windows.c', SOURCE / 'raw.c', DESKTOP / 'common.c'):
            obj = work / (source.stem + '.obj')
            run(LLVM / 'bin/clang-18', '--target=armv7-pc-windows-msvc', '-mcpu=cortex-a15',
                '-mthumb', '-Os', '-std=c11', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
                '-mno-stack-arg-probe', '-Wall', '-Wextra', '-Werror', '-c', source, '-o', obj)
            objects.append(obj)
        image = work / 'TouchCheck.exe'
        run(linker, arch, '/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:windows,6.02',
            '/timestamp:0', '/dynamicbase', '/nxcompat', '/opt:ref', f'/out:{image}', *objects, *libraries)
        parsed = PE(image)
        imports = parsed.imports()
        if parsed.machine != 0x1c4 or not parsed.entry & 1 or parsed.subsystem != 2:
            raise ValueError('Expected ARMNT Windows GUI executable with Thumb entry point')
        for dll, names in imports.items():
            missing = set(names) - exports.get(dll, set())
            if missing:
                raise ValueError(f'{dll} lacks {sorted(missing)}')
        report = {'sha256': hashlib.sha256(image.read_bytes()).hexdigest(), 'bytes': image.stat().st_size,
                  'target_wim': args.wim.name, 'index': args.index, 'imports': imports}
        receipt = work / 'TouchCheck.json'
        receipt.write_text(json.dumps(report, indent=2) + '\n')
        os.replace(image, args.output_dir / image.name)
        os.replace(receipt, args.output_dir / receipt.name)
        print(f'{args.output_dir / image.name}  {report["sha256"]}')


if __name__ == '__main__':
    main()
