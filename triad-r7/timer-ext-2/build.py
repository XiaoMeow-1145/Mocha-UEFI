#!/usr/bin/python3 -B
"""Build mochatmr.dll, the clock of Windows on this tablet. Host only: signs nothing, writes no card.

The same source as in timer-ext-1, but the file has a table of its functions (.pdata) now: the kernel wants one, see kernel_check.py.

--write puts it in build/windows-triad-r7/timer-ext-2 and creates receipt.json. --verify builds again and compares with both.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT, NAME = ROOT / 'build/windows-triad-r7/timer-ext-2', 'mochatmr.dll'
spec = importlib.util.spec_from_file_location('mocha_cpu_build', HERE.parent / 'cpu-dvfs-1/build.py')     # the compiler and its settings
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)
need, sha = kit.need, kit.sha


def build(out):
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='mocha-tmr-') as tmp:
        tmp = Path(tmp)
        (tmp / 'memset.c').write_text('void *memset(void *a, int v, unsigned n) { volatile unsigned char *p = a; while (n--) *p++ = (unsigned char)v; return a; }\n')
        flags = [*kit.FLAGS, *kit.WARN, '-ffreestanding', '-fno-stack-protector', '-funwind-tables',
                 '-Xclang', '-target-feature', '-Xclang', '-neon', '-Xclang', '-target-feature', '-Xclang', '-vfp2sp']     # called so early that nobody has switched the floating point unit on
        kit.tool('clang-18', *flags, *kit.overlay(tmp), '-c', 'mochatmr.c', '-o', tmp / 'mochatmr.obj', cwd=HERE / 'src')
        kit.tool('clang-18', *flags, '-fno-builtin', '-c', 'memset.c', '-o', tmp / 'memset.obj', cwd=tmp)
        kit.tool('lld-link-18', '/dll', '/noimplib', '/machine:arm', '/subsystem:native,10.00', '/entry:MochaTimerEntry', '/nodefaultlib', '/opt:ref', '/dynamicbase', '/nxcompat',
                 '/timestamp:0', '/release', f'/out:{out / NAME}', tmp / 'mochatmr.obj', tmp / 'memset.obj')
    import pefile
    pe = pefile.PE(str(out / NAME))
    need(not pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].Size, 'an extension has no import table')
    need(pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size, 'it cannot be moved')
    need(pe.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size, 'no table of functions: Windows would stop with a blue screen')
    need(pe.verify_checksum() and all(s.Characteristics & 0xa0000000 != 0xa0000000 for s in pe.sections), 'checksum, or a section that is written and run')
    data = (out / NAME).read_bytes()
    need(str(ROOT).encode() not in data, 'a path of this computer is in the file')
    return dict(sha256=sha(data), bytes=len(data))


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    how = cli.add_mutually_exclusive_group(required=True)
    how.add_argument('--write', action='store_true')
    how.add_argument('--verify', action='store_true')
    a = cli.parse_args()
    if a.write:
        OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='mocha-tmr-') as tmp:
        out = OUT if a.write else Path(tmp)
        r = dict(file=NAME, **build(out), sources={p.name: sha(p.read_bytes()) for p in (HERE / 'src/mochatmr.c', HERE / 'build.py', HERE.parent / 'cpu-dvfs-1/build.py')},
                 label='离线', board='not contacted', card='not written', signed=False)
        if a.write:
            (HERE / 'receipt.json').write_text(json.dumps(r, indent=1, ensure_ascii=False) + '\n')
        else:
            need(json.loads((HERE / 'receipt.json').read_text()) == r and (OUT / NAME).read_bytes() == (out / NAME).read_bytes(), 'differs from the receipt')
    print(r['sha256'], r['bytes'], 'bytes')


if __name__ == '__main__':
    main()
