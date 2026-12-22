#!/usr/bin/python3
"""Offline R7 ownerless link and isolated already-owned AP unit. Never packs media."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = ROOT / 'build/windows-triad-r7/passive-board'
DEST = BASE.parent / 'cpu-handoff'
sys.path.insert(0, str(ROOT / 'windows-desktop/touch-board'))
import build_firmware as fw
from build_sd_diagnostic import require, run, sha

PFX = str(fw.USR / 'bin/arm-linux-gnueabihf-')
LATE = ROOT / 'cpu-r6/firmware/tegra124_late.S'
GUARD = ROOT / 'av-pe-r6/board/board_guard.h'
PINS = {
    BASE/'passive-acpi.c': '0fe2ed7499659b01ba7ae5920bcd810ef5457e32fd4b27594ef0f1c86c9fd90f',
    BASE/'firmware-prefix.bin': '10f06f2fa4cfa385f95fa0fe8d42631a929f0d8d99eda6b7fddb95698cff3444',
    BASE/'firmware-suffix.bin': '40e38a4dc9a8a48cc27d04f7c5698eda509d06ceea2895ab068964d308444991',
    BASE/'firmware.nm': 'bb47bad44cd5bc1385e5f66adaa16dc266def0bfa903c1d70d4fec635646cfab',
    BASE/'board-touch.dtb': '319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063',
    BASE/'dsdt-1cpu.aml': 'ed1aa7b1f329c4bd16636b6cd4df8bb22220eb79ea17274b38e4237945e11aa5',
    GUARD: 'a9d1df42f2ed49b3d6e15c0f90aaebfcf19fd98bfb615d78c66d463e62e2fcce',
    LATE: '3c6cd2c9b57a8258a5f413d8b3b44237d0180ff082f32756dd1c88622d7e9c61',
}

def profile(work, out):
    inputs, wrappers, _ = fw.inputs_for(work, 'winpe')
    dt, _ = fw.compile_efi(work, inputs)
    require(not wrappers and dt.read_bytes() == (BASE/'board-touch.dtb').read_bytes(), 'board profile changed')
    shutil.copyfile(BASE/'passive-acpi.c', work/'cpu0-publisher.inc')
    flags = ('-DCONFIG_MOCHA_R7=1', '-I'+str(work), '-I'+str(GUARD.parent), '-I'+str(work/'src'/fw.EFI), '-Werror')
    obj = work/'ownerless-acpi.o'
    fw.compile_object('common/.main.o.cmd', HERE/'board-publisher.c', obj, flags)
    fw.replace(inputs, work/'acpi.o', obj)
    require(not any(re.search(r'(ap_entry|parking_v1|resident|tegra124_late)[.]o$', i) for i in inputs), 'AP object in board link')
    sym = fw.link(work, inputs, 'firmware', wrappers)
    require(not any(re.search(r'mocha_(ap_|smc)|parking_v1|cpu_extra_aml|^resident_|^mocha_late', s) for s in sym), 'AP path in board firmware')
    nm = run([PFX+'nm', '-n', '--defined-only', work/'firmware.elf'])
    require(nm == (BASE/'firmware.nm').read_text(), 'not the CPU0-only symbol map')
    binary = work/'firmware.bin'
    require(sha(binary) == '69f206c049d75a8ca10341e0b2fbfb5ce7d4044ccd2ba4f25c9ee736c3bb3057', 'new raw link differs from run2')
    # Reuse only the reference Android header. Never open a GPT or a boot image.
    p, s = fw.package_parts(BASE/'firmware-prefix.bin', binary, sym, dt, 'winpe')
    for name, data in [('firmware-prefix.bin', p), ('firmware-suffix.bin', s)]:
        require(data == (BASE/name).read_bytes(), 'extent differs from run2: '+name)
        (out/name).write_bytes(data)
    (out/'firmware.nm').write_text(nm)
    from board_replay import check_profile
    evidence = check_profile(out, BASE)
    return dict(profile='ownerless R7', compiler_option=flags[0], owner=None,
                publisher_source_sha256=sha(HERE/'board-publisher.c'), object_sha256=sha(obj), linked_inputs=len(inputs),
                raw_sha256=sha(binary), entire_exterior_identical_to_run2=True, nm_identical_to_run2=True,
                resident_linked_to_board=False, replay=evidence)

def resident(work, out):
    for src, obj in [(LATE, 'late.o'), (HERE/'resident.S', 'resident.o')]:
        run([PFX+'as', '-mcpu=cortex-a15', '-o', work/obj, src])
    elf = out/'resident.elf'
    run([PFX+'ld.bfd', '--fatal-warnings', '--no-undefined', '-T', HERE/'resident.ld', '-o', elf,
         work/'resident.o', work/'late.o'])
    require('There are no relocations' in run([PFX+'readelf', '-rW', elf]), 'unresolved resident relocation')
    nm = run([PFX+'nm', '-n', '--defined-only', elf]); (out/'resident.nm').write_text(nm)
    symbols = {n:int(a,16) for a,_,n in (line.split() for line in nm.splitlines())}
    raw = out/'resident.bin'
    run([PFX+'objcopy', '-O', 'binary', '-j', '.park', '-j', '.enter', '-j', '.late', elf, raw])
    require(raw.stat().st_size == symbols['mocha_late_end']-0x800 <= 0x700, 'unbounded resident copy')
    from resident_tests import check_resident
    return dict(scope='ARM instruction model; independent AP contexts, injected CP15 reads / MMIO / wakeups. No board, VM or Windows.',
                load_offset=0x800, entry_offset=symbols['resident_enter'], wait_offset=symbols['resident_wait'],
                sha256=sha(raw), bytes=raw.stat().st_size, resolved_relocations=0,
                tested=check_resident(raw.read_bytes(), symbols))

def main():
    opt = argparse.ArgumentParser(description=__doc__)
    opt.add_argument('--publish', action='store_true', help='publish once to the dedicated new CPU output directory')
    opt.add_argument('--resident-only', action='store_true', help='quick unit regression in private scratch')
    opt.add_argument('--owned-secondary', action='store_true', help='exercise the isolated normal OEM AP continuation and the Windows mailbox')
    args = opt.parse_args()
    if args.owned_secondary:
        require(not (args.publish or args.resident_only), 'the owned AP experiment uses isolated scratch only')
        from owned_secondary import run_cases
        with tempfile.TemporaryDirectory(prefix='mocha-owned-secondary-') as d:
            run_cases(Path(d), PFX, run)
        return
    require(not (args.publish and args.resident_only), 'cannot publish partial evidence')
    for path, pin in PINS.items():
        require(path.is_file() and not path.is_symlink() and sha(path) == pin, 'unexpected input: '+str(path))
    if args.publish:
        require(not DEST.exists() and not DEST.is_symlink(), 'output exists; omit --publish for a scratch rerun')
    with tempfile.TemporaryDirectory(prefix='mocha-ownerless-', dir='/var/tmp') as d:
        work = Path(d); out = work/'result'; out.mkdir()
        result = dict(format='mocha-cpu-handoff-v1', hardware_executed=False, windows_executed=False,
                      image_packed=False, runtime_cpu_count=None, resident=resident(work, out))
        if not args.resident_only:
            result['board'] = profile(work, out)
        result['sources_sha256'] = {p.name:sha(p) for p in sorted(HERE.iterdir()) if p.suffix in ('.py','.c','.S','.ld')}
        result['input_sha256'] = {str(p.relative_to(ROOT)):v for p,v in PINS.items()}
        result['artifact_sha256'] = {p.name:sha(p) for p in sorted(out.iterdir())}
        (out/'verification.json').write_text(json.dumps(result, indent=2)+chr(10))
        (out/'SHA256SUMS').write_text(''.join(sha(p)+'  '+p.name+chr(10) for p in sorted(out.iterdir())))
        if args.publish:
            shutil.copytree(out, DEST)
        print(json.dumps({k:v for k,v in result.items() if k in ('resident','board')}, indent=2))

if __name__ == '__main__':
    main()
