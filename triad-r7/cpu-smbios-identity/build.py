#!/usr/bin/python3
"""Rebuild and measure an isolated passive CPU identity RAM candidate. No target I/O."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TRIAD = ROOT/'build/windows-triad-r7'
BASE = TRIAD/'passive-board'
OWNER = HERE.parent/'cpu-handoff'
OUT = TRIAD/'ram-passive-cpu-identity-1'
IMAGE = 'mocha-triad-passive-cpu-identity-1.img'
V2 = TRIAD/'ram-passive-audio-host-path-2/mocha-triad-passive-audio-host-path-2.img'
V2_SHA = '79aba4c268166f93c5be8091edf71b562d126641827d1041c29a4df8a653e3ff'
BASE_RAW = '69f206c049d75a8ca10341e0b2fbfb5ce7d4044ccd2ba4f25c9ee736c3bb3057'
sys.path.insert(0, str(OWNER))
spec = importlib.util.spec_from_file_location('mocha_ownerless_build', OWNER/'build.py')
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)
fw, require, sha = owner.fw, owner.require, owner.sha
from board_replay import check_profile
from cpu_replay import inventory_suite, link_view

PRISTINE = fw.SOURCE/'lib/smbios.c'
PINS = {**owner.PINS,
        PRISTINE: 'd7066182cb5a268ae907ad00765cc14b6e62802b5b3bfa2516500a20b20bfb29',
        fw.BOARD/'lib/smbios.o': 'eb4b301978820ba438d03160592485af146510d3ce7dd1162b6ad37f3efcfec8',
        fw.BOARD/'.config': '9b46282f411ba3a620c94b074b7eafd82a5d578998d2d990dece2402ce630017',
        OWNER/'board-publisher.c': 'd68f0acc32edf573181f405c0dfe910292d899d0e5c5eda48d7ff762eda8f7e5',
        TRIAD/'cpu-handoff/resident.bin': '5baedc5ef1cb9936978b4d3bd18ca07e52c12d1a34ec0325af8b3999fca42f95',
        TRIAD/'cpu-handoff/resident.nm': 'a64664cf53a3f35651391bee7fdea58c07e8d24d7815920ae39c1bc2dabdf266',
        V2: V2_SHA}


def staged_writer(work):
    src = PRISTINE.read_text()
    start, end = 'static int smbios_write_type4(', 'static int smbios_write_type7_1level('
    require(src.count(start) == src.count(end) == 1, 'ambiguous upstream writer')
    lo, hi = src.index(start), src.index(end)
    tail = '\tlen = t->hdr.length + smbios_string_table_len(ctx);'
    part = src[lo:hi]
    require(part.count(tail) == 1, 'missing Type 4 size update')
    part = part.replace(tail, '\tmocha_processor_identity(t, ctx);\n'+tail)
    path = work/'smbios.c'
    path.write_text(src[:lo]+'#include "processor.inc"\n\n'+part+src[hi:])
    return path


def outputs(work, dest, sym, dt, name):
    nm = fw.run([owner.PFX+'nm', '-n', '--defined-only', work/(name+'.elf')])
    prefix, suffix = fw.package_parts(BASE/'firmware-prefix.bin', work/(name+'.bin'), sym, dt, 'winpe')
    for filename, data in [('firmware-prefix.bin',prefix), ('firmware-suffix.bin',suffix), ('firmware.nm',nm.encode())]:
        (dest/filename).write_bytes(data)
    return prefix, suffix, nm


def pack_and_read_back(target, old, new):
    before, after = old
    prefix, suffix = new
    chunk = 4*1024*1024
    length = fw.DISK_SIZE
    with V2.open('rb') as source, target.open('xb') as out:
        require(source.read(len(before)) == before, 'v2 prefix differs from the passive link')
        out.write(prefix)
        for off in range(0, length, chunk):
            n = min(chunk, length-off)
            buf = source.read(n)
            require(len(buf) == n, 'source RAM GPT incomplete')
            out.write(buf)
        require(source.read() == after, 'v2 suffix differs from the passive link')
        out.write(suffix)
    digest = hashlib.sha256()
    with target.open('rb') as candidate, V2.open('rb') as source:
        source.seek(len(before))
        require(candidate.read(len(prefix)) == prefix, 'candidate prefix readback')
        for off in range(0, length, chunk):
            n = min(chunk, length-off)
            buf = candidate.read(n)
            require(len(buf) == n and buf == source.read(n), 'candidate RAM disk differs from v2')
            digest.update(buf)
        require(candidate.read() == suffix, 'candidate suffix readback')
    return dict(source=V2.name, source_sha256=V2_SHA, image=target.name, image_bytes=target.stat().st_size,
                image_sha256=sha(target), disk_bytes=length, disk_sha256=digest.hexdigest(),
                source_disk_offset=len(before), candidate_disk_offset=len(prefix), ram_disk_byte_identical=True)


def measure(work, bundle):
    for path, expected in PINS.items():
        require(path.is_file() and not path.is_symlink() and sha(path) == expected, 'changed input: '+str(path))
    inputs, wrappers, _ = fw.inputs_for(work, 'winpe')
    dt, _ = fw.compile_efi(work, inputs)
    require(not wrappers and dt.read_bytes() == (BASE/'board-touch.dtb').read_bytes(), 'wrong board profile')
    shutil.copyfile(BASE/'passive-acpi.c', work/'cpu0-publisher.inc')
    obj = work/'ownerless-acpi.o'
    flags = ('-DCONFIG_MOCHA_R7=1', '-I'+str(work), '-I'+str(owner.GUARD.parent), '-I'+str(work/'src'/fw.EFI), '-Werror')
    fw.compile_object('common/.main.o.cmd', OWNER/'board-publisher.c', obj, flags)
    require(sha(obj) == '9d869b59fb450a1a7af2cace729c2852564936089e34df1006c065a7ba2b7c0b', 'passive publisher changed')
    fw.replace(inputs, work/'acpi.o', obj)
    require(len(inputs) == 392 and not any(re.search(r'(ap_entry|parking_v1|resident|tegra124_late)[.]o$', p) for p in inputs),
            'unexpected board link inputs')
    recipe = 'lib/.smbios.o.cmd'
    original = work/'smbios-control.o'
    fw.compile_object(recipe, PRISTINE, original)
    fw.replace(inputs, 'lib/smbios.o', original)
    control = fw.link(work, inputs, 'control', wrappers)
    require(sha(work/'control.bin') == BASE_RAW, 'upstream recompile did not reproduce passive firmware')
    control_dir = work/'reference'; control_dir.mkdir()
    old_p, old_s, nm = outputs(work, control_dir, control, dt, 'control')
    require(old_p == (BASE/'firmware-prefix.bin').read_bytes() and old_s == (BASE/'firmware-suffix.bin').read_bytes()
            and nm == (BASE/'firmware.nm').read_text(), 'reference exterior/map changed')

    obj2 = work/'smbios-identity.o'
    fw.compile_object(recipe, staged_writer(work), obj2, ('-I'+str(HERE), '-Werror'))
    fw.replace(inputs, original, obj2)
    sym = fw.link(work, inputs, 'firmware', wrappers)
    require(not any(re.search(r'mocha_(ap_|smc)|parking_v1|cpu_extra_aml|^resident_|^mocha_late', k) for k in sym),
            'AP launcher or resident in passive candidate')
    require(all('__wrap_'+name in sym for name in fw.WRAP) and not
            {'legacy_card_main_loop','start_windows','start_checked_sd','probe_write'} & sym.keys(), 'storage/main loop guards changed')
    fields = work/'fields'; fields.mkdir()
    prefix, suffix, _ = outputs(work, fields, sym, dt, 'firmware')
    packed = pack_and_read_back(bundle/IMAGE, (old_p,old_s), (prefix,suffix))
    # Use both actual packed code extents for the inventory and ACPI measurements.
    with (bundle/IMAGE).open('rb') as image:
        require(image.read(len(prefix)) == (fields/'firmware-prefix.bin').read_bytes(), 'model prefix != image')
        image.seek(fw.DISK_SIZE,1)
        require(image.read() == (fields/'firmware-suffix.bin').read_bytes(), 'model suffix != image')
    tree = dt.read_bytes()
    rows = inventory_suite(work, dt, link_view(work/'control.elf',old_p,old_s,tree),
                           link_view(work/'firmware.elf',prefix,suffix,tree))
    # Offer the same synthetic residents to each linked installer. Never package them.
    for dest in (control_dir, fields):
        for name in ('resident.nm','resident.bin'):
            shutil.copyfile(TRIAD/'cpu-handoff'/name, dest/name)
    reference_acpi = check_profile(control_dir, BASE)
    acpi = check_profile(fields, BASE)
    require(acpi == reference_acpi == json.loads((TRIAD/'cpu-handoff/verification.json').read_text())['board']['replay'],
            'ACPI behavior differs between paired live links or from the published passive board')
    shutil.copyfile(fields/'firmware.nm', bundle/'firmware.nm')
    proof = dict(format='mocha-passive-cpu-identity-v1', scope='Linked firmware replay on modeled board, CPU and EFI inputs; not a board boot.',
                 hardware_run=False, windows_run=False, windows_display_name=None, scheduled_logical_cpus=None,
                 reference_raw_sha256=BASE_RAW, raw_sha256=sha(work/'firmware.bin'), source_sha256=sha(HERE/'processor.inc'),
                 changed_link_inputs=1, link_inputs=len(inputs), passive_publisher_sha256=sha(obj), installed_dt_sha256=sha(dt),
                 map_sha256=sha(bundle/'firmware.nm'), build_sha256=sha(HERE/'build.py'), replay_sha256=sha(HERE/'cpu_replay.py'),
                 packing=packed, inventory=rows, acpi_matches_linked_control=True, acpi=acpi)
    (bundle/'verification.json').write_text(json.dumps(proof, indent=2)+'\n')
    (bundle/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.name}\n' for p in sorted(bundle.iterdir())))
    return proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--publish', action='store_true', help='create a separate never-overwritten RAM candidate on the host')
    mode.add_argument('--verify', action='store_true', help='rebuild in scratch and compare every published file')
    args = parser.parse_args()
    if args.publish:
        require(not os.path.lexists(OUT), 'candidate already exists; use --verify')
    with tempfile.TemporaryDirectory(prefix='mocha-cpu-identity-', dir='/var/tmp') as tmp:
        work = Path(tmp); bundle = work/'out'; bundle.mkdir()
        proof = measure(work, bundle)
        if args.publish:
            with tempfile.TemporaryDirectory(prefix='.cpu-id-', dir=OUT.parent) as dest:
                stage = Path(dest)/'out'; shutil.copytree(bundle, stage)
                require(not os.path.lexists(OUT) and all(sha(p) == sha(stage/p.name) for p in bundle.iterdir()), 'publish readback')
                stage.rename(OUT)
        elif args.verify:
            require({p.name for p in bundle.iterdir()} == {p.name for p in OUT.iterdir()} and
                    all(sha(p) == sha(OUT/p.name) for p in bundle.iterdir()), 'candidate or measured receipt differs')
        print('PASS:', len(proof['inventory']), 'inventory cases;', len(proof['acpi']), 'ACPI controls; disk identical to v2; image SHA-256', proof['packing']['image_sha256'])


if __name__ == '__main__':
    main()
