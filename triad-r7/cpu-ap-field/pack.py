#!/usr/bin/python3 -B
"""Pack the CPU1-3 witness-gate field image on this host (PLAN.md §3). Never touches a device.

Same recipe as the December 12 image (../cpu-board-facts/build.py): the same
256 MiB RAM disk taken from the same source image, the same Android header,
the physical block write and erase stubs returning 0. The differences are the
links that build.py (pinned below) makes and checks: ../cpu-ap-board's
publisher, and the observer that stops instead of starting Windows.

Before packing, the field link must reproduce receipt.json byte for byte (raw
image, symbol map, all objects) with the same linked checks. After packing:
  - mp.read_back() writes the image create-only and reads every byte back:
    Android header, the whole GPT identical to the source, suffix and DTB;
  - ../cpu-mp-field/replay.py's image parser (pinned) finds the code and data
    around the RAM disk equal to the verified link, so build.py's publisher
    and observer replays apply to the packed bytes;
  - replay.py runs the observer again from the packed bytes; the result must
    equal receipt.json's;
  - the image hash is not one of the hashes in ../EXPERIMENT-HOLDS.md.
The passive ACPI control replay of the earlier images does not apply here (the
publisher is not the CPU0-only one); the publisher replay is in receipt.json.
--publish creates build/windows-triad-r7/ram-ap-gate-field-1 and replay.json
here, once; it never overwrites. --verify rebuilds everything in scratch and
compares every published byte and replay.json: the second, independent build.
"""
import argparse
import contextlib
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
TRIAD = HERE.parent
ROOT = TRIAD.parent

PINNED = {
    HERE / 'build.py': '58b4ccbd097050a5ad315e61f4b52bffdd1847315edccf364717142032eb1d68',
    HERE / 'replay.py': 'e0d0c960707f752f078480974e082d237db3e08a614984c568001b81280e2fae',
    HERE / 'receipt.json': '8045faf656c4b231f381b052a24ba749056e2a3540e5a9c80533c52d1814e860',
    TRIAD / 'cpu-mp-field/replay.py': '1b96a9cab36fd7b91e8f6786f23130128690bdd1e3a69f4cf99865b1df402891',
    TRIAD / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
}
for _path, _digest in PINNED.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned file changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fb = load('mocha_ap_field_build', HERE / 'build.py')
mpr = load('mocha_cpu_mp_field_replay', TRIAD / 'cpu-mp-field/replay.py')
ab, mp, fw, rp = fb.ab, fb.mp, fb.fw, fb.rp
require, sha, run, pfx = fb.require, fb.sha, fb.run, fb.pfx

OUT = mp.R7 / 'ram-ap-gate-field-1'
NAME = 'mocha-triad-ap-gate-field-1.img'
REPLAY = HERE / 'replay.json'
HOLDS = TRIAD / 'EXPERIMENT-HOLDS.md'


def held():
    found = set(re.findall(r'\b[0-9a-f]{64}\b', HOLDS.read_text()))
    require(len(found) == 2, 'EXPERIMENT-HOLDS.md does not list the two held images')
    return found


def build(work, out):
    receipt = json.loads((HERE / 'receipt.json').read_text())
    owner = mp.owner
    pins = {**fb.PINS, **{p: owner.PINS[p] for p in (mp.BASE / 'passive-acpi.c', mp.BASE / 'board-touch.dtb',
                                                     mp.BASE / 'dsdt-1cpu.aml', owner.GUARD)}}
    for path, expected in pins.items():
        mp.pin(path, expected)
    media, reference = mp.read_json(mp.RECEIPT), mp.read_json(mp.CONTROL / 'verification.json')
    require(media['sha256'] == mp.PINS[mp.SOURCE] and media['gpt_sha256'] == mp.GPT_HASH
            and reference['raw_sha256'] == mp.RAW_HASH
            and reference['map_sha256'] == mp.PINS[mp.CONTROL / 'firmware.nm'], 'input receipts disagree')
    require(receipt['sources'] == {str(p.relative_to(ROOT)): sha(p) for p in
                                   (HERE / 'build.py', HERE / 'replay.py', fb.OBSERVER)},
            'sources differ from receipt.json')

    img = ab.images(work)
    control_inputs, wrappers, dt, control = mp.prepare_control(work)
    control_callers = ab.callers_of(ab.objdump_functions(work / 'control.elf'), 'do_bootefi_exec')
    ap_inputs, _ = fb.link_ap(work, control_inputs, wrappers, img)
    stage, inputs, objects, sym, nm = fb.link_field(work, ap_inputs, wrappers, fb.texts(), 'field')
    raw = stage / 'firmware.bin'
    link = receipt['link']
    require(sha(raw) == link['raw_sha256'] and hashlib.sha256(nm.encode()).hexdigest() == link['map_sha256']
            and all(objects[k] == link[k] for k in objects) and len(inputs) == link['inputs'],
            'the field link does not reproduce receipt.json')
    linked, _, observed = fb.field_checks(work, stage, sym, nm, img, dt, control_callers)
    require(linked == receipt['ap_linked_checks'] and observed == receipt['observer_checks'],
            'linked checks differ from receipt.json')
    (out / 'firmware.nm').write_text(nm)

    parts = fw.package_parts(mp.BASE / 'firmware-prefix.bin', raw, sym, dt, 'winpe')
    image_hash, layout = mp.read_back(out / NAME, control, parts, sym, dt)
    holds = held()
    require(image_hash not in holds, 'the packed image is a held image')

    packed = mpr.Packed(out / NAME, out / 'firmware.nm')
    data = raw.read_bytes()
    start, lo, hi, end = packed.base, packed.lo, packed.hi, packed.end
    require(packed.digest == image_hash and packed.gpt_hash == mp.GPT_HASH
            and bytes(packed.head) == data[:lo - start] and bytes(packed.tail) == data[hi - start:end - start],
            'packed code and data differ from the verified link')
    observer = rp.replay_all(packed)
    require(observer == receipt['observer_replay'], 'observer replay of the packed bytes differs from receipt.json')

    names = ('_start', '_end', 'diagnostic_media', 'diagnostic_media_end', '__wrap_main_loop',
             'mocha_show_ap_facts', 'mocha_board_facts', 'winprobe_install_acpi', 'mach_cpu_init', 'mab_smc',
             'do_bootefi_exec')
    result = dict(format='mocha-ap-gate-field-1',
                  scope='Host linker, complete artifact readback and Unicorn replays only.',
                  physical_boot=False, physical_values=None,
                  image=NAME, bytes=layout['image_bytes'], sha256=image_hash, layout=layout,
                  gpt_sha256=mp.GPT_HASH, source_image=mp.SOURCE.name, source_image_sha256=mp.PINS[mp.SOURCE],
                  source_receipt_sha256=mp.PINS[mp.RECEIPT], identical_entire_gpt=True,
                  inherited_wim_sha256=media['wim_sha256'], inherited_boot_chain=media['boot_chain'],
                  reference_raw_sha256=mp.RAW_HASH, reference_map_sha256=mp.PINS[mp.CONTROL / 'firmware.nm'],
                  ap_link_raw_sha256=receipt['ap_link']['raw_sha256'],
                  raw_sha256=sha(raw), map_sha256=sha(out / 'firmware.nm'), control_link_inputs=len(control_inputs),
                  link_inputs=len(inputs),
                  replaced_link_inputs=['ownerless-acpi.o -> ap-publisher.o', 'diagnostic.o'],
                  added_link_inputs=['ap-early.o', 'facts.o'], objects=objects,
                  link_receipt=str((HERE / 'receipt.json').relative_to(ROOT)),
                  link_receipt_sha256=PINNED[HERE / 'receipt.json'],
                  source_sha256={str(p.relative_to(ROOT)): sha(p) for p in
                                 (Path(__file__).resolve(), *PINNED, fb.OBSERVER, fb.FACTS, mp.LAUNCH)},
                  symbols={k: hex(sym[k]) for k in names}, launcher_chain=observed['launcher_chain'],
                  held_images_checked=sorted(holds), not_a_held_image=True,
                  physical_block_write_erase_return_zero=True, ap_launch_linked=True, mp_query_linked=False,
                  windows_started=False, observer_stops_in_wfi_loop=True, signed_boot_manager_replaced=False)
    (out / 'verification.json').write_text(json.dumps(result, indent=2) + '\n')
    (out / 'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.name}\n' for p in sorted(out.iterdir())))
    replayed = dict(format='mocha-ap-gate-field-packed-replay-1',
                    scope='Unicorn replay of the observer taken from the packed image bytes; synthetic values.',
                    image=dict(path=str((OUT / NAME).relative_to(ROOT)), bytes=layout['image_bytes'],
                               sha256=image_hash),
                    map_sha256=sha(out / 'firmware.nm'), verification_sha256=sha(out / 'verification.json'),
                    head_bytes=lo - start, observer_replay=observer, equal_to_link_receipt=True,
                    code_and_data_equal_to_link=True)
    return result, json.dumps(replayed, indent=2) + '\n'


def tree_hashes(folder):
    return {p.name: sha(mp.regular(p)) for p in folder.iterdir()}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--publish', action='store_true', help='create the host-only bundle once; never overwrite')
    mode.add_argument('--verify', action='store_true', help='rebuild in scratch and compare every published byte')
    args = ap.parse_args()
    if args.publish:
        require(not os.path.lexists(OUT) and not os.path.lexists(REPLAY), 'already published; use --verify')
    else:
        require(OUT.is_dir() and not OUT.is_symlink() and REPLAY.is_file(), 'no safe published result to verify')
    with tempfile.TemporaryDirectory(prefix='mocha-ap-field-pack-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):           # the firmware helpers print progress
        work = Path(tmp)
        out = work / 'out'
        out.mkdir()
        result, replayed = build(work, out)
        hashes = tree_hashes(out)
        require(hashes[NAME] == result['sha256'], 'readback image hash differs')
        if args.verify:
            require(tree_hashes(OUT) == hashes, 'published results differ from clean build')
            require(REPLAY.read_text() == replayed, 'replay.json differs')
        else:
            with tempfile.TemporaryDirectory(prefix='.ap-gate-field-', dir=OUT.parent) as stage:
                dest = Path(stage) / 'out'
                shutil.copytree(out, dest)
                require(not os.path.lexists(OUT) and tree_hashes(dest) == hashes, 'output exists or copy differs')
                dest.rename(OUT)
            with REPLAY.open('x') as f:
                f.write(replayed)
    print(f"PASS {NAME}: {result['bytes']} bytes, SHA-256 {result['sha256']}; entire source GPT identical; "
          f"not a held image; observer replay from the packed bytes equals the link receipt.")


if __name__ == '__main__':
    main()
