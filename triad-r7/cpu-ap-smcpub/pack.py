#!/usr/bin/python3 -B
"""Pack the SMC public-caller probe image on this host (PLAN.md §8). Never touches a device.

Same recipe as the 14:33 SMC argument probe image (../cpu-ap-smcarg/pack.py),
the 13:37 SMC return probe, the 12:18 gate image and the December 12 image
before them: the same 256 MiB RAM disk taken from the same source image, the
same Android header, the physical block write and erase stubs returning 0.
The only differences are the two that build.py (pinned below) makes and
checks: mab_smc() issues the launch call twice as the public caller does
(r1 = 0x40000000, r3-r7 = 0; call B after a 256-byte stub has been written to
IRAM, which is written back afterwards), records everything and returns 1 (no
core is powered), and the observer shows the IRAM words and the two calls
before the 27 board values and then stops.

Before packing, build.py's build() runs again without the mutations; its whole
result must equal receipt.json without the mutations (the three identity
links, the probe link, object comparison, linked, record and stub checks,
publisher and observer replays, judge self-test). After packing:
  - mp.read_back() writes the image create-only and reads every byte back:
    Android header, the whole GPT identical to the source, suffix and DTB;
  - ../cpu-mp-field/replay.py's image parser (pinned) finds the code and data
    around the RAM disk equal to the verified link, so build.py's publisher
    and observer replays apply to the packed bytes;
  - the record sits in the packed bytes at its address with its initial value,
    and the stub constant at its address holds wfe; b <wfe>;
  - replay.py runs the observer again from the packed bytes; the result must
    equal receipt.json's;
  - the image hash is not one of the hashes in ../EXPERIMENT-HOLDS.md, nor
    any of the three images that ran on December 13 (12:18, 13:37, 14:33).
--publish creates build/windows-triad-r7/ram-ap-smcpub-probe-1 and replay.json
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
    HERE / 'build.py': '36d4bc8ae798ac67fad9c68dc5a96d82ed40069c5c988e5d6125a95b2b059ed0',
    HERE / 'replay.py': '0f3854d8b520dc2350e15d0af50186831502931472a01bccecbff60b40133f98',
    HERE / 'observe.h': 'ef28a6c6c39b394e3c090697002bdf4c75e9d457542b7ec4a592be3cbacdddb3',
    HERE / 'receipt.json': 'd880d3ea04633a79b7b6044edf9211ce53357b0231793c30cf31841b15931ebb',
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


b = load('mocha_ap_smcpub_build', HERE / 'build.py')
mpr = load('mocha_cpu_mp_field_replay', TRIAD / 'cpu-mp-field/replay.py')
af, ab, mp, fw, pr = b.af, b.ab, b.mp, b.fw, b.pr
require, sha = b.require, b.sha

OUT = mp.R7 / 'ram-ap-smcpub-probe-1'
NAME = 'mocha-triad-ap-smcpub-probe-1.img'
REPLAY = HERE / 'replay.json'
HOLDS = TRIAD / 'EXPERIMENT-HOLDS.md'
EARLIER = {'32dd1f18c18aeb20b3748853a42298c2ed5bd053d4552cae63ed07147f1a8061': 'gate image, ran 2026-12-13 12:18',
           'c6269e5d8b82594b61297dc366fea171f56886d7294d0aceebcfd15a63239c1b': 'SMC return probe, ran 2026-12-13 13:37',
           '40e9c18b8c50bb984014b695e1a531b5b9ca2ceb349628d914355f557020fc39': 'SMC argument probe, ran 2026-12-13 14:33'}


def held():
    found = set(re.findall(r'\b[0-9a-f]{64}\b', HOLDS.read_text()))
    require(len(found) == 2, 'EXPERIMENT-HOLDS.md does not list the two held images')
    return found


def rebuild(work):
    """build.py's build() without the mutations; keeps the control parts, the probe link and the DTB."""
    kept = {}
    prepare, link_field = mp.prepare_control, af.link_field

    def keep_control(w):
        kept['control'] = out = prepare(w)
        return out

    def keep_link(w, ap_inputs, wrappers, texts, tag):
        kept[tag] = out = link_field(w, ap_inputs, wrappers, texts, tag)
        return out

    mp.prepare_control, af.link_field = keep_control, keep_link
    try:
        result = b.build(work, mutate=False)
    finally:
        mp.prepare_control, af.link_field = prepare, link_field
    require(set(kept) == {'control', 'field', 'smcarg', 'probe'}, f'unexpected link calls {sorted(kept)}')
    return result, kept


def build(work, out):
    receipt = json.loads((HERE / 'receipt.json').read_text())
    owner = mp.owner                                   # the same extra pins as ../cpu-ap-field/pack.py
    for path in (mp.BASE / 'passive-acpi.c', mp.BASE / 'board-touch.dtb', mp.BASE / 'dsdt-1cpu.aml', owner.GUARD):
        mp.pin(path, owner.PINS[path])
    media, reference = mp.read_json(mp.RECEIPT), mp.read_json(mp.CONTROL / 'verification.json')
    require(media['sha256'] == mp.PINS[mp.SOURCE] and media['gpt_sha256'] == mp.GPT_HASH
            and reference['raw_sha256'] == mp.RAW_HASH
            and reference['map_sha256'] == mp.PINS[mp.CONTROL / 'firmware.nm'], 'input receipts disagree')
    require(receipt['sources'] == {str(p.relative_to(ROOT)): sha(p) for p in
                                   (HERE / 'build.py', HERE / 'replay.py', HERE / 'observe.h')},
            'sources differ from receipt.json')

    result, kept = rebuild(work)
    want = {k: v for k, v in receipt.items() if k != 'mutations'}
    require(result == want, 'build.py without mutations does not reproduce receipt.json: ' +
            str(sorted(k for k in want if result.get(k) != want[k])))
    control_inputs, _, dt, control = kept['control']
    stage, inputs, objects, sym, nm = kept['probe']
    raw = stage / 'firmware.bin'
    link = receipt['link']
    require(sha(raw) == link['raw_sha256'] and hashlib.sha256(nm.encode()).hexdigest() == link['map_sha256']
            and all(objects[k] == link[k] for k in objects) and len(inputs) == link['inputs'],
            'the probe link does not reproduce receipt.json')
    (out / 'firmware.nm').write_text(nm)

    parts = fw.package_parts(mp.BASE / 'firmware-prefix.bin', raw, sym, dt, 'winpe')
    image_hash, layout = mp.read_back(out / NAME, control, parts, sym, dt)
    holds = held()
    require(image_hash not in holds | set(EARLIER), 'the packed image is a held image or an earlier field image')

    packed = mpr.Packed(out / NAME, out / 'firmware.nm')
    data = raw.read_bytes()
    start, lo, hi, end = packed.base, packed.lo, packed.hi, packed.end
    require(packed.digest == image_hash and packed.gpt_hash == mp.GPT_HASH
            and bytes(packed.head) == data[:lo - start] and bytes(packed.tail) == data[hi - start:end - start],
            'packed code and data differ from the verified link')
    rec = packed.sym(pr.RECORD)
    require(rec == int(receipt['record_checks']['address'], 16) and start <= rec and rec + b.SIZE <= lo
            and bytes(packed.head[rec - start:rec - start + b.SIZE]) == (bytes(4) + b'\xff' * 28) * (pr.CALLS + 1),
            'record missing from the packed image or not at its initial value')
    stub = packed.sym(b.STUB_SYMBOL)
    want_stub = b''.join(w.to_bytes(4, 'little') for w in pr.STUB[:2])
    require(stub == int(receipt['stub_checks']['address'], 16) and start <= stub and stub + 8 <= lo
            and bytes(packed.head[stub - start:stub - start + 8]) == want_stub,
            'IRAM stub constant missing from the packed image or different')
    observer = pr.replay_all(packed)
    require(observer == receipt['observer_replay'], 'observer replay of the packed bytes differs from receipt.json')

    names = ('_start', '_end', 'diagnostic_media', 'diagnostic_media_end', '__wrap_main_loop',
             'mocha_show_ap_facts', 'mocha_board_facts', 'winprobe_install_acpi', 'mach_cpu_init', 'mab_smc',
             pr.RECORD, b.STUB_SYMBOL, 'do_bootefi_exec')
    result = dict(format='mocha-ap-smcpub-probe-1',
                  scope='Host linker, complete artifact readback and Unicorn replays only.',
                  physical_boot=False, physical_values=None,
                  image=NAME, bytes=layout['image_bytes'], sha256=image_hash, layout=layout,
                  gpt_sha256=mp.GPT_HASH, source_image=mp.SOURCE.name, source_image_sha256=mp.PINS[mp.SOURCE],
                  source_receipt_sha256=mp.PINS[mp.RECEIPT], identical_entire_gpt=True,
                  inherited_wim_sha256=media['wim_sha256'], inherited_boot_chain=media['boot_chain'],
                  reference_raw_sha256=mp.RAW_HASH, reference_map_sha256=mp.PINS[mp.CONTROL / 'firmware.nm'],
                  smcarg_link_raw_sha256=receipt['reproduced']['cpu_ap_smcarg']['raw_sha256'],
                  earlier_field_images=EARLIER,
                  raw_sha256=sha(raw), map_sha256=sha(out / 'firmware.nm'), control_link_inputs=len(control_inputs),
                  link_inputs=len(inputs),
                  differences_from_smcarg_image=['mab_smc() issues the launch call twice as the public caller does '
                                                 '(r1 = 0x40000000, r3-r7 = 0), writes a 256-byte stub to IRAM '
                                                 'between the calls and writes IRAM back afterwards, records '
                                                 'everything and returns 1 (ap-publisher.o, plus the 8-byte stub '
                                                 'constant)',
                                                 'observer shows the IRAM words and the two calls first '
                                                 '(launcher object)'],
                  calls=receipt['calls'], objects=objects,
                  record=dict(symbol=pr.RECORD, address=hex(rec), bytes=b.SIZE,
                              initial='(00000000 then ffffffff x7) x 3'),
                  stub=dict(symbol=b.STUB_SYMBOL, address=hex(stub), bytes=8, words=['e320f002', 'eafffffd']),
                  link_receipt=str((HERE / 'receipt.json').relative_to(ROOT)),
                  link_receipt_sha256=PINNED[HERE / 'receipt.json'],
                  source_sha256={str(p.relative_to(ROOT)): sha(p) for p in
                                 (Path(__file__).resolve(), *PINNED, af.FACTS, mp.LAUNCH)},
                  symbols={k: hex(sym[k]) for k in names},
                  launcher_chain=receipt['observer_checks']['launcher_chain'],
                  held_images_checked=sorted(holds), not_a_held_image=True, not_an_earlier_field_image=True,
                  physical_block_write_erase_return_zero=True, ap_launch_linked=True, smc_record_linked=True,
                  two_registration_calls=True, r3_to_r7_zero=True, iram_written_and_restored=True,
                  mab_smc_returns_nonzero=True, cores_powered=False,
                  mp_query_linked=False, windows_started=False, observer_stops_in_wfi_loop=True,
                  signed_boot_manager_replaced=False)
    (out / 'verification.json').write_text(json.dumps(result, indent=2) + '\n')
    (out / 'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.name}\n' for p in sorted(out.iterdir())))
    replayed = dict(format='mocha-ap-smcpub-packed-replay-1',
                    scope='Unicorn replay of the observer taken from the packed image bytes; synthetic values '
                          'and synthetic records.',
                    image=dict(path=str((OUT / NAME).relative_to(ROOT)), bytes=layout['image_bytes'],
                               sha256=image_hash),
                    map_sha256=sha(out / 'firmware.nm'), verification_sha256=sha(out / 'verification.json'),
                    head_bytes=lo - start, record_address=hex(rec), stub_address=hex(stub),
                    observer_replay=observer, equal_to_link_receipt=True, code_and_data_equal_to_link=True)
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
    with tempfile.TemporaryDirectory(prefix='mocha-ap-smcpub-pack-', dir='/var/tmp') as tmp, \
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
            with tempfile.TemporaryDirectory(prefix='.ap-smcpub-probe-', dir=OUT.parent) as stage:
                dest = Path(stage) / 'out'
                shutil.copytree(out, dest)
                require(not os.path.lexists(OUT) and tree_hashes(dest) == hashes, 'output exists or copy differs')
                dest.rename(OUT)
            with REPLAY.open('x') as f:
                f.write(replayed)
    print(f"PASS {NAME}: {result['bytes']} bytes, SHA-256 {result['sha256']}; entire source GPT identical; "
          f"not a held or earlier field image; observer replay from the packed bytes equals the link receipt.")


if __name__ == '__main__':
    main()
