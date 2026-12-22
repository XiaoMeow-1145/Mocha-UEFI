#!/usr/bin/python3 -B
"""Pack the CPU1-3 CNTFRQ witness test image (../cpu-ap-win4/PLAN.md, stage 2.5) on this host. Never touches a
device.

Same recipe as ../cpu-ap-psci03g/pack.py (and the images before it): the same 256 MiB RAM disk taken from
the same source image, the same Android header, the physical block write and erase stubs returning 0. The
only differences from ../cpu-ap-psci03g's link (the image that ran on 2026-12-20 20:07) are those that
build.py (pinned below) makes and checks: the v2 resident and v2 witness gate of ../cpu-ap-cntfrq, one
read-only glue function mab_cntfrq(), one more printed line (WINPROBE CNTFRQ ...), and the observer's title
and tail. mab_smc() is unchanged: one call (0x84000003, 0, 0x40000000, 0); no core is powered unless the
trampoline is intact before and after the call and the call returned r0 = 0; then PWRGATE_TOGGLE 0x109,
0x10a, 0x10b, once each. No CNTFRQ write is added. On the board this image is an active AP-start experiment
(../EXPERIMENT-HOLDS.md, ../cpu-ap-win4/PLAN.md). The GICC entries are shown on the screen only; Windows is
not started.

Before packing, build.py's build() runs again without the mutations; its whole result must equal
receipt.json without the mutations. After packing:
  - mp.read_back() writes the image create-only and reads every byte back: Android header, the whole GPT
    identical to the source, suffix and DTB;
  - ../cpu-mp-field/replay.py's image parser (pinned) finds the code and data around the RAM disk equal to
    the verified link, so build.py's publisher and observer replays apply to the packed bytes;
  - the record sits in the packed bytes at its address with its initial value, and the trampoline constant
    at its address holds replay.TRAMP; mab_cntfrq at its address is the two words mrc CNTFRQ, bx lr;
  - replay.py runs the observer again from the packed bytes; the result must equal receipt.json's;
  - the image hash is not one of the hashes in ../EXPERIMENT-HOLDS.md nor any earlier AP image.
--publish creates build/windows-triad-r7/ram-ap-cntfrq3-1 and replay.json here, once; it never
overwrites. --verify rebuilds everything in scratch and compares every published byte and replay.json:
the second, independent build.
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
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent

PINNED = {
    HERE / 'build.py': 'aa3f23d5263b9dd17f04742598ed37de5b37f766b6ef88a74b72f1da535804b8',
    HERE / 'replay.py': '036f9cf493e14b57025067cf340747536147dad0afaccd41bc0d06d8c704eda7',
    HERE / 'receipt.json': '9d935a598b6135bede00e46a9bc84a7cdf1d0d1103b2dae9beb985d45589ff58',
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


b = load('mocha_ap_cntfrq3_build', HERE / 'build.py')
mpr = load('mocha_cpu_mp_field_replay', TRIAD / 'cpu-mp-field/replay.py')
ib, qr = b.ib, b.cr
af, ab, mp, fw = ib.af, ib.ab, ib.mp, ib.fw
require, sha = b.require, b.sha

OUT = mp.R7 / 'ram-ap-cntfrq3-1'
NAME = 'mocha-triad-ap-cntfrq3-1.img'
REPLAY = HERE / 'replay.json'
HOLDS = TRIAD / 'EXPERIMENT-HOLDS.md'
EARLIER = {'32dd1f18c18aeb20b3748853a42298c2ed5bd053d4552cae63ed07147f1a8061': 'gate image, ran 2026-12-13 12:18',
           'c6269e5d8b82594b61297dc366fea171f56886d7294d0aceebcfd15a63239c1b': 'SMC return probe, ran 2026-12-13 13:37',
           '40e9c18b8c50bb984014b695e1a531b5b9ca2ceb349628d914355f557020fc39': 'SMC argument probe, ran 2026-12-13 14:33',
           'b776910ca5b882c6990dbfd944ecb76e6b636c4997f09176d28febd8c2ff5430':
               'SMC public-caller probe, ran 2026-12-13 23:52',
           '232fe0719e5144b7b07b2d25e116a6f31a2a2d43c6b2208f4efbea7ac8a1160c':
               'CPU1 IRAM-entry test (../cpu-ap-iram1), packed, never run',
           '812bb65471f01b38ac87cf4fdb893891e5ee3b8fbae0f50bf58996b5508eeca4':
               'PSCI-form call probe (../cpu-ap-psciprobe), ran 2026-12-19 18:37 and 18:48',
           '360f861beda6441869f400b89277a9d982f4a29557bbe7cfd3eed77a72a2d474':
               'gated CPU1 IRAM-entry test (../cpu-ap-psci01g), ran 2026-12-20 19:06',
           '976cf5e65876b7c05099a902d304f4570aa40220d0d882bff5434c2e5c4c49fb':
               'CPU1-3 IRAM-entry test (../cpu-ap-psci03g), ran 2026-12-20 20:07'}


def held():
    found = set(re.findall(r'\b[0-9a-f]{64}\b', HOLDS.read_text()))
    require(len(found) == 2, 'EXPERIMENT-HOLDS.md does not list the two held images')
    return found


def rebuild(work):
    """build.py's build() without the mutations; keeps the control parts, this image's link and the DTB."""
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
    require(set(kept) == {'control', 'field', 'psci03g', 'cntfrq3'}, f'unexpected link calls {sorted(kept)}')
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
    require(receipt['sources'] == {str(p.relative_to(ROOT)): sha(p) for p in (HERE / 'build.py', HERE / 'replay.py')},
            'sources differ from receipt.json')

    result, kept = rebuild(work)
    result = json.loads(json.dumps(result))            # as receipt.json holds it: tuples -> lists, int keys -> str
    want = {k: v for k, v in receipt.items() if k != 'mutations'}
    require(result == want, 'build.py without mutations does not reproduce receipt.json: ' +
            str(sorted(k for k in want if result.get(k) != want[k])))
    control_inputs, _, dt, control = kept['control']
    stage, inputs, objects, sym, nm = kept['cntfrq3']
    raw = stage / 'firmware.bin'
    link = receipt['link']
    require(sha(raw) == link['raw_sha256'] and hashlib.sha256(nm.encode()).hexdigest() == link['map_sha256']
            and all(objects[k] == link[k] for k in objects) and len(inputs) == link['inputs'],
            "this image's link does not reproduce receipt.json")
    (out / 'firmware.nm').write_text(nm)

    parts = fw.package_parts(mp.BASE / 'firmware-prefix.bin', raw, sym, dt, 'winpe')
    image_hash, layout = mp.read_back(out / NAME, control, parts, sym, dt)
    holds = held()
    require(image_hash not in holds | set(EARLIER), 'the packed image is a held image or an earlier image')

    packed = mpr.Packed(out / NAME, out / 'firmware.nm')
    data = raw.read_bytes()
    start, lo, hi, end = packed.base, packed.lo, packed.hi, packed.end
    require(packed.digest == image_hash and packed.gpt_hash == mp.GPT_HASH
            and bytes(packed.head) == data[:lo - start] and bytes(packed.tail) == data[hi - start:end - start],
            'packed code and data differ from the verified link')
    rec = packed.sym(qr.RECORD)
    require(rec == int(receipt['record_checks']['address'], 16) and start <= rec and rec + ib.SIZE <= lo
            and bytes(packed.head[rec - start:rec - start + ib.SIZE]) == (bytes(4) + b'\xff' * 28) * 2,
            'record missing from the packed image or not at its initial value')
    tramp = packed.sym(ib.TRAMP_SYMBOL)
    size = 4 * len(qr.TRAMP)
    require(tramp == int(receipt['trampoline']['linked']['address'], 16) and start <= tramp and tramp + size <= lo
            and bytes(packed.head[tramp - start:tramp - start + size]) == struct.pack('<%dI' % len(qr.TRAMP),
                                                                                      *qr.TRAMP),
            'trampoline constant missing from the packed image or different')
    timer = packed.sym('mab_cntfrq')
    require(timer == int(receipt['cntfrq']['linked']['address'], 16) and start <= timer and timer + 8 <= lo
            and bytes(packed.head[timer - start:timer - start + 8]) == struct.pack('<2I', 0xee1e0f10, 0xe12fff1e),
            'mab_cntfrq in the packed image is not mrc p15, 0, r0, c14, c0, 0; bx lr')
    observer = qr.replay_all(packed)
    require(observer == receipt['observer_replay'], 'observer replay of the packed bytes differs from receipt.json')

    names = ('_start', '_end', 'diagnostic_media', 'diagnostic_media_end', '__wrap_main_loop',
             'mocha_show_ap_facts', 'mocha_board_facts', 'winprobe_install_acpi', 'mach_cpu_init', 'mab_smc',
             'mab_cntfrq', qr.RECORD, ib.TRAMP_SYMBOL, 'do_bootefi_exec')
    result = dict(format='mocha-ap-cntfrq3-1',
                  scope='Host linker, complete artifact readback and Unicorn replays only.',
                  physical_boot=False, physical_values=None,
                  image=NAME, bytes=layout['image_bytes'], sha256=image_hash, layout=layout,
                  gpt_sha256=mp.GPT_HASH, source_image=mp.SOURCE.name, source_image_sha256=mp.PINS[mp.SOURCE],
                  source_receipt_sha256=mp.PINS[mp.RECEIPT], identical_entire_gpt=True,
                  inherited_wim_sha256=media['wim_sha256'], inherited_boot_chain=media['boot_chain'],
                  reference_raw_sha256=mp.RAW_HASH, reference_map_sha256=mp.PINS[mp.CONTROL / 'firmware.nm'],
                  gate_link_raw_sha256=receipt['reproduced']['cpu_ap_field']['raw_sha256'],
                  psci03g_link_raw_sha256=receipt['reproduced']['cpu_ap_psci03g']['raw_sha256'],
                  earlier_images=EARLIER,
                  raw_sha256=sha(raw), map_sha256=sha(out / 'firmware.nm'), control_link_inputs=len(control_inputs),
                  link_inputs=len(inputs),
                  differences_from_psci03g_link=['resident image: v2 of ../cpu-ap-cntfrq (records CNTFRQ at +0xf38)',
                                                 'witness gate: v2 of ../cpu-ap-cntfrq (BAD_TIMER = 9)',
                                                 'mab_cntfrq(): one read-only MRC of CNTFRQ on CPU0',
                                                 'one more printed line: WINPROBE CNTFRQ cpu0= cpu1= cpu2= cpu3=',
                                                 'observer title and tail name the CNTFRQ test (launcher object: '
                                                 'mocha_show_ap_facts)'],
                  images=receipt['images'],
                  cntfrq=dict(symbol='mab_cntfrq', address=hex(timer), words=['ee1e0f10', 'e12fff1e'],
                              read_only=True, cntfrq_writes_added=0, resident_v2_linked=True, gate_v2_linked=True,
                              values='recorded; compared with each other and with 0 only'),
                  call=receipt['call'], objects=objects,
                  record=dict(symbol=qr.RECORD, address=hex(rec), bytes=ib.SIZE,
                              initial='(00000000 then ffffffff x7) x 2'),
                  trampoline=dict(symbol=ib.TRAMP_SYMBOL, address=hex(tramp), bytes=size,
                                  words=['%08x' % w for w in qr.TRAMP],
                                  source_sha256=receipt['trampoline']['assembled']['source_sha256']),
                  link_receipt=str((HERE / 'receipt.json').relative_to(ROOT)),
                  link_receipt_sha256=PINNED[HERE / 'receipt.json'],
                  source_sha256={str(p.relative_to(ROOT)): sha(p) for p in
                                 (Path(__file__).resolve(), *PINNED, af.FACTS, mp.LAUNCH)},
                  symbols={k: hex(sym[k]) for k in names},
                  launcher_chain=receipt['observer_checks']['launcher_chain'],
                  held_images_checked=sorted(holds), not_a_held_image=True, not_an_earlier_image=True,
                  physical_block_write_erase_return_zero=True, ap_launch_linked=True, iram_record_linked=True,
                  one_call=True, call_registers='r0=0x84000003 r1=0 r2=0x40000000 r3-r7=0',
                  iram_trampoline_kept_until_power_off=True, cores_configured=['CPU1', 'CPU2', 'CPU3'],
                  active_ap_start_experiment=True, cores_powered_at_most=['CPU1', 'CPU2', 'CPU3'],
                  power_only_if_iram_intact_and_r0_zero=True,
                  pmc_writes_at_most=['PWRGATE_TOGGLE 0x109', 'PWRGATE_TOGGLE 0x10a', 'PWRGATE_TOGGLE 0x10b'],
                  four_gicc_shown_on_screen_only=True, plan=str((TRIAD / 'cpu-ap-win4/PLAN.md').relative_to(ROOT)), trampoline_changes_cpu_state=False,
                  mp_query_linked=False, windows_started=False, observer_stops_in_wfi_loop=True,
                  signed_boot_manager_replaced=False)
    (out / 'verification.json').write_text(json.dumps(result, indent=2) + '\n')
    (out / 'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.name}\n' for p in sorted(out.iterdir())))
    replayed = dict(format='mocha-ap-cntfrq3-packed-replay-1',
                    scope='Unicorn replay of the observer taken from the packed image bytes; synthetic values, '
                          'records and slots.',
                    image=dict(path=str((OUT / NAME).relative_to(ROOT)), bytes=layout['image_bytes'],
                               sha256=image_hash),
                    map_sha256=sha(out / 'firmware.nm'), verification_sha256=sha(out / 'verification.json'),
                    head_bytes=lo - start, record_address=hex(rec), trampoline_address=hex(tramp),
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
    with tempfile.TemporaryDirectory(prefix='mocha-ap-cntfrq3-pack-', dir='/var/tmp') as tmp, \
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
            with tempfile.TemporaryDirectory(prefix='.ap-cntfrq3-', dir=OUT.parent) as stage:
                dest = Path(stage) / 'out'
                shutil.copytree(out, dest)
                require(not os.path.lexists(OUT) and tree_hashes(dest) == hashes, 'output exists or copy differs')
                dest.rename(OUT)
            with REPLAY.open('x') as f:
                f.write(replayed)
    print(f"PASS {NAME}: {result['bytes']} bytes, SHA-256 {result['sha256']}; entire source GPT identical; "
          f"not a held or earlier image; observer replay from the packed bytes equals the link receipt.")


if __name__ == '__main__':
    main()
