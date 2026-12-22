#!/usr/bin/python3 -B
"""Offline link of the CPU1-3 IRAM-entry test (PLAN.md, stage 2). Never packs; nothing here runs on a
device.

The image is ../cpu-ap-psci01g's (which ran on the board on 2026-12-20 19:06: PASS for CPU1) with two changes,
both exact text edits to staged copies:
  - ap-retain.c: mar_cores() is the original again (../cpu-ap-iram1's one-line edit is not applied), so CPU1,
    CPU2 and CPU3 are configured and ../cpu-ap-launch prepares and powers them in that order
    (PWRGATE_TOGGLE 0x109, 0x10a, 0x10b, once each; a partition that is already on is left alone);
  - observe.h (../cpu-ap-iram1's): the title and the tail line name CPU1-3.
mab_smc() is ../cpu-ap-psci01g's, unchanged: one call (r0 = 0x84000003, r1 = 0, r2 = 0x40000000, r3-r7 = 0);
it returns 0 only if the trampoline is intact before and after the call and the call returned r0 = 0, and
only then any core is powered.

One scratch directory, in this order:
  1. ../cpu-ap-board's link; 2. ../cpu-ap-field's field link (2026-12-13 12:18);
  3. ../cpu-ap-psci01g's AP and field links; each must reproduce its receipt;
  4. this image's AP and field links.
Checks: ../cpu-ap-iram1's trampoline, record, observer and linked checks; object comparison with link 2
(ap-publisher.o: only .text.mab_smc and the record and trampoline objects; the launcher object: only the
observer) and with link 3 (ap-publisher.o: only .text.winprobe_install_acpi, into which mar_cores() is
inlined; the launcher object: only the observer; ap-early.o and facts.o byte-identical); replay.py (this
directory) publisher, observer and judge replays; mutations (the 13 of ../cpu-ap-field and the list below),
each relinked, must be rejected.
--write creates receipt.json once; --verify compares a fresh run with it.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
G1DIR = TRIAD / 'cpu-ap-psci01g'

SCRIPTS = {
    G1DIR / 'build.py': 'a04bc060d2c90390f1b70630246e5529e759f4552329e629f59bcfb61ac7b645',
    G1DIR / 'replay.py': 'd0b55644b268889066341f79e821781e639c59f59d7b9582f188fb5c9b0c7587',   # replay.py's origin
    G1DIR / 'receipt.json': 'ad2de6f2d3d682c93262e7eb70e72ce8e333d85637beadbe66fabd21a4946dc8',
}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned file changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g1 = load('mocha_ap_psci01g_build_for_psci03g', G1DIR / 'build.py')
p1, ib = g1.p1, g1.ib
qr = load('mocha_ap_psci03g_replay', HERE / 'replay.py')
sa, sb, af, ab, mp = ib.sa, ib.sb, ib.af, ib.ab, ib.mp
require, sha = sa.require, sa.sha
RECEIPT = HERE / 'receipt.json'

# ---- the source changes ---------------------------------------------------------------------------
OLD_TITLE = 'Mocha R7 | IRAM entry, CPU1 only, then board facts (read only)'
OLD_TAIL = 'Mocha R7 | CPU1 test done | Windows will not start | hold power to turn off'
TITLE, TAIL = qr.HEAD[0], qr.TAIL
CORES = 'generation = n ? MAR_GENERATION'          # the original line of mar_cores(): CPU1, CPU2 and CPU3


def three_retain():
    """ap-retain.c as ../cpu-ap-field staged it: mar_cores() configures CPU1, CPU2 and CPU3."""
    text = mp.regular(ib.RETAIN).read_text()
    require(text.count(ib.OLD_CORES) == 1 and text.count(CORES) == 1 and ib.NEW_CORES not in text,
            'mar_cores() in ap-retain.c changed')
    return text


def three_texts():
    texts = ib.iram_texts()
    obs = texts['observe.h']
    for old, new in ((OLD_TITLE, TITLE), (OLD_TAIL, TAIL)):
        require(obs.count(old) == 1, f'observer anchor: {old}')
        obs = obs.replace(old, new)
    return dict(texts, **{'observe.h': obs})


MARKERS = tuple({OLD_TITLE: TITLE, OLD_TAIL: TAIL}.get(m[:-2].decode(), m[:-2].decode()).encode() + b'\n\0'
                for m in ib.MARKERS)
require(sum(a != b for a, b in zip(MARKERS, ib.MARKERS)) == 2, 'observer markers')

# ---- mutations -----------------------------------------------------------------------------------
DROPPED = ('CPU2 configured as well', 'no AP configured (CPU0 only)')     # anchored on iram1's mar_cores() line


def new_mutations(observer):
    kept = [m for m in G1_NEW_MUTATIONS(observer) if m[0] not in DROPPED]
    require(len(kept) == len(G1_NEW_MUTATIONS(observer)) - len(DROPPED), 'psci01g mutation labels changed')
    return kept + [
        ('only CPU1 configured (the stage 1 image)', 'ap-retain.c', [(CORES, 'generation = n == 1 ? MAR_GENERATION')]),
        ('CPU3 not configured', 'ap-retain.c', [(CORES, 'generation = n && n < 3 ? MAR_GENERATION')]),
        ('CPU1 not configured', 'ap-retain.c', [(CORES, 'generation = n > 1 ? MAR_GENERATION')]),
        ('no AP configured (CPU0 only)', 'ap-retain.c', [(CORES, 'generation = n == 4 ? MAR_GENERATION')]),
        ('observer title of the stage 1 test', 'observe.h', [(TITLE, OLD_TITLE)]),
        ('observer tail of the stage 1 test', 'observe.h', [(TAIL, OLD_TAIL)]),
    ]


G1_NEW_MUTATIONS = g1.new_mutations
ib.ir = qr                      # ../cpu-ap-iram1's helpers look these up when they run
ib.new_mutations = new_mutations
ib.MARKERS = MARKERS
ib.PUB_CHANGED = ['.text.mab_smc']      # against the 12:18 link: mar_cores() is the original, so only mab_smc

LIMITS = [
    'Host link, object, symbol and Unicorn checks only. No boot image was packed by this script; nothing ran '
    'on a device.',
    'On the board this image is an active AP-start experiment (../EXPERIMENT-HOLDS.md): it needs the plan '
    '(PLAN.md), a recovery path and the owner\'s consent before any use.',
    'No core is powered unless the trampoline is intact before and after the call and the call returned r0 = 0. '
    'Then CPU1, CPU2 and CPU3 are powered in that order: PWRGATE_TOGGLE 0x109, 0x10a, 0x10b, once each, a '
    'partition that is already on left alone (../cpu-ap-launch, unchanged).',
    'On the board only CPU1 has been powered this way (2026-12-20 19:06, ../2026-12-20-ap-psci01g-1-field.json). '
    'That the one call serves CPU2 and CPU3 as well is an inference from the board\'s Android kernel '
    '(../cpu-android-smp), not a reading; it is what this test would measure. What three powered cores do to '
    'supply and temperature is not modelled; the cores wait in their parking pages and Windows is not started.',
    'The four GICC entries are published by the unchanged witness-gated publisher of ../cpu-ap-board and shown '
    'on the screen; do_bootefi_exec is not reached from the launcher (observer checks), so no table is handed '
    'to Windows.',
    'The call is a model in the publisher replay: it answers r0 as each scenario says, takes the address or not '
    'as each scenario says (default: taken when r0 = 0), and a core powered after the address was taken starts '
    'at it in the scenario\'s entry state. It cannot predict what the board does.',
    'Everything else is ../cpu-ap-psci01g\'s, ../cpu-ap-psci01\'s and ../cpu-ap-iram1\'s, with their limits '
    '(their receipts list them).',
]

PUB_ONLY = ['.text.winprobe_install_acpi']      # mar_cores() is inlined into it


def against_psci01g(qobj, qearly, qstage, nobj, nearly, stage):
    """Against ../cpu-ap-psci01g's link: mar_cores (inlined) in ap-publisher.o, the observer in the launcher."""
    pub = sb.object_diff(qobj, nobj)
    require(pub['changed_sections'] == PUB_ONLY and not pub['added_sections'] and not pub['removed_sections'] and
            not pub['added_symbols'] and not pub['removed_symbols'],
            f'ap-publisher.o differs beyond mar_cores: {pub}')
    launcher = sb.object_diff(qstage / 'diagnostic-ap-field.o', stage / 'diagnostic-ap-field.o')
    require(launcher['changed_sections'] == ['.text.mocha_show_ap_facts'] and not launcher['added_sections'] and
            not launcher['removed_sections'] and not launcher['added_symbols'] and not launcher['removed_symbols'],
            f'the launcher object differs beyond the observer: {launcher}')
    same = dict(facts=sha(qstage / 'facts.o') == sha(stage / 'facts.o'), ap_early=sha(qearly) == sha(nearly))
    require(all(same.values()), f'facts.o or ap-early.o differs from psci01g: {same}')
    return dict(against='../cpu-ap-psci01g link', ap_publisher=pub, launcher=launcher,
                byte_identical={k: True for k in same})


def build(work, mutate=True):
    for path, digest in ib.PINS.items():
        require(sha(mp.regular(path)) == digest, f'pinned input changed: {path}')
    img = ab.images(work)
    control_inputs, wrappers, dt, _ = mp.prepare_control(work)
    control_callers = ab.callers_of(ab.objdump_functions(work / 'control.elf'), 'do_bootefi_exec')

    ap_inputs, want_ab = af.link_ap(work, control_inputs, wrappers, img)            # 1: ../cpu-ap-board
    require(hashlib.sha256(img['resident']).hexdigest() == want_ab['images']['resident_sha256'] and
            hashlib.sha256(img['entry']).hexdigest() == want_ab['images']['entry_sha256'],
            'resident or ap-entry image differs from ../cpu-ap-board/receipt.json')
    want_af = json.loads(sb.AF_RECEIPT.read_text())
    fstage, _, fobjects, _, fnm = af.link_field(work, ap_inputs, wrappers, af.texts(), 'field')
    require(sha(fstage / 'firmware.bin') == want_af['link']['raw_sha256'] and
            hashlib.sha256(fnm.encode()).hexdigest() == want_af['link']['map_sha256'] and
            all(want_af['link'][k] == v for k, v in fobjects.items()),
            'the field link does not reproduce ../cpu-ap-field/receipt.json')         # 2: 2026-12-13 12:18
    fpub, fearly = work / 'ap-publisher-firmware.o', work / 'ap-early-firmware.o'
    require(sha(fpub) == want_ab['link']['object_sha256'] and sha(fearly) == want_ab['link']['early_object_sha256'],
            'the 12:18 publisher objects are not those of ../cpu-ap-board/receipt.json')

    want_g1 = json.loads((G1DIR / 'receipt.json').read_text())                      # 3: ../cpu-ap-psci01g
    qstaged, (qobj, qearly), qinputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                  {'ap-board.c': g1.gated_board(), 'ap-retain.c': ib.iram_retain()},
                                                  'psci01g')
    qstage, _, qobjects, _, qnm = af.link_field(work, qinputs, wrappers, ib.iram_texts(), 'psci01g')
    require(sha(qstage / 'firmware.bin') == want_g1['link']['raw_sha256'] and
            hashlib.sha256(qnm.encode()).hexdigest() == want_g1['link']['map_sha256'] and
            all(want_g1['link'][k] == v for k, v in qobjects.items()) and
            sha(qobj) == want_g1['ap_link']['publisher_object_sha256'] and qstaged == want_g1['ap_link']['staged'],
            'the psci01g link does not reproduce ../cpu-ap-psci01g/receipt.json')

    assembled = ib.tramp_assembled(work)
    require(assembled == want_g1['trampoline']['assembled'], 'trampoline differs from psci01g')
    board, retain, texts = g1.gated_board(), three_retain(), three_texts()           # 4: this image
    nstaged, (nobj, nearly), ninputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                  {'ap-board.c': board, 'ap-retain.c': retain}, 'psci03g')
    stage, inputs, objects, sym, nm = af.link_field(work, ninputs, wrappers, texts, 'psci03g')
    require(objects['facts_object_sha256'] == af.dec12_reader(), 'facts.o differs from the December 12 reader')
    diff = ib.minimal_diff(fpub, fearly, fstage, nobj, nearly, stage)
    diff_g1 = against_psci01g(qobj, qearly, qstage, nobj, nearly, stage)
    field_funcs = ab.objdump_functions(fstage / 'firmware.elf')
    (linked, observed, record, tramp), one = ib.linked_layer(work, stage, sym, img, control_callers, field_funcs)
    smc_ops = [i for i in ab.objdump_functions(stage / 'firmware.elf')['mab_smc'] if i[2] == 'smc']
    p = qr.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
    publisher = qr.publisher_replay(ab.replay, ab.replay_linked(stage, nm, dt, img, one), p, want_ab['replay'])
    rows = [s['row'] for s in publisher['scenarios']]
    powered = sum(any(st['pmc_writes'] for st in s['installs']) for s in publisher['scenarios'])
    counts = (len(rows), rows.count(qr.R_PASS), rows.count(qr.R_REFUSED), rows.count(qr.R_PARTIAL), powered)
    require(counts == (27, 4, 4, 8, 15), f'scenario counts in README: {counts}')
    replayed = qr.replay_all(p)
    names = ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end', '__wrap_main_loop', 'mocha_show_ap_facts',
             'mocha_board_facts', 'winprobe_install_acpi', 'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc',
             ib.RECORD, ib.TRAMP_SYMBOL, 'do_bootefi_exec', 'puts', 'printf', 'video_sync_all')
    smc = g1.gated_smc()
    result = dict(
        schema='mocha-ap-psci03g-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device.',
        sources={str(x.relative_to(ROOT)): sha(x) for x in (HERE / 'build.py', HERE / 'replay.py')},
        pinned_inputs={str(x.relative_to(ROOT)): d for x, d in
                       sorted({**ib.PINS, **ib.SCRIPTS, **p1.SCRIPTS, **g1.SCRIPTS, **SCRIPTS, **qr.PINNED}.items(),
                              key=lambda x: str(x[0]))},
        reproduced=dict(
            cpu_ap_board=dict(receipt=str(af.AB_RECEIPT.relative_to(ROOT)), raw_sha256=want_ab['link']['raw_sha256']),
            cpu_ap_field=dict(receipt=str(sb.AF_RECEIPT.relative_to(ROOT)), raw_sha256=want_af['link']['raw_sha256'],
                              note='the link inside the image that ran on the board at 12:18 on 2026-12-13'),
            cpu_ap_psci01g=dict(receipt=str((G1DIR / 'receipt.json').relative_to(ROOT)),
                                raw_sha256=want_g1['link']['raw_sha256'],
                                note='the link inside the image that ran on the board at 19:06 on 2026-12-20')),
        edits=dict(ap_board_c=dict(source=str(ab.BOARD_C.relative_to(ROOT)),
                                   mab_smc='../cpu-ap-psci01g staged text, unchanged',
                                   mab_smc_sha256=hashlib.sha256(smc.encode()).hexdigest(),
                                   staged_sha256=hashlib.sha256(board.encode()).hexdigest()),
                   ap_retain_c=dict(source=str(ib.RETAIN.relative_to(ROOT)),
                                    note='as ../cpu-ap-field staged it: ../cpu-ap-iram1\'s CPU1-only line not applied',
                                    staged_sha256=hashlib.sha256(retain.encode()).hexdigest()),
                   observe_h=dict(source=str((ib.HERE / 'observe.h').relative_to(ROOT)), title=TITLE, tail=TAIL,
                                  staged_sha256=hashlib.sha256(texts['observe.h'].encode()).hexdigest())),
        call=dict(r0_sent='0x84000003', r1='0x0 (target)', r2='0x40000000 (IRAM)', r3_to_r7='0', calls=1,
                  smc_instructions_in_mab_smc=len(smc_ops),
                  mab_smc_returns='1 if the readback differs (no call), IRAM changed during the call or r0 != 0; '
                                  'else 0',
                  launch='r0 != 0: SMC_REFUSED for CPU1-3, no PMC write, no SGI; r0 = 0: PWRGATE_TOGGLE 0x109, '
                         '0x10a, 0x10b, once each',
                  r0_returned='recorded; compared with 0 only', cores_configured=['CPU1', 'CPU2', 'CPU3']),
        trampoline=dict(assembled=assembled, linked=tramp, unit=qr.tramp_unit()),
        ap_link=dict(inputs=len(ninputs), staged=nstaged, publisher_object_sha256=sha(nobj),
                     early_object_sha256=sha(nearly)),
        link=dict(inputs=len(inputs), raw_sha256=sha(stage / 'firmware.bin'),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), **objects),
        object_comparison=dict(against_field=diff, against_psci01g=diff_g1),
        symbols={k: hex(sym[k]) for k in names},
        ap_linked_checks=linked, observer_checks=observed, record_checks=record,
        publisher_replay=publisher, observer_replay=replayed,
        judge_selftest=dict(judge=qr.judge_cases(), record_transcription_errors_rejected=qr.transcription_checks()),
        limits=LIMITS)
    if mutate:
        files = dict(texts, **{'ap-board.c': board, 'ap-retain.c': retain})
        result['mutations'] = ib.mutations(work, control_inputs, wrappers, img, dt, control_callers, files, ninputs,
                                           want_ab, field_funcs)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--no-mutations', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-psci03g-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):           # the firmware helpers print progress
        result = build(Path(tmp), mutate=not args.no_mutations)
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(not args.no_mutations, '--verify runs the mutations')
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        print('OK: %d+%d publisher scenarios, %d observer runs, %d mutations rejected; raw %s' % (
            result['publisher_replay']['base_scenarios'], result['publisher_replay']['extra_scenarios'],
            len(result['observer_replay']['cases']), len(result['mutations']), result['link']['raw_sha256'][:16]))
    elif args.write:
        require(not args.no_mutations and not RECEIPT.exists(), 'receipt.json exists or mutations skipped')
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
