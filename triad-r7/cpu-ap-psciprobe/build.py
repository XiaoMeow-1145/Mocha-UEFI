#!/usr/bin/python3 -B
"""Offline link of the PSCI-form call probe: one call, recorded, no core powered. Never packs; nothing here
runs on a device.

The image is ../cpu-ap-psci01's with two changes, both exact text edits to staged copies:
  - mab_smc() (../cpu-ap-psci01's text): the last statement returns 1 always, so ../cpu-ap-launch's flow
    records SMC_REFUSED for CPU1 and writes no PMC register and sends no SGI. Everything before it is
    unchanged: the trampoline is written to IRAM 0x40000000 and read back, the call
    (r0 = 0x84000003, r1 = 0, r2 = 0x40000000, r3-r7 = 0) is sent once, IRAM is compared again, all recorded;
  - observe.h (../cpu-ap-iram1's): the title and the tail line name the probe. The record lines, the IRAM
    slots of CPU1-3 (a core that ran the trampoline would show there) and the 27 values are unchanged.

One scratch directory, in this order:
  1. ../cpu-ap-board's link; 2. ../cpu-ap-field's field link (2026-12-13 12:18);
  3. ../cpu-ap-psci01's AP and field links; each must reproduce its receipt;
  4. the probe's AP and field links.
Checks: ../cpu-ap-iram1's trampoline, record, observer and linked checks; object comparison with link 2 (as
../cpu-ap-iram1) and with link 3 (ap-publisher.o: only .text.mab_smc; the launcher object: only the
observer; ap-early.o and facts.o byte-identical); replay.py (this directory) publisher, observer and judge
replays; mutations (the 13 of ../cpu-ap-field and the list below), each relinked, must be rejected.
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
PSCI01 = TRIAD / 'cpu-ap-psci01'

SCRIPTS = {
    PSCI01 / 'build.py': '0769ac6aef2c8f8bd069250b4b07ec572e26ebaa15e57602afd42eab4e26ab7d',
    PSCI01 / 'replay.py': 'c99bb25fbcf48bf903a70ef0d4b7c5565d07616b2223942b95c04338c3ff6da7',   # replay.py's origin
    PSCI01 / 'receipt.json': 'd597ba1321a69e37639110e7c7478c69f9ab6680a033731c281c529547020cb5',
}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned file changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


p1 = load('mocha_ap_psci01_build_for_probe', PSCI01 / 'build.py')
ib = p1.ib
qr = load('mocha_ap_psciprobe_replay', HERE / 'replay.py')
sa, sb, af, ab, mp = ib.sa, ib.sb, ib.af, ib.ab, ib.mp
require, sha = sa.require, sa.sha
RECEIPT = HERE / 'receipt.json'

# ---- the source changes ---------------------------------------------------------------------------
OLD_COMMENT_END = (' * Returns 1 without a call if the readback differs, 1 if IRAM changed during\n'
                   ' * the call, otherwise 0: r0 is recorded only, as the Android kernel does not\n'
                   ' * check it; the launch flow then powers CPU1 (ap-retain.c as staged).\n */\n')
NEW_COMMENT_END = (' * Probe (../cpu-ap-psciprobe): always returns 1, so the launch flow records\n'
                   ' * SMC_REFUSED and powers nothing and sends no SGI; the call, its registers\n'
                   ' * and IRAM are recorded only.\n */\n')
OLD_RETURN = '\treturn bad ? 1 : 0;\t/* r0 recorded only; 0 if the trampoline is intact */'
NEW_RETURN = '\treturn 1;\t/* probe: never 0, so the launch flow powers nothing (SMC_REFUSED) */'
OLD_TITLE = 'Mocha R7 | IRAM entry, CPU1 only, then board facts (read only)'
OLD_TAIL = 'Mocha R7 | CPU1 test done | Windows will not start | hold power to turn off'
TITLE, TAIL = qr.HEAD[0], qr.TAIL


def probe_smc():
    text = p1.psci_smc()
    for old, new in ((OLD_COMMENT_END, NEW_COMMENT_END), (OLD_RETURN, NEW_RETURN)):
        require(text.count(old) == 1, f'psci01 mab_smc() anchor: {old!r}')
        text = text.replace(old, new)
    return text


def probe_board():
    text = mp.regular(ab.BOARD_C).read_text()
    require(text.count(sb.OLD_SMC) == 1, 'mab_smc() in ap-board.c changed')
    return text.replace(sb.OLD_SMC, probe_smc())


def probe_texts():
    texts = ib.iram_texts()
    obs = texts['observe.h']
    for old, new in ((OLD_TITLE, TITLE), (OLD_TAIL, TAIL)):
        require(obs.count(old) == 1, f'observer anchor: {old}')
        obs = obs.replace(old, new)
    return dict(texts, **{'observe.h': obs})


MARKERS = tuple({OLD_TITLE: TITLE, OLD_TAIL: TAIL}.get(m[:-2].decode(), m[:-2].decode()).encode() + b'\n\0'
                for m in ib.MARKERS)

# ---- mutations -----------------------------------------------------------------------------------
DROPPED = ('PWRGATE_TOGGLE written twice',          # never reached: the probe writes no PMC register
           'r0 gates the power again (iram1)', 'the check after the call is ignored')   # psci01's return line


def new_mutations(observer):
    kept = [m for m in P1_NEW_MUTATIONS(observer) if m[0] not in DROPPED]
    require(len(kept) == len(P1_NEW_MUTATIONS(observer)) - len(DROPPED), 'psci01 mutation labels changed')
    return kept + [
        ('probe returns 0 (CPU1 powered)', 'ap-board.c', [(NEW_RETURN, NEW_RETURN.replace('return 1;', 'return 0;'))]),
        ('probe returns r0 (CPU1 powered when r0 = 0)', 'ap-board.c',
         [(NEW_RETURN, NEW_RETURN.replace('return 1;', 'return out0;'))]),
        ('probe returns 0 when IRAM is intact (the psci01 image)', 'ap-board.c',
         [(NEW_RETURN, NEW_RETURN.replace('return 1;', 'return bad ? 1 : 0;'))]),
        ("observer title of the CPU1 test", 'observe.h', [(TITLE, OLD_TITLE)]),
    ]


P1_NEW_MUTATIONS = p1.new_mutations
ib.ir = qr                      # ../cpu-ap-iram1's helpers look these up when they run
ib.new_mutations = new_mutations
ib.MARKERS = MARKERS

LIMITS = [
    'Host link, object, symbol and Unicorn checks only. No boot image was packed by this script; nothing ran '
    'on a device.',
    'The probe powers no core and sends no SGI: mab_smc() returns 1 in every case, so the launch flow of '
    '../cpu-ap-launch records SMC_REFUSED for CPU1 (CPU2 and CPU3 are not configured). The publisher replay '
    'checks this for every scenario, and mutations that return anything else are rejected.',
    'The call is sent once, as the board\'s Android kernel sends it (../cpu-android-smp), with ../cpu-ap-iram1\'s '
    'trampoline at 0x40000000 (Android has its own reset handler there). Its r0-r2 and the CPSR are recorded; '
    'the verdict sorts r0 by value (0, ffffffe8, other) and does not interpret it.',
    'If the call itself started a core at 0x40000000, the trampoline would mark that core\'s slot, the observer '
    'would show it and the verdict row is "stop this route" (a replay scenario covers it). What such a core '
    'does after the trampoline is not modelled beyond ../cpu-ap-launch\'s AP model.',
    'The trampoline stays in IRAM until power-off, as in ../cpu-ap-iram1. If the call does not return, nothing '
    'after it runs and the screen stops before the observer (a stop condition).',
    'Everything else is ../cpu-ap-psci01\'s and ../cpu-ap-iram1\'s, with their limits (their receipts list them).',
]

PUB_ONLY = ['.text.mab_smc']


def against_psci01(qobj, qearly, qstage, nobj, nearly, stage):
    """Against ../cpu-ap-psci01's link: mab_smc in ap-publisher.o, the observer in the launcher object."""
    pub = sb.object_diff(qobj, nobj)
    require(pub['changed_sections'] == PUB_ONLY and not pub['added_sections'] and not pub['removed_sections'] and
            not pub['added_symbols'] and not pub['removed_symbols'], f'ap-publisher.o differs beyond mab_smc: {pub}')
    launcher = sb.object_diff(qstage / 'diagnostic-ap-field.o', stage / 'diagnostic-ap-field.o')
    require(launcher['changed_sections'] == ['.text.mocha_show_ap_facts'] and not launcher['added_sections'] and
            not launcher['removed_sections'] and not launcher['added_symbols'] and not launcher['removed_symbols'],
            f'the launcher object differs beyond the observer: {launcher}')
    same = dict(facts=sha(qstage / 'facts.o') == sha(stage / 'facts.o'), ap_early=sha(qearly) == sha(nearly))
    require(all(same.values()), f'facts.o or ap-early.o differs from psci01: {same}')
    return dict(against='../cpu-ap-psci01 link', ap_publisher=pub, launcher=launcher,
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

    want_p1 = json.loads((PSCI01 / 'receipt.json').read_text())                     # 3: ../cpu-ap-psci01
    qstaged, (qobj, qearly), qinputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                  {'ap-board.c': p1.psci_board(), 'ap-retain.c': ib.iram_retain()},
                                                  'psci01')
    qstage, _, qobjects, _, qnm = af.link_field(work, qinputs, wrappers, ib.iram_texts(), 'psci01')
    require(sha(qstage / 'firmware.bin') == want_p1['link']['raw_sha256'] and
            hashlib.sha256(qnm.encode()).hexdigest() == want_p1['link']['map_sha256'] and
            all(want_p1['link'][k] == v for k, v in qobjects.items()) and
            sha(qobj) == want_p1['ap_link']['publisher_object_sha256'] and qstaged == want_p1['ap_link']['staged'],
            'the psci01 link does not reproduce ../cpu-ap-psci01/receipt.json')

    assembled = ib.tramp_assembled(work)
    require(assembled == want_p1['trampoline']['assembled'], 'trampoline differs from psci01')
    board, retain, texts = probe_board(), ib.iram_retain(), probe_texts()            # 4: the probe
    nstaged, (nobj, nearly), ninputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                  {'ap-board.c': board, 'ap-retain.c': retain}, 'probe')
    stage, inputs, objects, sym, nm = af.link_field(work, ninputs, wrappers, texts, 'probe')
    require(objects['facts_object_sha256'] == af.dec12_reader(), 'facts.o differs from the December 12 reader')
    diff = ib.minimal_diff(fpub, fearly, fstage, nobj, nearly, stage)
    diff_p1 = against_psci01(qobj, qearly, qstage, nobj, nearly, stage)
    field_funcs = ab.objdump_functions(fstage / 'firmware.elf')
    (linked, observed, record, tramp), one = ib.linked_layer(work, stage, sym, img, control_callers, field_funcs)
    smc_ops = [i for i in ab.objdump_functions(stage / 'firmware.elf')['mab_smc'] if i[2] == 'smc']
    p = qr.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
    publisher = qr.publisher_replay(ab.replay, ab.replay_linked(stage, nm, dt, img, one), p, want_ab['replay'])
    rows = [s['row'] for s in publisher['scenarios']]
    measured = sum(r in qr.MEASURED_ROWS for r in rows)
    powered = sum(any(st['pmc_writes'] or st['sgir'] for st in s['installs']) for s in publisher['scenarios'])
    require((len(rows), measured, rows.count(qr.R_STRAY), powered) == (19, 9, 1, 0),
            f'scenario counts in README: {len(rows)} {measured} {rows.count(qr.R_STRAY)} {powered}')
    replayed = qr.replay_all(p)
    names = ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end', '__wrap_main_loop', 'mocha_show_ap_facts',
             'mocha_board_facts', 'winprobe_install_acpi', 'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc',
             ib.RECORD, ib.TRAMP_SYMBOL, 'do_bootefi_exec', 'puts', 'printf', 'video_sync_all')
    smc = probe_smc()
    result = dict(
        schema='mocha-ap-psciprobe-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device.',
        sources={str(x.relative_to(ROOT)): sha(x) for x in (HERE / 'build.py', HERE / 'replay.py')},
        pinned_inputs={str(x.relative_to(ROOT)): d for x, d in
                       sorted({**ib.PINS, **ib.SCRIPTS, **p1.SCRIPTS, **SCRIPTS, **qr.PINNED}.items(),
                              key=lambda x: str(x[0]))},
        reproduced=dict(
            cpu_ap_board=dict(receipt=str(af.AB_RECEIPT.relative_to(ROOT)), raw_sha256=want_ab['link']['raw_sha256']),
            cpu_ap_field=dict(receipt=str(sb.AF_RECEIPT.relative_to(ROOT)), raw_sha256=want_af['link']['raw_sha256'],
                              note='the link inside the image that ran on the board at 12:18 on 2026-12-13'),
            cpu_ap_psci01=dict(receipt=str((PSCI01 / 'receipt.json').relative_to(ROOT)),
                               raw_sha256=want_p1['link']['raw_sha256'], note='not packed, never run on the board')),
        edits=dict(ap_board_c=dict(source=str(ab.BOARD_C.relative_to(ROOT)), replaced='mab_smc() and its comment',
                                   psci01_sha256=hashlib.sha256(p1.psci_smc().encode()).hexdigest(),
                                   new_sha256=hashlib.sha256(smc.encode()).hexdigest(),
                                   staged_sha256=hashlib.sha256(board.encode()).hexdigest(),
                                   edits_on_psci01=[NEW_COMMENT_END, NEW_RETURN]),
                   ap_retain_c='../cpu-ap-iram1 staged text, unchanged',
                   observe_h=dict(source=str((ib.HERE / 'observe.h').relative_to(ROOT)),
                                  title=TITLE, tail=TAIL,
                                  staged_sha256=hashlib.sha256(texts['observe.h'].encode()).hexdigest())),
        call=dict(r0_sent='0x84000003', r1='0x0 (target)', r2='0x40000000 (IRAM)', r3_to_r7='0', calls=1,
                  smc_instructions_in_mab_smc=len(smc_ops), mab_smc_returns='1 always',
                  launch='SMC_REFUSED for CPU1; no PMC write, no SGI', r0_returned='recorded, sorted by value only'),
        trampoline=dict(assembled=assembled, linked=tramp, unit=qr.tramp_unit()),
        ap_link=dict(inputs=len(ninputs), staged=nstaged, publisher_object_sha256=sha(nobj),
                     early_object_sha256=sha(nearly)),
        link=dict(inputs=len(inputs), raw_sha256=sha(stage / 'firmware.bin'),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), **objects),
        object_comparison=dict(against_field=diff, against_psci01=diff_p1),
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
    with tempfile.TemporaryDirectory(prefix='mocha-ap-psciprobe-', dir='/var/tmp') as tmp, \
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
