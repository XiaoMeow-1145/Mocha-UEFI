#!/usr/bin/python3 -B
"""Offline link of the CPU1 IRAM-entry test with the launch call in the PSCI form. Never packs; nothing here
runs on a device.

The image is ../cpu-ap-iram1's (the 12:18 gate image of 2026-12-13 with the IRAM trampoline, CPU1 only) with
one change, applied as exact text edits to that module's mab_smc() text (IRAM_SMC in its build.py, pinned):
the call is sent as the board's Android kernel sends it (../cpu-android-smp §2):
    r0 = 0x84000003 (cpu_on of the board's device tree), r1 = 0 (target), r2 = 0x40000000 (IRAM), r3-r7 = 0,
the record holds those three values as fn, a1, a2, and r0 is recorded only: mab_smc() returns 0 whenever the
trampoline was in place before and after the call, so the launch flow powers CPU1 (one PWRGATE_TOGGLE write of
0x109) whatever r0 is. ap-retain.c and observe.h are ../cpu-ap-iram1's, unchanged.

One scratch directory, in this order:
  1. ../cpu-ap-board's link, which must reproduce its receipt;
  2. ../cpu-ap-field's field link (the image that ran at 12:18 on 2026-12-13), which must reproduce its receipt;
  3. ../cpu-ap-iram1's AP and field links, which must reproduce its receipt;
  4. this image's AP and field links.
Checks: ../cpu-ap-iram1's trampoline, record, observer and linked checks on this link; object comparison with
link 2 (as ../cpu-ap-iram1) and with link 3 (only .text.mab_smc of ap-publisher.o differs; every other object
byte-identical); replay.py (this directory) publisher, observer and judge replays; mutations (the 13 of
../cpu-ap-field and the list below), each relinked, must be rejected.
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
IRAM1 = TRIAD / 'cpu-ap-iram1'

SCRIPTS = {
    IRAM1 / 'build.py': '4a508a998991f3207818ab962249e62a137b035183633ed1366595c8622dcae9',
    IRAM1 / 'replay.py': '87c24aa5339f8450ec971fe4e846b360a3fdd8492b92ce5a2464f48342b68730',   # replay.py's origin
    IRAM1 / 'observe.h': 'e3c05bd3068cdf7701458aa9a5dc67977afa91b200e11a24076f13784f968bdb',
    IRAM1 / 'receipt.json': '80ff4cc0bce296c4da14d3cff0e495d82173f672d4afee0dfe8b5d4e164c5473',
}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned file changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ib = load('mocha_ap_iram1_build_for_psci01', IRAM1 / 'build.py')
pr = load('mocha_ap_psci01_replay', HERE / 'replay.py')
ib.ir = pr                      # ../cpu-ap-iram1's helpers look ir up when they run: they use this replay
sa, sb, af, ab, mp = ib.sa, ib.sb, ib.af, ib.ab, ib.mp
require, sha = sa.require, sa.sha
RECEIPT = HERE / 'receipt.json'

# ---- the one source change ------------------------------------------------------------------------
COMMENT = '''/*
 * CPU1 IRAM-entry test, PSCI form (../cpu-ap-psci01): ../cpu-ap-iram1's
 * mab_smc() with the launch call sent as the board's Android kernel sends it
 * (../cpu-android-smp §2): r0 = 0x84000003 (cpu_on of the board's device
 * tree), r1 = 0 (target), r2 = 0x40000000, r3-r7 = 0, after the trampoline
 * has been written to IRAM 0x40000000 and read back. The trampoline records
 * the MPIDR, CPSR and SCTLR of the core that runs it in that core's 16-byte
 * slot at 0x40000080 + 16 * Aff0 (mark last) and branches to arg1, the
 * unchanged ap-entry.S at CPU0's parking page + 0x800.
 * mocha_ap_iram[0..7]: steps done, IRAM checksum before, IRAM words 0 and 1
 * before, readback differences, readback checksum, differences after the
 * call, entry address written. mocha_ap_iram[8..15]: calls, r0-r2 as sent,
 * CPSR before the call, r0-r2 as the call returned them.
 * Returns 1 without a call if the readback differs, 1 if IRAM changed during
 * the call, otherwise 0: r0 is recorded only, as the Android kernel does not
 * check it; the launch flow then powers CPU1 (ap-retain.c as staged).
 */
'''
EDITS = [
    ('#define MAB_IRAM\t\t0x40000000u\n',
     '#define MAB_IRAM\t\t0x40000000u\n#define MAB_PSCI_CPU_ON\t\t0x84000003u\t/* cpu_on of the board\'s device tree */\n'),
    ('\t(void)ctx;\n',
     '\t(void)ctx;\n\t(void)fn;\t/* the registration call id mal_launch() passes is not sent */\n\t(void)arg2;\n'),
    ('register u32 r0 asm("r0") = fn;', 'register u32 r0 asm("r0") = MAB_PSCI_CPU_ON;'),
    ('register u32 r1 asm("r1") = MAB_IRAM;', 'register u32 r1 asm("r1") = 0;'),
    ('register u32 r2 asm("r2") = arg2;', 'register u32 r2 asm("r2") = MAB_IRAM;'),
    ('\trec[1] = fn;\n\trec[2] = MAB_IRAM;\n\trec[3] = arg2;\n',
     '\trec[1] = MAB_PSCI_CPU_ON;\n\trec[2] = 0;\n\trec[3] = MAB_IRAM;\n'),
    ('\treturn bad ? 1 : out0;\t/* 0 only if the call returned 0 and the trampoline is intact */',
     '\treturn bad ? 1 : 0;\t/* r0 recorded only; 0 if the trampoline is intact */'),
]


def psci_smc():
    text = ib.IRAM_SMC
    end = text.index(' */\n') + 4
    require(text.startswith('/*\n * CPU1 IRAM-entry test (../cpu-ap-iram1/PLAN.md)'), 'iram1 comment changed')
    text = COMMENT + text[end:]
    for old, new in EDITS:
        require(text.count(old) == 1, f'iram1 mab_smc() anchor: {old!r}')
        text = text.replace(old, new)
    return text


def psci_board():
    text = mp.regular(ab.BOARD_C).read_text()
    require(text.count(sb.OLD_SMC) == 1, 'mab_smc() in ap-board.c changed')
    return text.replace(sb.OLD_SMC, psci_smc())


# ---- mutations -----------------------------------------------------------------------------------
KEPT = ('trampoline masks interrupts first (cpsid aif)', "trampoline writes the next core's slot",
        'entry literal is the IRAM address', 'r3 = 1 at the call', 'r7 = arg1 at the call',
        'returns 0 when the readback differs', 'only the first 16 words written (slots not cleared)',
        'IRAM written past 256 bytes', 'readback differences not counted', 'steps stop at 3',
        'PWRGATE_TOGGLE written twice', 'CPU2 configured as well', 'no AP configured (CPU0 only)',
        'observer writes IRAM', "observer shows CPU0's slot as entry1", "entry1 shows CPU2's slot",
        'slot sum skips the last word', 'call sum skips the last word', 'records printed after the board facts are read')


def new_mutations(observer):
    old = {label: (label, name, edits) for label, name, edits in IB_NEW_MUTATIONS(observer)}
    require(set(KEPT) <= set(old), 'iram1 mutation labels changed')
    return [old[k] for k in KEPT] + [
        ('the registration call id is sent (r0 = fn)', 'ap-board.c',
         [('register u32 r0 asm("r0") = MAB_PSCI_CPU_ON;', 'register u32 r0 asm("r0") = fn;')]),
        ('target CPU1 (r1 = 1)', 'ap-board.c', [('register u32 r1 asm("r1") = 0;', 'register u32 r1 asm("r1") = 1;')]),
        ('entry is the parking page (r2 = arg1)', 'ap-board.c',
         [('register u32 r2 asm("r2") = MAB_IRAM;', 'register u32 r2 asm("r2") = arg1;')]),
        ('r1 and r2 swapped (the iram1 order)', 'ap-board.c',
         [('register u32 r1 asm("r1") = 0;', 'register u32 r1 asm("r1") = MAB_IRAM;'),
          ('register u32 r2 asm("r2") = MAB_IRAM;', 'register u32 r2 asm("r2") = 0;')]),
        ('r0 gates the power again (iram1)', 'ap-board.c',
         [('\treturn bad ? 1 : 0;', '\treturn bad ? 1 : out0;')]),
        ('the check after the call is ignored', 'ap-board.c', [('\treturn bad ? 1 : 0;', '\treturn 0;')]),
        ('record a1 and a2 swapped', 'ap-board.c',
         [('\trec[2] = 0;\n\trec[3] = MAB_IRAM;\n', '\trec[2] = MAB_IRAM;\n\trec[3] = 0;\n')]),
        ('returned r0 not recorded', 'ap-board.c', [('\trec[5] = out0;', '\trec[5] = 0;')]),
    ]


IB_NEW_MUTATIONS = ib.new_mutations
ib.new_mutations = new_mutations

LIMITS = [
    'Host link, object, symbol and Unicorn checks only. No boot image was packed by this script; nothing ran '
    'on a device.',
    'The call form is copied from the board\'s Android kernel (../cpu-android-smp, offline disassembly of the LNX '
    'backup c06557dd..., which matches the running kernel by version string): that kernel sends CPU_ON(0, '
    '0x40000000) once, with its own reset handler in IRAM, and ignores r0; it then powers each AP by '
    'PWRGATE_TOGGLE only. That this hands CPU1 to the trampoline when sent from U-Boot is an inference, not a '
    'reading; it is what this test would measure.',
    'r0 does not gate the power: CPU1 is powered whenever the trampoline is intact before and after the call. If '
    'the address is not taken, CPU1 is powered and the trampoline is not run (scenario rows "CPU1 partition on, '
    'trampoline not run"); what CPU1 does then is not modelled. This is the hold reason of ../EXPERIMENT-HOLDS.md '
    '(power requested before a witness): on the board this image is an active AP-start experiment and needs its '
    'own plan, a recovery path and the owner\'s consent before any use.',
    'The call is a model in the publisher replay: it answers r0 as each scenario says, takes the address or not '
    'as each scenario says (default: taken when r0 = 0), and a core powered after the address was taken starts '
    'at it in the scenario\'s entry state (default: SVC with A, I and F masked, MMU and caches off, MPIDR '
    '0x80000000 | n). It cannot predict what the board does.',
    'Everything else (trampoline, IRAM handling, record layout, CPU1 only, observer, the 27 values) is '
    '../cpu-ap-iram1\'s, with its limits (its receipt lists them).',
]

PUB_ONLY = ['.text.mab_smc']


def against_iram1(iobj, iearly, istage, nobj, nearly, stage):
    """Against ../cpu-ap-iram1's link: only mab_smc's section of ap-publisher.o differs."""
    pub = sb.object_diff(iobj, nobj)
    require(pub['changed_sections'] == PUB_ONLY and not pub['added_sections'] and not pub['removed_sections'] and
            not pub['added_symbols'] and not pub['removed_symbols'], f'ap-publisher.o differs beyond mab_smc: {pub}')
    same = {name: sha(istage / name) == sha(stage / name) for name in ('diagnostic-ap-field.o', 'facts.o')}
    same['ap-early.o'] = sha(iearly) == sha(nearly)
    require(all(same.values()), f'objects other than ap-publisher.o differ from iram1: {same}')
    return dict(against='../cpu-ap-iram1 link', ap_publisher=pub, byte_identical={k: True for k in same})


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

    want_ir = json.loads((IRAM1 / 'receipt.json').read_text())                       # 3: ../cpu-ap-iram1
    istaged, (iobj, iearly), iinputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                  {'ap-board.c': ib.iram_board(), 'ap-retain.c': ib.iram_retain()},
                                                  'iram1')
    istage, _, iobjects, _, inm = af.link_field(work, iinputs, wrappers, ib.iram_texts(), 'iram1')
    require(sha(istage / 'firmware.bin') == want_ir['link']['raw_sha256'] and
            hashlib.sha256(inm.encode()).hexdigest() == want_ir['link']['map_sha256'] and
            all(want_ir['link'][k] == v for k, v in iobjects.items()) and
            sha(iobj) == want_ir['ap_link']['publisher_object_sha256'] and istaged == want_ir['ap_link']['staged'],
            'the iram1 link does not reproduce ../cpu-ap-iram1/receipt.json')

    assembled = ib.tramp_assembled(work)
    require(assembled == want_ir['trampoline']['assembled'], 'trampoline differs from iram1')
    board, retain, texts = psci_board(), ib.iram_retain(), ib.iram_texts()          # 4: this image
    nstaged, (nobj, nearly), ninputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                  {'ap-board.c': board, 'ap-retain.c': retain}, 'psci01')
    stage, inputs, objects, sym, nm = af.link_field(work, ninputs, wrappers, texts, 'psci01')
    require(objects['facts_object_sha256'] == af.dec12_reader(), 'facts.o differs from the December 12 reader')
    diff = ib.minimal_diff(fpub, fearly, fstage, nobj, nearly, stage)
    diff_ir = against_iram1(iobj, iearly, istage, nobj, nearly, stage)
    field_funcs = ab.objdump_functions(fstage / 'firmware.elf')
    (linked, observed, record, tramp), one = ib.linked_layer(work, stage, sym, img, control_callers, field_funcs)
    smc_ops = [i for i in ab.objdump_functions(stage / 'firmware.elf')['mab_smc'] if i[2] == 'smc']
    p = pr.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
    publisher = pr.publisher_replay(ab.replay, ab.replay_linked(stage, nm, dt, img, one), p, want_ab['replay'])
    rows = [s['row'] for s in publisher['scenarios']]
    powered = sum(any(st['pmc_writes'] for st in s['installs']) for s in publisher['scenarios'])
    require((len(rows), rows.count(pr.R_PASS), rows.count(pr.R_NOT_RUN), powered) == (22, 6, 4, 14),
            f'scenario counts in README: {len(rows)} {rows.count(pr.R_PASS)} {rows.count(pr.R_NOT_RUN)} {powered}')
    replayed = pr.replay_all(p)
    names = ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end', '__wrap_main_loop', 'mocha_show_ap_facts',
             'mocha_board_facts', 'winprobe_install_acpi', 'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc',
             ib.RECORD, ib.TRAMP_SYMBOL, 'do_bootefi_exec', 'puts', 'printf', 'video_sync_all')
    smc = psci_smc()
    result = dict(
        schema='mocha-ap-psci01-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device.',
        sources={str(x.relative_to(ROOT)): sha(x) for x in (HERE / 'build.py', HERE / 'replay.py')},
        pinned_inputs={str(x.relative_to(ROOT)): d for x, d in
                       sorted({**ib.PINS, **ib.SCRIPTS, **SCRIPTS, **pr.PINNED}.items(), key=lambda x: str(x[0]))},
        reproduced=dict(
            cpu_ap_board=dict(receipt=str(af.AB_RECEIPT.relative_to(ROOT)), raw_sha256=want_ab['link']['raw_sha256']),
            cpu_ap_field=dict(receipt=str(sb.AF_RECEIPT.relative_to(ROOT)), raw_sha256=want_af['link']['raw_sha256'],
                              note='the link inside the image that ran on the board at 12:18 on 2026-12-13'),
            cpu_ap_iram1=dict(receipt=str((IRAM1 / 'receipt.json').relative_to(ROOT)),
                              raw_sha256=want_ir['link']['raw_sha256'], note='packed, never run on the board')),
        edits=dict(ap_board_c=dict(source=str(ab.BOARD_C.relative_to(ROOT)), replaced='mab_smc() and its comment',
                                   old_sha256=hashlib.sha256(sb.OLD_SMC.encode()).hexdigest(),
                                   iram1_sha256=hashlib.sha256(ib.IRAM_SMC.encode()).hexdigest(),
                                   new_sha256=hashlib.sha256(smc.encode()).hexdigest(),
                                   staged_sha256=hashlib.sha256(board.encode()).hexdigest(),
                                   edits_on_iram1=['comment'] + [new for _, new in EDITS]),
                   ap_retain_c='../cpu-ap-iram1 staged text, unchanged',
                   observe_h=str((IRAM1 / 'observe.h').relative_to(ROOT)) + ', unchanged'),
        call=dict(r0_sent='0x84000003', r1='0x0 (target)', r2='0x40000000 (IRAM)', r3_to_r7='0', calls=1,
                  smc_instructions_in_mab_smc=len(smc_ops),
                  android_caller='../cpu-android-smp (tegra_cpu_reset_handler_enable -> psci_cpu_on, Image c06557dd)',
                  mab_smc_returns='1 if the readback differs (no call) or IRAM changed during the call, else 0',
                  r0_returned='recorded only', cores_configured=['CPU1']),
        trampoline=dict(assembled=assembled, linked=tramp, unit=pr.tramp_unit()),
        ap_link=dict(inputs=len(ninputs), staged=nstaged, publisher_object_sha256=sha(nobj),
                     early_object_sha256=sha(nearly)),
        link=dict(inputs=len(inputs), raw_sha256=sha(stage / 'firmware.bin'),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), **objects),
        object_comparison=dict(against_field=diff, against_iram1=diff_ir),
        symbols={k: hex(sym[k]) for k in names},
        ap_linked_checks=linked, observer_checks=observed, record_checks=record,
        publisher_replay=publisher, observer_replay=replayed,
        judge_selftest=dict(judge=pr.judge_cases(), record_transcription_errors_rejected=pr.transcription_checks()),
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
    with tempfile.TemporaryDirectory(prefix='mocha-ap-psci01-', dir='/var/tmp') as tmp, \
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
