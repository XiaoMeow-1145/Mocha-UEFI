#!/usr/bin/python3 -B
"""Offline link of the CPU1-3 CNTFRQ witness test (../cpu-ap-win4/PLAN.md, stage 2.5). Never packs; nothing
here runs on a device.

The image is ../cpu-ap-psci03g's (which ran on the board on 2026-12-20 20:07: PASS for CPU1-3) with these
changes, all exact text edits to staged copies or generated from pinned sources:
  - the resident image: the v2 of ../cpu-ap-cntfrq (resident.S with its RES_EDITS; rebuilt here, must have the
    hash in that module's receipt): the AP records the CNTFRQ it reads at +0xf38, before ARM1;
  - witness-gate.c: the v2 of ../cpu-ap-cntfrq (its GATE_EDITS): an AP is published only if its recorded
    CNTFRQ equals the boot CPU's own nonzero CNTFRQ; otherwise result MWG_BAD_TIMER = 9, no SGI;
  - ap-board.c (../cpu-ap-psci01g's staged text): one new glue function, mab_cntfrq(), a single read-only
    MRC of CNTFRQ on CPU0, and its entry in the gate platform table;
  - ap-retain.c (as ../cpu-ap-psci03g staged it): mwg_qualify() gets the array for the values seen, and one
    more line is printed after the CPU lines when the gate ran: WINPROBE CNTFRQ cpu0=.. cpu1=.. cpu2=.. cpu3=..;
  - observe.h: the title and the tail line name this test.
mab_smc(), the trampoline, ap-entry.S, ap-launch.c, witness-fill.c, ap-early.c and the launcher are unchanged.
No CNTFRQ write is added. Windows is not started.

One scratch directory, in this order:
  1. ../cpu-ap-board's link; 2. ../cpu-ap-field's field link (2026-12-13 12:18);
  3. ../cpu-ap-psci03g's AP and field links; each must reproduce its receipt;
  4. this image's AP and field links.
Checks: ../cpu-ap-iram1's trampoline, record, observer and linked checks; the timer checks below; object
comparison with link 3 (ap-publisher.o: the sections in PUB_CHANGED and PUB_ADDED only; the launcher object:
only the observer; ap-early.o and facts.o byte-identical); replay.py (this directory) publisher, observer and
judge replays; mutations (the 13 of ../cpu-ap-field, those of ../cpu-ap-psci03g that still apply, and the list
below), each relinked, must be rejected.
--write creates receipt.json once; --verify compares a fresh run with it.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
G3DIR, CQDIR = TRIAD / 'cpu-ap-psci03g', TRIAD / 'cpu-ap-cntfrq'

SCRIPTS = {
    G3DIR / 'build.py': 'fc76a04b7b93d8cd1c84f7340eb5eda07505fdb8db473f3789e6fd586e4150f4',
    G3DIR / 'replay.py': '9188d3c74f24eda7a6fad85398681cf70c2e1881bcd5c263fe6bc2d6f5fda067',   # replay.py's origin
    G3DIR / 'receipt.json': '500ab74677a2069315fccd78b715cc1c5c589ecbd3b353d7d2728769e7c9eacc',
    CQDIR / 'check.py': '0220f8175a348e60f0c425cc3ecc8c4c16fbb523f32bae4eb5943db8ef1b9d6b',
    CQDIR / 'receipt.json': 'e9c29ff4217577508f040ed66c4240552b537f57692c68b2506a3125fe3c1a16',
}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned file changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g3 = load('mocha_ap_psci03g_build_for_cntfrq3', G3DIR / 'build.py')
g1, p1, ib = g3.g1, g3.p1, g3.ib
cq = load('mocha_ap_cntfrq_check_for_cntfrq3', CQDIR / 'check.py')
cr = load('mocha_ap_cntfrq3_replay', HERE / 'replay.py')
sa, sb, af, ab, mp = ib.sa, ib.sb, ib.af, ib.ab, ib.mp
lc, wc, pfx, run = ab.lc, ab.wc, ab.pfx, ab.run
require, sha = sa.require, sa.sha
RECEIPT = HERE / 'receipt.json'
PUB_FILES = ('ap-board.c', 'ap-retain.c', 'witness-gate.c')       # staged for ap-publisher.o

# ---- the source changes ---------------------------------------------------------------------------
TITLE, TAIL = cr.HEAD[0], cr.TAIL
SGIR_FN = 'MAB_FN void mab_sgir(void *ctx, u32 value)\n{\n\t(void)ctx;\n\twritel(value, MAB_GICD + GICD_SGIR);\n}\n'
READ = '\tasm volatile("mrc p15, 0, %0, c14, c0, 0" : "=r"(value));\n'
TIMER_FN = ('\n/*\n * CPU0\'s own CNTFRQ, read only. The v2 gate (../cpu-ap-cntfrq) compares the value each AP\n'
            ' * recorded with it; nothing writes CNTFRQ.\n */\n'
            'MAB_FN u32 mab_cntfrq(void *ctx)\n{\n\tu32 value;\n\n\t(void)ctx;\n' + READ + '\treturn value;\n}\n')
BOARD_EDITS = [
    (SGIR_FN, SGIR_FN + TIMER_FN),
    ('\t.write_sgir = mab_sgir,\n', '\t.write_sgir = mab_sgir,\n\t.read_cntfrq = mab_cntfrq,\n'),
]
QUALIFY = '\t\tmask = mwg_qualify(cores, &b->resident, b->gate, gate, seen);\n'
PRINT = ('\tif (launched)\n'
         '\t\tprintf("WINPROBE CNTFRQ cpu0=%08x cpu1=%08x cpu2=%08x cpu3=%08x\\n",\n'
         '\t\t       seen[0], seen[1], seen[2], seen[3]);\n')
CPU_LINES = ('\tfor (u32 n = 1; n < MWG_CORES; ++n)\n'
             '\t\tprintf("WINPROBE CPU%u launch=%u gate=%u\\n", n, launch[n], gate[n]);\n')
RETAIN_EDITS = [
    ('\tu32 launched, mask = 0;\n', '\tu32 launched, mask = 0, seen[MWG_CORES] = { 0, 0, 0, 0 };\n'),
    ('\t\tmask = mwg_qualify(cores, &b->resident, b->gate, gate);\n', QUALIFY),
    (CPU_LINES, CPU_LINES + PRINT),
]


def timer_board():
    return cq.edit(g1.gated_board(), BOARD_EDITS, 'ap-board.c')


def timer_retain():
    return cq.edit(g3.three_retain(), RETAIN_EDITS, 'ap-retain.c')


def timer_gate():
    return cq.edit(mp.regular(lc.GATE_C).read_text(), cq.GATE_EDITS, 'witness-gate.c')


def timer_texts():
    texts = g3.three_texts()
    return dict(texts, **{'observe.h': cq.edit(texts['observe.h'], [(g3.TITLE, TITLE), (g3.TAIL, TAIL)], 'observe.h')})


def resident_v2(work):
    """The v2 resident of ../cpu-ap-cntfrq, rebuilt with that module's commands; its hash is in its receipt."""
    want = json.loads((CQDIR / 'receipt.json').read_text())
    built = cq.build_resident(work, 'cntfrq3', cq.edit((cq.HANDOFF / 'resident.S').read_text(), cq.RES_EDITS,
                                                       'resident.S'))
    v2 = want['resident']['v2']
    require(hashlib.sha256(built['raw']).hexdigest() == v2['sha256'] and len(built['raw']) == v2['bytes'] and
            cq.sha_text(built['nm']) == v2['nm_sha256'], 'the v2 resident differs from ../cpu-ap-cntfrq/receipt.json')
    require(cq.sha_text(timer_gate()) == want['staged_sources']['witness_gate_v2'],
            'the v2 gate text differs from ../cpu-ap-cntfrq/receipt.json')
    return built


MARKERS = tuple({g3.TITLE: TITLE, g3.TAIL: TAIL}.get(m[:-2].decode(), m[:-2].decode()).encode() + b'\n\0'
                for m in g3.MARKERS)
require(sum(a != b for a, b in zip(MARKERS, g3.MARKERS)) == 2, 'observer markers')
ib.ir = cr                      # ../cpu-ap-iram1's helpers look these up when they run
ib.MARKERS = MARKERS

# ---- object comparison with ../cpu-ap-psci03g ------------------------------------------------------
# the v2 resident image; the v2 gate (mwg_poll, and mwg_qualify and mar_start inlined into the installer)
PUB_CHANGED = ['.rodata.mab_resident', '.text.mwg_poll.constprop.0', '.text.winprobe_install_acpi']
PUB_ADDED = ['.text.mab_cntfrq']
PUB_SYMBOLS = ['mab_cntfrq']


def against_psci03g(qobj, qearly, qstage, nobj, nearly, stage):
    """Against ../cpu-ap-psci03g's link: the gate, the resident image, mab_cntfrq and the line in ap-publisher.o;
    the observer in the launcher."""
    pub = sb.object_diff(qobj, nobj)
    require(pub['changed_sections'] == PUB_CHANGED and pub['added_sections'] == PUB_ADDED and
            not pub['removed_sections'] and not pub['removed_symbols'] and pub['added_symbols'] == PUB_SYMBOLS,
            f'ap-publisher.o differs from psci03g in more than the design: {pub}')
    launcher = sb.object_diff(qstage / 'diagnostic-ap-field.o', stage / 'diagnostic-ap-field.o')
    require(launcher['changed_sections'] == ['.text.mocha_show_ap_facts'] and not launcher['added_sections'] and
            not launcher['removed_sections'] and not launcher['added_symbols'] and not launcher['removed_symbols'],
            f'the launcher object differs beyond the observer: {launcher}')
    same = dict(facts=sha(qstage / 'facts.o') == sha(stage / 'facts.o'), ap_early=sha(qearly) == sha(nearly))
    require(all(same.values()), f'facts.o or ap-early.o differs from psci03g: {same}')
    return dict(against='../cpu-ap-psci03g link', ap_publisher=pub, launcher=launcher,
                byte_identical={k: True for k in same})


# ---- timer checks on the linked firmware ----------------------------------------------------------
C14 = re.compile(r'15, 0, \w+, cr14, cr(\d+), \{(\d)\}')


def c14(funcs, op):
    return sorted({(f, int(m[1]), int(m[2])) for f, ins in funcs.items() for _, _, o, a in ins
                   if o == op and (m := C14.fullmatch(a))})


def timer_checks(work, stage):
    """mab_cntfrq: one linked function, one MRC of CNTFRQ, nothing else privileged, no store, no call; the
    firmware's other generic-timer accesses are exactly the control firmware's."""
    funcs, base = ab.objdump_functions(stage / 'firmware.elf'), ab.objdump_functions(work / 'control.elf')
    rows = [f for f in (x.split() for x in run([pfx + 'nm', '-n', '-S', '--defined-only', stage / 'firmware.elf'])
                        .splitlines()) if len(f) == 4 and f[3] == 'mab_cntfrq']
    require(len(rows) == 1 and rows[0][2] in 'tT', f'linked symbol mab_cntfrq: {rows}')
    ins = [i for i in funcs['mab_cntfrq'] if i[2] != '.word']
    ops = [i[2] for i in ins]
    require(ops == ['mrc', 'bx'] and C14.fullmatch(ins[0][3]) and ins[0][3].endswith('cr14, cr0, {0}') and
            ins[1][3] == 'lr' and len(funcs['mab_cntfrq']) == 2, f'mab_cntfrq is {funcs["mab_cntfrq"]}')
    reads, writes = c14(funcs, 'mrc'), c14(funcs, 'mcr')
    require(reads == sorted([*c14(base, 'mrc'), ('mab_cntfrq', 0, 0)]) and writes == c14(base, 'mcr'),
            f'generic-timer accesses differ from the control firmware beyond mab_cntfrq: {reads} {writes}')
    frq = sorted(f for f, crm, opc2 in writes if (crm, opc2) == (0, 0))
    require(frq == ['arch_timer_init'] and ab.callers_of(funcs, 'arch_timer_init') ==
            ab.callers_of(base, 'arch_timer_init') == ['board_early_init_f'],
            f'CNTFRQ written in {frq}, called from {ab.callers_of(funcs, "arch_timer_init")}')
    early = ab.direct_targets(funcs['board_early_init_f'], 'board_early_init_f')
    at = early.index('arch_timer_init')
    require(early.count('arch_timer_init') == 1 and early[at - 1] == 'tegra_cpu_is_non_secure',
            f'arch_timer_init is not right after the non-secure test: {early}')
    callers = ab.callers_of(funcs, 'mab_cntfrq')
    require(callers == ['winprobe_install_acpi'], f'mab_cntfrq called from {callers}')
    return dict(symbol='mab_cntfrq', address='0x' + rows[0][0].lstrip('0'), bytes=int(rows[0][1], 16),
                instructions=ops, cp15_read='CNTFRQ (c14, c0, 0)', callers=callers,
                cntfrq_writes_in_firmware=dict(
                    functions=frq, callers=['board_early_init_f'], same_as_control=True,
                    call_before_it_in_board_early_init_f='tegra_cpu_is_non_secure',
                    note='U-Boot arch_timer_init(), as in the control firmware and every earlier image: board2.c '
                         'calls it only if tegra_cpu_is_non_secure() is false; the board prints "CPU is in NS mode"'),
                other_c14_reads=[list(x) for x in reads if x[0] != 'mab_cntfrq'],
                c14_writes_as_control=[list(x) for x in writes]), (int(rows[0][0], 16), int(rows[0][1], 16))


def layer(work, stage, sym, img, control_callers, field_funcs):
    """../cpu-ap-iram1's linked_layer (../cpu-ap-board linked_checks, observer, record, trampoline), then the
    timer checks; returns (results, one) with mab_cntfrq in one for the replay."""
    results, one = ib.linked_layer(work, stage, sym, img, control_callers, field_funcs)
    timer, at = timer_checks(work, stage)
    return (*results, timer), dict(one, mab_cntfrq=at)


def linked_replay(stage, nm, dt, img, one, gate):
    names = (lc.enum(lc.LAUNCH.read_text(), 'mal_result', 'MAL_'), lc.enum(gate, 'mwg_result', 'MWG_'))
    require(names[1].index('BAD_TIMER') == cr.BAD_TIMER, 'MWG_BAD_TIMER is not 9')
    return ab.replay.Linked(stage / 'firmware.bin', nm, dt.read_bytes(), img, one, lc, wc, names)


def glue_symbols(stage):
    """Address and size of the functions and images the replay needs, from nm alone; None if one is missing or
    not unique. Used for a mutant that the linked checks already rejected, so that its replay still runs."""
    sizes = {}
    for line in run([pfx + 'nm', '-n', '-S', '--defined-only', stage / 'firmware.elf']).splitlines():
        f = line.split()
        if len(f) == 4:
            sizes.setdefault(f[3], []).append((int(f[0], 16), int(f[1], 16)))
    need = ('mab_smc', 'mab_boot_smp', 'mab_cntfrq', 'mach_cpu_init', 'mab_resident', 'mab_entry',
            'winprobe_install_acpi', 'winprobe_remove_acpi')
    if any(len(sizes.get(k, [])) != 1 for k in need):
        return None
    return {k: v[0] for k, v in sizes.items() if len(v) == 1 and (k in need or k in ab.GLUE)}


# ---- mutations -----------------------------------------------------------------------------------
DROPPED = ('observer title of the stage 1 test', 'observer tail of the stage 1 test')   # anchored on psci03g's text
V1_IMAGE = 'the v1 resident image with the v2 gate'


def new_mutations(observer):
    old = g3.new_mutations(observer)
    kept = [m for m in old if m[0] not in DROPPED]
    require(len(kept) == len(old) - len(DROPPED), 'psci03g mutation labels changed')
    return kept + [
        ('observer title of the stage 2 test', 'observe.h', [(TITLE, g3.TITLE)]),
        ('observer tail of the stage 2 test', 'observe.h', [(TAIL, g3.TAIL)]),
        ('gate does not compare CNTFRQ', 'witness-gate.c', [('\tif (*seen != f0)\n\t\treturn MWG_BAD_TIMER;\n', '')]),
        ('gate goes on when CPU0 reads CNTFRQ 0', 'witness-gate.c', [('\tif (!f0) {\n', '\tif (0) {\n')]),
        ('gate reads the receipt word before the CNTFRQ word', 'witness-gate.c',
         [('(MWG_RECEIPT_OFFSET + 24)', '(MWG_RECEIPT_OFFSET + 20)')]),
        ('gate reports the value seen only when it matches', 'witness-gate.c',
         [('\t*seen = mwg_word(c, MWG_TIMER_OFFSET);\t/* recorded even when it differs */\n\tif (*seen != f0)\n',
           '\tif (mwg_word(c, MWG_TIMER_OFFSET) == f0)\n\t\t*seen = f0;\n\tif (*seen != f0)\n')]),
        ('mab_cntfrq reads CNTKCTL', 'ap-board.c', [('c14, c0, 0" : "=r"(value)', 'c14, c1, 0" : "=r"(value)')]),
        ('mab_cntfrq returns a constant', 'ap-board.c', [(READ, '\tvalue = 0x00b71b00;\n')]),
        ('mab_cntfrq writes CNTFRQ back', 'ap-board.c',
         [(READ, READ + '\tasm volatile("mcr p15, 0, %0, c14, c0, 0" : : "r"(value));\n')]),
        ('CNTFRQ line shows CPU1 for CPU2', 'ap-retain.c',
         [('seen[0], seen[1], seen[2], seen[3]', 'seen[0], seen[1], seen[1], seen[3]')]),
        ('CNTFRQ line not printed', 'ap-retain.c', [(PRINT, '')]),
        ('CNTFRQ line printed when the gate did not run', 'ap-retain.c',
         [(PRINT, PRINT.replace('\tif (launched)\n\t', ''))]),
        ('CNTFRQ line before the CPU lines', 'ap-retain.c', [(CPU_LINES + PRINT, PRINT + CPU_LINES)]),
        (V1_IMAGE, None, []),
    ]


REJECTS = ib.REJECTS


def mutations(work, control_inputs, wrappers, img, img_v1, dt, control_callers, files, new_inputs, want_ab,
              field_funcs):
    """Each mutation relinked; the linked checks, the observer replay or the publisher replay must reject it."""
    out = []
    for i, (label, name, edits) in enumerate([*af.MUTATIONS, *new_mutations(files['observe.h'])]):
        changed = dict(files)
        for old, new in edits:
            require(changed[name].count(old) == 1, f'mutation anchor missing: {label}')
            changed[name] = changed[name].replace(old, new)
        tag, image = f'mut{i}', img_v1 if label == V1_IMAGE else img
        if name in PUB_FILES or name is None:
            _, (obj, _), ap_inputs, _ = ab.link(work, control_inputs, wrappers, image,
                                                {k: changed[k] for k in PUB_FILES}, tag)
        else:
            obj, ap_inputs = None, new_inputs
        stage, _, _, sym, nm = af.link_field(work, ap_inputs, wrappers,
                                             {k: v for k, v in changed.items() if k not in PUB_FILES}, tag)
        verdict, one = dict(mutation=label, file=name or 'ap-images.inc'), None
        try:
            _, one = layer(work, stage, sym, image, control_callers, field_funcs)
            verdict['linked_checks'] = None
        except REJECTS as exc:
            verdict['linked_checks'] = str(exc)[:300]
            one = glue_symbols(stage)             # the replay still runs if the functions it hooks are there
        p = cr.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
        try:
            cr.replay_all(p)
            verdict['observer_replay'] = None
        except REJECTS as exc:
            verdict['observer_replay'] = str(exc)[:300]
        if obj is None:
            verdict['publisher_replay'] = 'not run: ap-publisher.o is this image\'s object'
        elif one is None:
            verdict['publisher_replay'] = 'not run: the glue symbols did not pass the linked checks'
        else:
            try:
                cr.publisher_replay(ab.replay, linked_replay(stage, nm, dt, image, one, changed['witness-gate.c']),
                                    p, want_ab['replay'])
                verdict['publisher_replay'] = None
            except REJECTS as exc:
                verdict['publisher_replay'] = str(exc)[:300]
        if all(verdict[k] is None or str(verdict[k]).startswith('not run')
               for k in ('linked_checks', 'observer_replay', 'publisher_replay')):
            raise SystemExit(f'FAIL: mutation survived: {label}')
        if name == 'witness-gate.c' or name is None:         # these must be caught by behaviour, not by a symbol name
            require(verdict['publisher_replay'] and not verdict['publisher_replay'].startswith('not run'),
                    f'the publisher replay did not reject: {label}: {verdict}')
        out.append(verdict)
        shutil.rmtree(stage)
    return out


LIMITS = [
    'Host link, object, symbol and Unicorn checks only. No boot image was packed by this script; nothing ran '
    'on a device.',
    'On the board this image is an active AP-start experiment (../EXPERIMENT-HOLDS.md): it needs the plan '
    '(../cpu-ap-win4/PLAN.md), a recovery path and the owner\'s consent before any use.',
    'No core is powered unless the trampoline is intact before and after the call and the call returned r0 = 0. '
    'Then CPU1, CPU2 and CPU3 are powered in that order: PWRGATE_TOGGLE 0x109, 0x10a, 0x10b, once each, a '
    'partition that is already on left alone (../cpu-ap-launch, unchanged). The call, the trampoline and '
    'ap-entry.S are those of ../cpu-ap-psci03g, which ran on the board on 2026-12-20 20:07.',
    'CNTFRQ is only read by the code added here: once on CPU0 (mab_cntfrq, in the gate) and once on each AP that '
    'reaches the resident (before ARM1). The only CNTFRQ write in the firmware is U-Boot\'s own arch_timer_init(), '
    'unchanged from the control firmware and called only in the secure state (the board runs non-secure). The values are recorded and compared with each other '
    'and with 0 only; whether a value is the right frequency for the board is not judged.',
    'No CNTFRQ value has been read on this board. The replay answers the reads from each scenario (default: a '
    'synthetic 12 MHz for all four cores); it cannot predict what the board shows. If the cores differ, or CPU0 '
    'reads 0, this image publishes fewer cores than ../cpu-ap-psci03g did, by design.',
    'The v2 resident differs from the v1 that ran on the board by two instructions before ARM1 (one MRC, one '
    'store into its own receipt) and the receipt size constant (../cpu-ap-cntfrq/receipt.json, instruction_diff). '
    'It has not run on the board.',
    'The four GICC entries are published by the witness-gated publisher and shown on the screen; '
    'do_bootefi_exec is not reached from the launcher (observer checks), so no table is handed to Windows. '
    'Whether Windows reads or checks CNTFRQ on a secondary core is not known and is not tested here.',
    'Screen rows: one line more than on 2026-12-20 20:07 (42 lines there would be 41 + 1); every new line is at '
    'most 78 characters.',
    'Everything else is ../cpu-ap-psci03g\'s, ../cpu-ap-psci01g\'s, ../cpu-ap-psci01\'s and ../cpu-ap-iram1\'s, '
    'with their limits (their receipts list them).',
]


def build(work, mutate=True):
    for path, digest in {**ib.PINS, **cq.PINS}.items():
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

    want_g3 = json.loads((G3DIR / 'receipt.json').read_text())                      # 3: ../cpu-ap-psci03g
    qstaged, (qobj, qearly), qinputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                  {'ap-board.c': g1.gated_board(), 'ap-retain.c': g3.three_retain()},
                                                  'psci03g')
    qstage, _, qobjects, _, qnm = af.link_field(work, qinputs, wrappers, g3.three_texts(), 'psci03g')
    require(sha(qstage / 'firmware.bin') == want_g3['link']['raw_sha256'] and
            hashlib.sha256(qnm.encode()).hexdigest() == want_g3['link']['map_sha256'] and
            all(want_g3['link'][k] == v for k, v in qobjects.items()) and
            sha(qobj) == want_g3['ap_link']['publisher_object_sha256'] and qstaged == want_g3['ap_link']['staged'],
            'the psci03g link does not reproduce ../cpu-ap-psci03g/receipt.json')

    assembled = ib.tramp_assembled(work)
    require(assembled == want_g3['trampoline']['assembled'], 'trampoline differs from psci03g')
    v2 = resident_v2(work)                                                           # 4: this image
    img2 = dict(img, resident=v2['raw'], wait=v2['sym']['resident_wait'], resident_sym=v2['sym'])
    require(img2['entry'] == img['entry'] and img2['pages'] == img['pages'], 'ap-entry image changed')
    board, retain, gate, texts = timer_board(), timer_retain(), timer_gate(), timer_texts()
    pub = {'ap-board.c': board, 'ap-retain.c': retain, 'witness-gate.c': gate}
    nstaged, (nobj, nearly), ninputs, _ = ab.link(work, control_inputs, wrappers, img2, pub, 'cntfrq3')
    stage, inputs, objects, sym, nm = af.link_field(work, ninputs, wrappers, texts, 'cntfrq3')
    require(objects['facts_object_sha256'] == af.dec12_reader(), 'facts.o differs from the December 12 reader')
    diff = against_psci03g(qobj, qearly, qstage, nobj, nearly, stage)
    field_funcs = ab.objdump_functions(fstage / 'firmware.elf')
    (linked, observed, record, tramp, timer), one = layer(work, stage, sym, img2, control_callers, field_funcs)
    smc_ops = [i for i in ab.objdump_functions(stage / 'firmware.elf')['mab_smc'] if i[2] == 'smc']
    p = cr.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
    publisher = cr.publisher_replay(ab.replay, linked_replay(stage, nm, dt, img2, one, gate), p, want_ab['replay'])
    rows = [s['row'] for s in publisher['scenarios']]
    powered = sum(any(st['pmc_writes'] for st in s['installs']) for s in publisher['scenarios'])
    counts = (len(rows), rows.count(cr.R_PASS), rows.count(cr.R_REFUSED), rows.count(cr.R_PARTIAL),
              rows.count(cr.R_TIMER), powered)
    require(counts == (33, 5, 4, 10, 3, 21), f'scenario counts in README: {counts}')
    replayed = cr.replay_all(p)
    names = ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end', '__wrap_main_loop', 'mocha_show_ap_facts',
             'mocha_board_facts', 'winprobe_install_acpi', 'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc',
             'mab_cntfrq', ib.RECORD, ib.TRAMP_SYMBOL, 'do_bootefi_exec', 'puts', 'printf', 'video_sync_all')
    smc = g1.gated_smc()
    result = dict(
        schema='mocha-ap-cntfrq3-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device.',
        sources={str(x.relative_to(ROOT)): sha(x) for x in (HERE / 'build.py', HERE / 'replay.py')},
        pinned_inputs={str(x.relative_to(ROOT)): d for x, d in
                       sorted({**ib.PINS, **cq.PINS, **ib.SCRIPTS, **p1.SCRIPTS, **g1.SCRIPTS, **g3.SCRIPTS,
                               **SCRIPTS, **cr.PINNED}.items(), key=lambda x: str(x[0]))},
        reproduced=dict(
            cpu_ap_board=dict(receipt=str(af.AB_RECEIPT.relative_to(ROOT)), raw_sha256=want_ab['link']['raw_sha256']),
            cpu_ap_field=dict(receipt=str(sb.AF_RECEIPT.relative_to(ROOT)), raw_sha256=want_af['link']['raw_sha256'],
                              note='the link inside the image that ran on the board at 12:18 on 2026-12-13'),
            cpu_ap_psci03g=dict(receipt=str((G3DIR / 'receipt.json').relative_to(ROOT)),
                                raw_sha256=want_g3['link']['raw_sha256'],
                                note='the link inside the image that ran on the board at 20:07 on 2026-12-20'),
            cpu_ap_cntfrq=dict(receipt=str((CQDIR / 'receipt.json').relative_to(ROOT)),
                               resident_v2_sha256=hashlib.sha256(v2['raw']).hexdigest(),
                               witness_gate_v2_sha256=cq.sha_text(gate))),
        images=dict(resident_sha256=hashlib.sha256(img2['resident']).hexdigest(), resident_bytes=len(img2['resident']),
                    resident_wait='0x%x' % img2['wait'],
                    resident_v1_sha256=hashlib.sha256(img['resident']).hexdigest(),
                    entry_sha256=hashlib.sha256(img2['entry']).hexdigest(),
                    entry='../cpu-ap-board\'s ap-entry image, unchanged'),
        edits=dict(ap_board_c=dict(source=str(ab.BOARD_C.relative_to(ROOT)),
                                   base='../cpu-ap-psci01g staged text (mab_smc unchanged)',
                                   mab_smc_sha256=hashlib.sha256(smc.encode()).hexdigest(),
                                   edits=[list(e) for e in BOARD_EDITS],
                                   staged_sha256=hashlib.sha256(board.encode()).hexdigest()),
                   ap_retain_c=dict(source=str(ib.RETAIN.relative_to(ROOT)), base='as ../cpu-ap-psci03g staged it',
                                    edits=[list(e) for e in RETAIN_EDITS],
                                    staged_sha256=hashlib.sha256(retain.encode()).hexdigest()),
                   witness_gate_c=dict(source=str(lc.GATE_C.relative_to(ROOT)), edits='../cpu-ap-cntfrq GATE_EDITS',
                                       staged_sha256=cq.sha_text(gate)),
                   observe_h=dict(source=str((ib.HERE / 'observe.h').relative_to(ROOT)), title=TITLE, tail=TAIL,
                                  staged_sha256=hashlib.sha256(texts['observe.h'].encode()).hexdigest())),
        call=dict(r0_sent='0x84000003', r1='0x0 (target)', r2='0x40000000 (IRAM)', r3_to_r7='0', calls=1,
                  smc_instructions_in_mab_smc=len(smc_ops),
                  launch='r0 != 0: SMC_REFUSED for CPU1-3, no PMC write, no SGI; r0 = 0: PWRGATE_TOGGLE 0x109, '
                         '0x10a, 0x10b, once each',
                  r0_returned='recorded; compared with 0 only', cores_configured=['CPU1', 'CPU2', 'CPU3']),
        cntfrq=dict(cpu0='mab_cntfrq(): one MRC, read only, once per gate run',
                    ap='resident v2: one MRC before ARM1, stored at +0xf38',
                    gate='published only if the AP\'s value equals CPU0\'s and CPU0\'s is not 0; else gate=9, no SGI',
                    line='WINPROBE CNTFRQ cpu0=%08x cpu1=%08x cpu2=%08x cpu3=%08x, after the CPU lines, only when '
                         'the gate ran', values='recorded; compared with each other and with 0 only',
                    linked=timer),
        trampoline=dict(assembled=assembled, linked=tramp, unit=cr.tramp_unit()),
        ap_link=dict(inputs=len(ninputs), staged=nstaged, publisher_object_sha256=sha(nobj),
                     early_object_sha256=sha(nearly)),
        link=dict(inputs=len(inputs), raw_sha256=sha(stage / 'firmware.bin'),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), **objects),
        object_comparison=dict(against_psci03g=diff),
        symbols={k: hex(sym[k]) for k in names},
        ap_linked_checks=linked, observer_checks=observed, record_checks=record,
        publisher_replay=publisher, observer_replay=replayed,
        judge_selftest=dict(judge=cr.judge_cases(), record_transcription_errors_rejected=cr.transcription_checks()),
        limits=LIMITS)
    if mutate:
        files = dict(texts, **pub)
        result['mutations'] = mutations(work, control_inputs, wrappers, img2, img, dt, control_callers, files,
                                        ninputs, want_ab, field_funcs)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--no-mutations', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-cntfrq3-', dir='/var/tmp') as tmp, \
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
