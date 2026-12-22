#!/usr/bin/python3 -B
"""Replays and photo judge for the SMC argument probe (PLAN.md). Never touches a device.

Observer replay (imported by build.py): runs the linked mocha_show_ap_facts()
of the probe and mocha_board_facts() in Unicorn with the machinery of
../cpu-ap-field/replay.py and ../cpu-board-facts/replay.py (both pinned). The
record mocha_ap_smc[24] (three calls x 8 words) holds a fixture; reads of it
are traced, a write to it fails the run. Checks: the title, then exactly the
96 record bytes, then the six record lines, the "reading" line and a display
flush, all before the 21 register loads and 6 CPU reads of December 12; the
screen text, the three pair sums, the 27-value sum and the stop in the single
WFI loop as designed. The three reader patches of ../cpu-board-facts must each
be caught.

Publisher replay (imported by build.py): ../cpu-ap-board/replay.py's Session,
subclassed so that the monitor model answers each of the three calls on its
own (r0, and optionally r1/r2) and the CPSR at each call is kept. The ten
scenarios of ../cpu-ap-board run with the expectation changed only where the
launch call was reached: the three designed calls, SMC_REFUSED for CPU1-3, no
PMC write, no SGI, no AP run, CPU0 only. In those scenarios the model accepts
every call unless the scenario says otherwise, so the replay shows that no
answer powers a core. Six more scenarios vary the three answers. For every
scenario the record in memory must equal the model, and the photo judge on
that install's lines plus the observer's screen must say MEASURED exactly when
the three calls were made, with the PLAN.md §4 row the model implies.

--judge FILE  a transcription of the photo, one screen line per file line ->
              the PLAN.md §3 verdict (MEASURED or INVALID), the §4 row, values.
--selftest    the judge and transcription checks on synthetic screens.
"""
import argparse
import hashlib
import importlib.util
import itertools
import json
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent

PINNED = {
    TRIAD / 'cpu-ap-field/replay.py': 'e0d0c960707f752f078480974e082d237db3e08a614984c568001b81280e2fae',
    TRIAD / 'cpu-board-facts/replay.py': '22f7ce80bc03e5bc98bbf139e442dae0a6e4cb35b52c0d341b5b7c8866397b02',
}
for _path, _digest in PINNED.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned file changed: {_path}')

_spec = importlib.util.spec_from_file_location('mocha_ap_field_replay_for_smcarg', TRIAD / 'cpu-ap-field/replay.py')
fr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fr)
bf, uc, arm, need = fr.bf, fr.uc, fr.arm, fr.need

OBSERVER, RECORD, CALLS = fr.OBSERVER, 'mocha_ap_smc', 3
WORDS = 8 * CALLS
FN, IRAM = 0x82000001, 0x40000000
REFUSED = 0xffffffe8           # r0 measured on 2026-12-13 13:37 (../2026-12-13-ap-smcret-probe-1-field.json)
EMPTY = [0] + [0xffffffff] * 7
NOT_CALLED = EMPTY * CALLS     # the record's initial value (staged ap-board.c)
HEAD = ['Mocha R7 | SMC argument probe, then board facts (read only)']
READING = ['reading 21 registers and 6 CPU values', 'begin schema=board-facts/1']
TAIL = 'Mocha R7 | arg probe done | Windows will not start | hold power to turn off'
REC1 = re.compile(r'smc calls=([0-9a-fA-F]{8}) fn=([0-9a-fA-F]{8}) a1=([0-9a-fA-F]{8}) a2=([0-9a-fA-F]{8}) '
                  r'cpsr=([0-9a-fA-F]{8})')
REC2 = re.compile(r'smc out r0=([0-9a-fA-F]{8}) r1=([0-9a-fA-F]{8}) r2=([0-9a-fA-F]{8}) sum=([0-9a-fA-F]{8})')
FIXTURES = fr.FIXTURES                               # board-facts values: synthetic, NOT predictions


def addresses(a1):
    """The designed arguments: as given, the same 4 KiB page, the stock Linux IRAM address."""
    return [a1, a1 & ~0xfff, IRAM]


def records(r0s, a1=0xdc8bb800, cpsr=0x600000d3, r1s=(None,) * CALLS, r2s=(0,) * CALLS, first=1):
    out = []
    for k, (a, r0, r1, r2) in enumerate(zip(addresses(a1), r0s, r1s, r2s)):
        out += [first + k, FN, a, 0, cpsr, r0, a if r1 is None else r1, r2]
    return out


# Records: synthetic, NOT predictions.
RECORDS = dict(as_on_1337=records([REFUSED] * 3), h1=records([REFUSED, REFUSED, 0]), accepted=records([0] * 3),
               not_called=NOT_CALLED, distinct=[0xb0000000 | i << 16 | i * 0x111 for i in range(WORDS)])


def record_lines(record):
    out = []
    for c in range(CALLS):
        r = record[8 * c:8 * c + 8]
        out += ['smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x' % tuple(r[:5]),
                'smc out r0=%08x r1=%08x r2=%08x sum=%08x' % (*r[5:], bf.checksum(r))]
    return out


def screen(values, record):
    """The probe observer's screen lines: title, three records, then the December 12 block and this tail."""
    return HEAD + record_lines(record) + READING + bf.screen(values)[len(bf.HEAD):-1] + [TAIL]


def parse_record(text):
    """Exactly three call/out pairs, alternating, each pair's sum matching its eight values."""
    lines = [line.strip() for line in text]
    a = [(i, m) for i, line in enumerate(lines) if (m := REC1.fullmatch(line))]
    b = [(i, m) for i, line in enumerate(lines) if (m := REC2.fullmatch(line))]
    need(len(a) == CALLS and len(b) == CALLS, f'record lines: {len(a)} call line(s), {len(b)} out line(s)')
    order = [i for pair in zip(a, b) for i, _ in pair]
    need(order == sorted(order) and all(bi == ai + 1 for (ai, _), (bi, _) in zip(a, b)),
         'record lines are not call/out pairs in order')
    record = []
    for k, ((_, x), (_, y)) in enumerate(zip(a, b)):
        r = [int(v, 16) for v in x.groups()] + [int(v, 16) for v in y.groups()[:3]]
        need(int(y[4], 16) == bf.checksum(r), f'record {k + 1}: sum does not match its values')
        record += r
    return record


class Run(fr.Run):
    """fr.Run with the record in memory: reads traced, writes fail; printf with up to seven arguments."""

    def __init__(self, p, values, record, patch=None):
        super().__init__(p, values, patch)
        self.rec = p.sym(RECORD)
        need(p.base <= self.rec and self.rec + 4 * WORDS <= p.lo, 'record not below the RAM disk')
        self.m.mem_write(self.rec, struct.pack('<%dI' % WORDS, *record))
        self.m.hook_add(uc.UC_HOOK_MEM_READ, self.rec_read, begin=self.rec, end=self.rec + 4 * WORDS - 1)
        self.m.hook_add(uc.UC_HOOK_MEM_WRITE, self.rec_write, begin=self.rec, end=self.rec + 4 * WORDS - 1)

    def rec_read(self, m, access, address, size, value, _):
        self.events.append(('rec', address - self.rec, size))

    def rec_write(self, m, access, address, size, value, _):
        self.faults.append(f'record written at +0x{address - self.rec:x}')
        m.emu_stop()

    def printf(self):
        m = self.m
        fmt = self.string(m.reg_read(arm.UC_ARM_REG_R0))
        n = fmt.count('%')
        need(n <= 7 and n == fmt.count('%08x'), 'unexpected format ' + fmt)
        regs = [m.reg_read(r) for r in (arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)]
        stack = list(struct.unpack('<4I', bytes(m.mem_read(m.reg_read(arm.UC_ARM_REG_SP), 16))))
        args = iter(regs + stack)
        self.events.append(('printf',))
        self.text.append(re.sub('%08x', lambda _: '%08x' % next(args), fmt))

    def go(self):
        try:
            self.m.emu_start(self.p.sym(OBSERVER), bf.SENTINEL, count=12000)
        except uc.UcError as exc:
            self.faults.append(f'unicorn: {exc}')
        need(self.halted or self.faults,
             'observer did not reach its WFI loop (pc 0x%08x)' % self.m.reg_read(arm.UC_ARM_REG_PC))
        return self


def check(run, values, record, label):
    need(not run.faults, f'{label}: {run.faults}')
    need(run.reads == [(a, 4) for _, a in bf.MMIO], f'{label}: read sequence {run.reads}')
    need(run.cp == ['CPSR'] + [n for n, _ in bf.CP15], f'{label}: CP15 sequence {run.cp}')
    got = list(struct.unpack('<27I', bytes(run.m.mem_read(run.out, 4 * 27))))
    need(got == values, f'{label}: out[] differs')
    ev = run.events
    need(ev[:1] == [('puts',)], f'{label}: first event {ev[:1]}')
    i = 1
    while i < len(ev) and ev[i][0] == 'rec':
        i += 1
    covered = sorted(b for _, off, size in ev[1:i] for b in range(off, off + size))
    need(covered == list(range(4 * WORDS)), f'{label}: record bytes read {covered}')
    need(ev[i:i + 2 * CALLS + 2] == [('printf',)] * (2 * CALLS) + [('puts',), ('video_sync_all',)],
         f'{label}: record and reading lines not printed and flushed before the reads: {ev[i:i + 2 * CALLS + 2]}')
    i += 2 * CALLS + 2
    body = ev[i:i + 27]
    need(len(body) == 27 and all(e[0] in ('read', 'cp15', 'cpsr') for e in body)
         and all(e[0] not in ('read', 'cp15', 'cpsr', 'rec') for e in ev[i + 27:]), f'{label}: reads not contiguous')
    need(ev[-2:] == [('video_sync_all',), ('halt',)] and not any(e[0] == 'udelay' for e in ev),
         f'{label}: tail {ev[-3:]}')
    text = ''.join(run.text).split('\n')
    need(text[-1] == '' and text[:-1] == screen(values, record), f'{label}: screen text differs')
    return text[:-1]


def negative_controls(p):
    """../cpu-board-facts PATCHES applied to this image's reader (as ../cpu-ap-field/replay.py does)."""
    lo, hi = bf.reader_span(p)
    words = list(struct.unpack('<%dI' % ((hi - lo) // 4), bytes(p.head[lo - p.base:hi - p.base])))
    out = []
    for label, off, word in bf.PATCHES:
        if off is None:                                    # GICC_HPPIR read -> GICC_IAR read
            off = 4 * max(i for i, w in enumerate(words) if w & 0xfff00fff == 0xe5900018)
            word = words[off // 4] & ~0xfff | 0x00c
        need(words[off // 4] != word, 'patch is a no-op: ' + label)
        try:
            check(Run(p, FIXTURES['distinct'], RECORDS['as_on_1337'], (off, word)).go(), FIXTURES['distinct'],
                  RECORDS['as_on_1337'], label)
        except ValueError as exc:
            out.append(dict(patch=label, offset=hex(off), word='0x%08x' % word, caught_by=str(exc)[:200]))
            continue
        raise SystemExit('FAIL: patch not caught: ' + label)
    return out


def replay_all(p):
    cases = []
    for (fl, values), (rl, record) in itertools.product(FIXTURES.items(), RECORDS.items()):
        run = Run(p, values, record).go()
        lines = check(run, values, record, f'{fl}/{rl}')
        case = dict(fixture=fl, record=rl, lines=len(lines), events=len(run.events), halt='0x%08x' % run.halt)
        if fl == 'distinct':
            case['screen'] = lines
        cases.append(case)
    return dict(observer='0x%08x' % p.sym(OBSERVER), reader='0x%08x' % p.sym('mocha_board_facts'),
                record='0x%08x' % p.sym(RECORD), cases=cases, negative_controls=negative_controls(p))


# ---- publisher replay on the probe link ----------------------------------------------------------
def probe_session(R):
    """R.Session (../cpu-ap-board/replay.py) whose monitor model answers each call on its own."""
    class ProbeSession(R.Session):
        def __init__(self, L, fx):
            self.cpsr_at_smc, self.answers = [], []
            super().__init__(L, fx)

        def smc(self, m, pc, size, _):              # R.Session.smc, with per-call answers
            fn, a1, a2 = (m.reg_read(R.REGS[i]) for i in range(3))
            k = len(self.cpsr_at_smc)
            self.cpsr_at_smc.append(m.reg_read(arm.UC_ARM_REG_CPSR))
            self.events.append(('smc', fn, a1, a2))
            r1, r2 = a1, a2
            if fn == FN:
                rets = self.fx.get('smc_rets', ())
                ret = rets[k] if k < len(rets) else self.fx.get('smc_ret', 0)
                over1, over2 = self.fx.get('smc_r1s', ()), self.fx.get('smc_r2s', ())
                r1 = over1[k] if k < len(over1) and over1[k] is not None else a1
                r2 = over2[k] if k < len(over2) and over2[k] is not None else a2
                if ret == 0:
                    self.world.entry_pa = a1
            else:
                ret = 0xffffffff
            self.answers.append((ret, r1, r2))
            m.reg_write(arm.UC_ARM_REG_R0, ret)
            m.reg_write(arm.UC_ARM_REG_R1, r1)
            m.reg_write(arm.UC_ARM_REG_R2, r2)
            m.reg_write(arm.UC_ARM_REG_PC, pc + 4)
    return ProbeSession


REFUSED3 = dict(pmc_writes=[], sgir=[], launch=['SMC_REFUSED'] * 3, gate=['-'] * 3, cpus=[0], aps={})


def three(base):
    return [[hex(FN), hex(a), '0x0'] for a in addresses(base + 0x800)]


def arg_case(R, linked, sc, S):
    """R.Linked.case with the probe expectation: where the launch call was reached, the three designed calls
    and SMC_REFUSED, whatever the model answers."""
    s = S(linked, sc['fx'])
    steps, kept = [], None
    for kind, want in sc['steps']:
        if kind == 'early':
            need(not steps, 'mach_cpu_init runs first')
            got = s.early()
            s.early_record = got['recorded']
            for key in R.EARLY_COMPARED:
                need(got[key] == want[key], f"{sc['name']}: mach_cpu_init {key} = {got[key]!r}, want {want[key]!r}")
        elif kind == 'install':
            got = s.install()
            clear = 'WINPROBE boot CPU ACTLR.SMP is clear, CPU0 only'
            if clear in got['log']:
                at = got['log'].index(clear)
                rec = s.early_record
                need(at and got['log'][at - 1] == 'WINPROBE board_init_f SCTLR=%s ACTLR=%s NSACR=%s' % tuple(rec),
                     f"{sc['name']}: line before the CPU0-only reason {got['log'][at - 1:at]}, record {rec}")
            if want['smc'] == R.FOUR['smc']:                # the launch call was reached
                want = dict(want, smc=three(s.world.base), **REFUSED3)
            for key in R.COMPARED:
                need(got[key] == want[key], f"{sc['name']}: install {s.k} {key} = {got[key]!r}, want {want[key]!r}")
            if s.k == 1 and sc['kept']:
                kept = (s.worlds[0], s.kept_snapshot(s.worlds[0]))
        else:
            got = s.remove(s.k)
            need(got == dict(status='0x0', freed=want), f"{sc['name']}: remove {s.k} {got}, want freed {want}")
        steps.append(dict(step=kind, **got))
    live = sorted(s.labels[a] for a in s.blocks)
    need(live == ([sc['kept']] if sc['kept'] else []), f"{sc['name']}: reserved at end {live}")
    wake = s.spurious_wake()
    if kept:
        need(s.kept_snapshot(kept[0]) == kept[1], f"{sc['name']}: kept pages changed")
    return dict(scenario=sc['name'], fixture={k: (hex(v) if isinstance(v, int) else v)
                                              for k, v in sorted(s.fx.items())},
                steps=steps, reserved_at_end=live, spurious_wake=wake, kept_pages_unchanged=bool(kept)), s


ROWS = ('H1 address region', 'H2 alignment (call 3 recorded only)', 'H3 not the address',
        'call 1 differs from 2026-12-13 13:37 (record only)', 'other (record only)')


def row(r0s):
    """PLAN.md §4, fixed before any result."""
    if r0s[0] != REFUSED:
        return ROWS[3]
    if r0s[1] == 0:
        return ROWS[1]
    if r0s[1] == REFUSED and r0s[2] == 0:
        return ROWS[0]
    if r0s == [REFUSED] * 3:
        return ROWS[2]
    return ROWS[4]


def extra_scenarios(R):
    steps = [('early', R.SET), ('install', dict(R.FOUR, **REFUSED3)), ('remove', ['tables#1'])]
    answers = [
        ('as on 2026-12-13 13:37: every call returns ffffffe8', dict(smc_rets=[REFUSED] * 3)),
        ('only the stock IRAM address is accepted', dict(smc_rets=[REFUSED, REFUSED, 0])),
        ('the page-aligned address is accepted', dict(smc_rets=[REFUSED, 0, 0])),
        ('every call is accepted', dict(smc_rets=[0, 0, 0])),
        ('call 1 accepted, the others refused', dict(smc_rets=[0, REFUSED, REFUSED])),
        ('other answers; call 2 changes r1 and r2', dict(smc_rets=[REFUSED, 0xffffffff, REFUSED],
                                                         smc_r1s=[None, 0, None], smc_r2s=[None, 0x5a5a5a5a, None])),
    ]
    return [dict(name=name, fx=fx, steps=steps, kept='parking#1') for name, fx in answers]


def expected_record(case, s):
    smcs = [x for st in case['steps'] if st['step'] == 'install' for x in st['smc']]
    if not smcs:
        return NOT_CALLED
    need(len(smcs) == CALLS and len(s.cpsr_at_smc) == CALLS and len(s.answers) == CALLS,
         f"{case['scenario']}: {len(smcs)} calls")
    out = []
    for k, ((fn, a1, a2), cpsr, (ret, r1, r2)) in enumerate(zip(smcs, s.cpsr_at_smc, s.answers)):
        out += [k + 1, int(fn, 16), int(a1, 16), int(a2, 16), cpsr, ret, r1, r2]
    return out


def record_case(case, s, p):
    """The record in memory equals the model; the judge on the first install's lines and the screen agrees."""
    label = case['scenario']
    got = [s.vm.get(p.sym(RECORD) + 4 * i) for i in range(WORDS)]
    want = expected_record(case, s)
    need(got == want, f'{label}: record {["%08x" % v for v in got]}, want {["%08x" % v for v in want]}')
    install = next(st for st in case['steps'] if st['step'] == 'install')
    lines = check(Run(p, FIXTURES['distinct'], got).go(), FIXTURES['distinct'], got, label)
    verdict = judge(install['log'] + lines)
    measured = want is not NOT_CALLED
    need(verdict['verdict'] == ('MEASURED' if measured else 'INVALID'),
         f'{label}: judge says {verdict["verdict"]}, failing {verdict["failing"]}')
    if measured:
        need(verdict['row'] == row([got[8 * k + 5] for k in range(CALLS)]), f'{label}: row {verdict["row"]}')
    return dict(scenario=label, record=['%08x' % v for v in got], verdict=verdict['verdict'],
                failing=verdict['failing'], row=verdict['row'],
                calls=None if verdict['calls'] is None else [
                    {k: c[k] for k in ('a1', 'r0', 'r1_as_sent', 'r2_as_sent')} for c in verdict['calls']])


def publisher_replay(R, linked, p, receipt_cases):
    """R.SCENARIOS with the probe expectation, and extra_scenarios(), each with its record and photo verdict."""
    S = probe_session(R)
    base = [arg_case(R, linked, sc, S) for sc in R.SCENARIOS]
    extra = [arg_case(R, linked, sc, S) for sc in extra_scenarios(R)]
    want = {c['scenario']: c for c in receipt_cases}
    need([c['scenario'] for c, _ in base] == list(want), 'scenario names differ from ../cpu-ap-board/receipt.json')
    unchanged = []
    for c, _ in base:
        c, old = json.loads(json.dumps(c)), want[c['scenario']]          # tuples become lists, as in the receipt
        same = ([st for st in c['steps'] if st['step'] != 'install'] ==
                [st for st in old['steps'] if st['step'] != 'install'] and
                c['reserved_at_end'] == old['reserved_at_end'] and c['fixture'] == old['fixture'])
        need(same, f"{c['scenario']}: early or remove steps, reserved pages or fixture differ from the receipt")
        reached = [st['smc'] != [] for st in old['steps'] if st['step'] == 'install']
        unchanged.append(dict(scenario=c['scenario'], launch_call_reached_in_receipt=reached,
                              installs=[{k: st[k] for k in R.COMPARED} for st in c['steps'] if st['step'] == 'install']))
    every = [c for c, _ in base + extra]
    need(all(st['pmc_writes'] == [] and st['sgir'] == [] and st['aps'] == {} and
             all(n == 'SMC_REFUSED' for n in st['launch'])
             for c in every for st in c['steps'] if st['step'] == 'install' and st['smc']),
         'a core was powered or signalled after the calls')
    return dict(base_scenarios=len(base), base=unchanged,
                extra=[dict(scenario=c['scenario'], fixture=c['fixture'],
                            install=next({k: st[k] for k in R.COMPARED} for st in c['steps']
                                         if st['step'] == 'install')) for c, _ in extra],
                no_core_powered_or_signalled=True,
                records=[record_case(c, s, p) for c, s in base + extra])


# ---- photo judge (PLAN.md §3, §4) -----------------------------------------------------------------
CRIT = ('three call/out line pairs parse, each sum matches',
        'calls 1, 2, 3 in order; fn=82000001 and a2=0 on each',
        'a1: GICC0 mailbox + 0x800, then the mailbox, then 40000000',
        'CPU1-3 show launch=4 gate=255 (None: no CPU line visible)',
        'board-facts block parses and its sum matches',
        'tail line seen')
MODES = {0x10: 'usr', 0x11: 'fiq', 0x12: 'irq', 0x13: 'svc', 0x16: 'mon', 0x17: 'abt', 0x1a: 'hyp', 0x1b: 'und',
         0x1f: 'sys'}


def judge(text):
    lines = [line.strip() for line in text]
    base = fr.judge(lines)                   # CPU and GICC lines, the board-facts block
    try:
        record, record_error = parse_record(lines), None
    except ValueError as exc:
        record, record_error = None, str(exc)
    cpus = base['cpus']
    gicc0 = [g for g in base['gicc'] if g['gicc'] == 0]
    entries = None if record is None else [record[8 * k:8 * k + 8] for k in range(CALLS)]
    if record is None:
        refused_lines = False
    elif not cpus:
        refused_lines = None
    else:
        refused_lines = [c['cpu'] for c in cpus] == [1, 2, 3] and all(c['launch'] == 4 and c['gate'] == 255
                                                                     for c in cpus)
    criteria = dict(zip(CRIT, (
        record is not None,
        record is not None and [e[0] for e in entries] == [1, 2, 3] and all(e[1] == FN and e[3] == 0
                                                                            for e in entries),
        record is not None and len(gicc0) == 1 and
        [e[2] for e in entries] == addresses(int(gicc0[0]['mailbox'], 16) + 0x800),
        refused_lines,
        base['facts'] is not None,
        TAIL in lines)))
    failing = [k for k, ok in criteria.items() if ok is False]
    calls = None if record is None else [dict(
        calls='%08x' % e[0], fn='%08x' % e[1], a1='%08x' % e[2], a2='%08x' % e[3], cpsr='%08x' % e[4],
        r0='%08x' % e[5], r0_signed=e[5] - (1 << 32) if e[5] >> 31 else e[5], r1='%08x' % e[6], r2='%08x' % e[7],
        r1_as_sent=e[6] == e[2], r2_as_sent=e[7] == e[3],
        mode=MODES.get(e[4] & 0x1f, 'unknown 0x%02x' % (e[4] & 0x1f)), irq_masked=bool(e[4] & 0x80),
        fiq_masked=bool(e[4] & 0x40)) for e in entries]
    return dict(
        verdict='INVALID' if failing else 'MEASURED', criteria=criteria, failing=failing,
        row=None if failing else row([e[5] for e in entries]),
        calls=calls, record_error=record_error, cpus=cpus, gicc=base['gicc'],
        cpu0_only_reasons=base['cpu0_only_reasons'], board_init_f=base['board_init_f'],
        facts=base['facts'], facts_error=base['facts_error'])


SYN_A1 = 0xdc83b800                          # fr.synthetic() puts the GICC0 mailbox at 0xdc83b000


def syn(r0s, **kw):
    return records(r0s, a1=SYN_A1, **kw)


def probe_screen(record, drop=()):
    return [x for i, x in enumerate(screen(FIXTURES['distinct'], record)) if i not in drop]


def judge_cases():
    """Each synthetic photo must get exactly the expected failing criteria and row."""
    parse, order, a1, cons, facts, tail = CRIT
    g0 = [(0, 1, 0)]
    refused = dict(launch=(4, 4, 4), gate=(255,) * 3, gicc=g0)
    d = FIXTURES['distinct']
    h3 = syn([REFUSED] * 3)
    wrong_digit = screen(d, h3)
    wrong_digit[4] = wrong_digit[4][:14] + '%x' % (int(wrong_digit[4][14], 16) ^ 1) + wrong_digit[4][15:]
    wrong_fact = screen(d, h3)
    wrong_fact[11] = wrong_fact[11][:-1] + '%x' % (int(wrong_fact[11][-1], 16) ^ 1)
    swapped = h3[8:16] + h3[:8] + h3[16:]
    one_pair = ['Mocha R7 | SMC return probe, then board facts (read only)',
                'smc calls=00000001 fn=82000001 a1=%08x a2=00000000 cpsr=200000d3' % SYN_A1,
                'smc out r0=ffffffe8 r1=%08x r2=00000000 sum=%08x' % (
                    SYN_A1, bf.checksum([1, FN, SYN_A1, 0, 0x200000d3, REFUSED, SYN_A1, 0]))] + screen(d, h3)[7:]
    cases = [
        ('as on 13:37: three times ffffffe8', fr.synthetic(**refused, observer=screen(d, h3)), set(), ROWS[2]),
        ('only the stock IRAM address accepted', fr.synthetic(**refused, observer=screen(d, syn(
            [REFUSED, REFUSED, 0]))), set(), ROWS[0]),
        ('page-aligned address accepted', fr.synthetic(**refused, observer=screen(d, syn([REFUSED, 0, 0]))),
         set(), ROWS[1]),
        ('every call accepted', fr.synthetic(**refused, observer=screen(d, syn([0] * 3))), set(), ROWS[3]),
        ('other answers, r1 changed', fr.synthetic(**refused, observer=screen(d, syn(
            [REFUSED, 0xffffffff, REFUSED], r1s=(None, 0, None)))), set(), ROWS[4]),
        ('CPU lines say launch=1', fr.synthetic(observer=screen(d, syn([REFUSED, REFUSED, 0]))), {cons}, None),
        ('not called (secure state, launch=3)', fr.synthetic(launch=(3, 3, 3), gate=(255,) * 3, gicc=g0,
                                                             observer=screen(d, NOT_CALLED)), {order, a1, cons}, None),
        ('the 13:37 screen: one pair only', fr.synthetic(**refused, observer=one_pair), {parse, order, a1, cons}, None),
        ('a second invocation: calls 4, 5, 6', fr.synthetic(**refused, observer=screen(d, syn([REFUSED] * 3,
                                                                                               first=4))),
         {order}, None),
        ('records in the wrong order (2, 1, 3)', fr.synthetic(**refused, observer=screen(d, swapped)),
         {order, a1}, None),
        ('third call not at 40000000', fr.synthetic(**refused, observer=screen(d, h3[:18] + [0x40001000] + h3[19:])),
         {a1}, None),
        ('one wrong digit in a record line', fr.synthetic(**refused, observer=wrong_digit),
         {parse, order, a1, cons}, None),
        ('a record line missing', fr.synthetic(**refused, observer=probe_screen(h3, drop=(3,))),
         {parse, order, a1, cons}, None),
        ('CPU lines scrolled off the top (not visible)',
         fr.synthetic(launch=(), gate=(), gicc=g0, cpus=(), observer=screen(d, h3)), set(), ROWS[2]),
        ('tail line missing', fr.synthetic(**refused, observer=probe_screen(h3, drop=(len(screen(d, h3)) - 1,))),
         {tail}, None),
        ('one wrong digit in the board-facts block', fr.synthetic(**refused, observer=wrong_fact), {facts}, None),
    ]
    out = []
    for label, lines, failing, want_row in cases:
        got = judge(lines)
        need(set(got['failing']) == failing and got['verdict'] == ('INVALID' if failing else 'MEASURED') and
             got['row'] == want_row, f'judge: {label}: failing {got["failing"]} row {got["row"]}, '
                                     f'want {sorted(failing)} {want_row}')
        out.append(dict(case=label, verdict=got['verdict'], failing=got['failing'], row=got['row'],
                        cpu_lines=got['criteria'][cons]))
    need(out[13]['cpu_lines'] is None and judge(cases[4][1])['calls'][1]['r1_as_sent'] is False and
         judge(cases[0][1])['calls'][2]['r1_as_sent'] is True, 'judge: reported values')
    return out


def transcription_checks():
    """Each record parses back; any single wrong digit or a missing record line is rejected."""
    caught = 0
    for record in RECORDS.values():
        lines = screen(FIXTURES['distinct'], record)
        need(parse_record(lines) == record, 'record round trip')
        for r in range(1, 1 + 2 * CALLS):
            for col in [c for m in re.finditer('=([0-9a-f]{8})', lines[r]) for c in range(*m.span(1))]:
                bad = list(lines)
                bad[r] = lines[r][:col] + '%x' % (int(lines[r][col], 16) ^ 1) + lines[r][col + 1:]
                try:
                    parse_record(bad)
                except ValueError:
                    caught += 1
                    continue
                raise SystemExit('FAIL: wrong digit accepted: ' + bad[r])
            try:
                parse_record(lines[:r] + lines[r + 1:])
            except ValueError:
                caught += 1
                continue
            raise SystemExit('FAIL: missing record line accepted')
    return caught


def selftest():
    return dict(judge=judge_cases(), record_transcription_errors_rejected=transcription_checks(),
                field_judge=fr.selftest()['transcription_errors_rejected'])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--judge', metavar='FILE', help='transcribed screen lines, one per line')
    mode.add_argument('--selftest', action='store_true')
    args = ap.parse_args()
    if args.judge:
        print(json.dumps(judge(Path(args.judge).read_text().splitlines()), indent=2))
    else:
        print(json.dumps(selftest(), indent=2))


if __name__ == '__main__':
    main()
