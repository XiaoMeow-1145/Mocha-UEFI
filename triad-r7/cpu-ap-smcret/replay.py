#!/usr/bin/python3 -B
"""Replays and photo judge for the SMC return probe (PLAN.md). Never touches a device.

Observer replay (imported by build.py): runs the linked mocha_show_ap_facts()
of the probe and mocha_board_facts() in Unicorn with the machinery of
../cpu-ap-field/replay.py and ../cpu-board-facts/replay.py (both pinned). The
record mocha_ap_smc[8] holds a fixture; reads of it are traced, a write to it
fails the run. Checks: the title, then exactly the 32 record bytes, then the
two record lines, the "reading" line and a display flush, all before the 21
register loads and 6 CPU reads of December 12; the screen text, both sums and
the stop in the single WFI loop as designed. The three reader patches of
../cpu-board-facts must each be caught.

Publisher replay (imported by build.py): ../cpu-ap-board/replay.py's Session,
subclassed so that the monitor model can also change r1 and r2 and the CPSR
at the call is kept. The ten scenarios of ../cpu-ap-board/receipt.json must
give the same result on the probe link; three more vary what the call
returns. For every scenario the record in memory must equal what the model
returned, and the photo judge on that install's lines plus the observer's
screen must say MEASURED exactly when the launch made one call.

--judge FILE  a transcription of the photo, one screen line per file line ->
              the PLAN.md §3 verdict (MEASURED or INVALID) and the values.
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

_spec = importlib.util.spec_from_file_location('mocha_ap_field_replay_for_smcret', TRIAD / 'cpu-ap-field/replay.py')
fr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fr)
bf, uc, arm, need = fr.bf, fr.uc, fr.arm, fr.need

OBSERVER, RECORD, WORDS = fr.OBSERVER, 'mocha_ap_smc', 8
FN = 0x82000001
NOT_CALLED = [0] + [0xffffffff] * 7                 # the record's initial value (staged ap-board.c)
HEAD = ['Mocha R7 | SMC return probe, then board facts (read only)']
READING = ['reading 21 registers and 6 CPU values', 'begin schema=board-facts/1']
TAIL = 'Mocha R7 | SMC probe done | Windows will not start | hold power to turn off'
REC1 = re.compile(r'smc calls=([0-9a-fA-F]{8}) fn=([0-9a-fA-F]{8}) a1=([0-9a-fA-F]{8}) a2=([0-9a-fA-F]{8}) '
                  r'cpsr=([0-9a-fA-F]{8})')
REC2 = re.compile(r'smc out r0=([0-9a-fA-F]{8}) r1=([0-9a-fA-F]{8}) r2=([0-9a-fA-F]{8}) sum=([0-9a-fA-F]{8})')
FIXTURES = fr.FIXTURES                               # board-facts values: synthetic, NOT predictions
# Records: synthetic, NOT predictions.
A1 = 0xdc8bb800
RECORDS = dict(refused=[1, FN, A1, 0, 0x600000d3, 0xffffffff, A1, 0],
               accepted=[1, FN, A1, 0, 0x600000d3, 0, A1, 0],
               not_called=NOT_CALLED,
               distinct=[0xb0000000 | i << 16 | i * 0x111 for i in range(WORDS)])


def record_lines(record):
    return ['smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x' % tuple(record[:5]),
            'smc out r0=%08x r1=%08x r2=%08x sum=%08x' % (*record[5:], bf.checksum(record))]


def screen(values, record):
    """The probe observer's screen lines: title, record, then the December 12 block and this image's tail."""
    return HEAD + record_lines(record) + READING + bf.screen(values)[len(bf.HEAD):-1] + [TAIL]


def parse_record(text):
    lines = [line.strip() for line in text]
    a = [m for line in lines if (m := REC1.fullmatch(line))]
    b = [m for line in lines if (m := REC2.fullmatch(line))]
    need(len(a) == 1 and len(b) == 1, f'record lines: {len(a)} call line(s), {len(b)} out line(s)')
    record = [int(x, 16) for x in a[0].groups()] + [int(x, 16) for x in b[0].groups()[:3]]
    need(int(b[0][4], 16) == bf.checksum(record), 'record sum does not match the record')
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
            self.m.emu_start(self.p.sym(OBSERVER), bf.SENTINEL, count=8000)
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
    need(ev[i:i + 4] == [('printf',), ('printf',), ('puts',), ('video_sync_all',)],
         f'{label}: record and reading lines not printed and flushed before the reads: {ev[i:i + 4]}')
    body = ev[i + 4:i + 31]
    need(len(body) == 27 and all(e[0] in ('read', 'cp15', 'cpsr') for e in body)
         and all(e[0] not in ('read', 'cp15', 'cpsr', 'rec') for e in ev[i + 31:]), f'{label}: reads not contiguous')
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
            check(Run(p, FIXTURES['distinct'], RECORDS['refused'], (off, word)).go(), FIXTURES['distinct'],
                  RECORDS['refused'], label)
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
def probe_session(R, registry):
    """R.Session (../cpu-ap-board/replay.py) whose monitor model may also set r1/r2 and keeps the CPSR."""
    class ProbeSession(R.Session):
        def __init__(self, L, fx):
            self.cpsr_at_smc = []
            super().__init__(L, fx)
            registry.append(self)

        def smc(self, m, pc, size, user):
            fn = m.reg_read(arm.UC_ARM_REG_R0)
            self.cpsr_at_smc.append(m.reg_read(arm.UC_ARM_REG_CPSR))
            super().smc(m, pc, size, user)
            if fn == FN:
                for key, reg in (('smc_r1', arm.UC_ARM_REG_R1), ('smc_r2', arm.UC_ARM_REG_R2)):
                    if key in self.fx:
                        m.reg_write(reg, self.fx[key])
    return ProbeSession


def extra_scenarios(R):
    refused = dict(R.FOUR, pmc_writes=[], sgir=[], launch=['SMC_REFUSED'] * 3, gate=['-'] * 3, cpus=[0], aps={})
    return [
        dict(name='monitor returns the function number, r1 and r2 as sent', fx=dict(smc_ret=FN),
             steps=[('early', R.SET), ('install', refused), ('remove', ['tables#1'])], kept='parking#1'),
        dict(name='monitor returns 0xffffffea and clears r1', fx=dict(smc_ret=0xffffffea, smc_r1=0),
             steps=[('early', R.SET), ('install', refused), ('remove', ['tables#1'])], kept='parking#1'),
        dict(name='monitor accepts and changes r1 and r2', fx=dict(smc_r1=0, smc_r2=0x5a5a5a5a),
             steps=[('early', R.SET), ('install', R.FOUR), ('remove', ['tables#1'])], kept='parking#1'),
    ]


def expected_record(case, s):
    smcs = [x for st in case['steps'] if st['step'] == 'install' for x in st['smc']]
    if not smcs:
        return NOT_CALLED
    need(len(s.cpsr_at_smc) == len(smcs), 'CPSR not kept for every call')
    fn, a1, a2 = (int(x, 16) for x in smcs[-1])
    ret = s.fx.get('smc_ret', 0) if fn == FN else 0xffffffff
    return [len(smcs), fn, a1, a2, s.cpsr_at_smc[-1], ret, s.fx.get('smc_r1', a1), s.fx.get('smc_r2', a2)]


def record_case(case, s, p):
    """The record in memory equals the model; the judge on the first install's lines and the screen agrees."""
    label = case['scenario']
    got = [s.vm.get(p.sym(RECORD) + 4 * i) for i in range(WORDS)]
    want = expected_record(case, s)
    need(got == want, f'{label}: record {["%08x" % v for v in got]}, want {["%08x" % v for v in want]}')
    install = next(st for st in case['steps'] if st['step'] == 'install')
    lines = check(Run(p, FIXTURES['distinct'], got).go(), FIXTURES['distinct'], got, label)
    verdict = judge(install['log'] + lines)
    measured = got[0] == 1
    need(verdict['verdict'] == ('MEASURED' if measured else 'INVALID'),
         f'{label}: judge says {verdict["verdict"]}, failing {verdict["failing"]}')
    gate = None
    if measured and got[5] == 0:
        gate = verdict['gate_judge']['verdict']
        need(gate == ('PASS' if install['launch'] == ['POWERED'] * 3 and install['gate'] == ['OK'] * 3 else 'FAIL'),
             f'{label}: gate judge {gate}')
    return dict(scenario=label, record=['%08x' % v for v in got], verdict=verdict['verdict'],
                failing=verdict['failing'], consistency=verdict['criteria'][CRIT[3]], gate_judge=gate,
                r1_as_sent=verdict['r1_as_sent'], r2_as_sent=verdict['r2_as_sent'])


def publisher_replay(R, linked, p, receipt_cases):
    """R.SCENARIOS (must equal ../cpu-ap-board/receipt.json) and extra_scenarios(), each with its record."""
    registry = []
    saved, R.Session = R.Session, probe_session(R, registry)
    try:
        base = [(linked.case(sc), registry[-1]) for sc in R.SCENARIOS]
        extra = [(linked.case(sc), registry[-1]) for sc in extra_scenarios(R)]
    finally:
        R.Session = saved
    cases = json.loads(json.dumps([c for c, _ in base]))
    need(cases == receipt_cases, 'the publisher replay on the probe link differs from ../cpu-ap-board/receipt.json')
    return dict(base_scenarios=len(base), equal_to_cpu_ap_board_receipt=True,
                extra=[dict(scenario=c['scenario'],
                            install=next({k: st[k] for k in R.COMPARED} for st in c['steps'] if st['step'] == 'install'))
                       for c, _ in extra],
                records=[record_case(c, s, p) for c, s in base + extra])


# ---- photo judge (PLAN.md §3) ---------------------------------------------------------------------
CRIT = ('smc record lines parse and their sum matches',
        'one call: calls=1, fn=82000001, a2=0',
        'a1 is the GICC0 mailbox + 0x800',
        'r0 nonzero exactly when CPU1-3 show launch=4 gate=255 (None: no CPU line visible)',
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
    if record is None:
        consistent = False
    elif not cpus:
        consistent = None
    elif record[5]:
        consistent = [c['cpu'] for c in cpus] == [1, 2, 3] and all(c['launch'] == 4 and c['gate'] == 255
                                                                  for c in cpus)
    else:
        consistent = all(c['launch'] != 4 for c in cpus)
    criteria = dict(zip(CRIT, (
        record is not None,
        record is not None and record[0] == 1 and record[1] == FN and record[3] == 0,
        record is not None and len(gicc0) == 1 and record[2] == int(gicc0[0]['mailbox'], 16) + 0x800,
        consistent,
        base['facts'] is not None,
        TAIL in lines)))
    failing = [k for k, ok in criteria.items() if ok is False]
    names = ('calls', 'fn', 'a1', 'a2', 'cpsr', 'r0', 'r1', 'r2')
    cpsr = None if record is None else dict(
        value='%08x' % record[4], mode=MODES.get(record[4] & 0x1f, 'unknown 0x%02x' % (record[4] & 0x1f)),
        irq_masked=bool(record[4] & 0x80), fiq_masked=bool(record[4] & 0x40), abort_masked=bool(record[4] & 0x100))
    gate = None
    if record is not None and record[5] == 0:
        gate = dict(verdict=base['verdict'], failing=sorted(k for k, ok in base['criteria'].items() if not ok))
    return dict(
        verdict='INVALID' if failing else 'MEASURED', criteria=criteria, failing=failing,
        record=None if record is None else {n: '%08x' % v for n, v in zip(names, record)}, record_error=record_error,
        r0_is_zero=None if record is None else record[5] == 0,
        r1_as_sent=None if record is None else record[6] == record[2],
        r2_as_sent=None if record is None else record[7] == record[3],
        cpsr_at_call=cpsr, cpus=cpus, gicc=base['gicc'], gate_judge=gate,
        cpu0_only_reasons=base['cpu0_only_reasons'], board_init_f=base['board_init_f'],
        facts=base['facts'], facts_error=base['facts_error'])


SYN_A1 = 0xdc83b800                          # fr.synthetic() puts the GICC0 mailbox at 0xdc83b000


def rec(r0, r1=SYN_A1, r2=0, calls=1, a1=SYN_A1, cpsr=0x600000d3):
    return [calls, FN, a1, 0, cpsr, r0, r1, r2]


def probe_screen(lines_before, record, values=None, drop=()):
    out = screen(values or FIXTURES['distinct'], record)
    return lines_before + [x for i, x in enumerate(out) if i not in drop]


def judge_cases():
    """Each synthetic photo must get exactly the expected failing criteria."""
    parse, one, a1, cons, facts, tail = CRIT
    g0 = [(0, 1, 0)]
    refused = dict(launch=(4, 4, 4), gate=(255,) * 3, gicc=g0)
    wrong_digit = screen(FIXTURES['distinct'], rec(0xffffffff))
    wrong_digit[2] = wrong_digit[2][:14] + '%x' % (int(wrong_digit[2][14], 16) ^ 1) + wrong_digit[2][15:]
    wrong_fact = screen(FIXTURES['distinct'], rec(0xffffffff))
    wrong_fact[7] = wrong_fact[7][:-1] + '%x' % (int(wrong_fact[7][-1], 16) ^ 1)
    tail_at = len(screen(FIXTURES['distinct'], rec(0))) - 1
    cases = [
        ('refused, r1 and r2 as sent', fr.synthetic(**refused, observer=screen(FIXTURES['distinct'],
                                                                                rec(0xffffffff))), set()),
        ('refused with the function number in r0', fr.synthetic(**refused, observer=screen(FIXTURES['distinct'],
                                                                                            rec(FN))), set()),
        ('refused, r1 cleared', fr.synthetic(**refused, observer=screen(FIXTURES['distinct'],
                                                                         rec(0xffffffea, r1=0))), set()),
        ('accepted, all three pass the gate', fr.synthetic(observer=screen(FIXTURES['distinct'], rec(0))), set()),
        ('accepted, CPU3 no RDY1', fr.synthetic(gate=(0, 0, 6), gicc=fr.GOOD['gicc'][:3],
                                                observer=screen(FIXTURES['distinct'], rec(0))), set()),
        ('accepted, but the CPU lines say launch=4', fr.synthetic(**refused, observer=screen(FIXTURES['distinct'],
                                                                                              rec(0))), {cons}),
        ('refused, but the CPU lines say launch=1', fr.synthetic(observer=screen(FIXTURES['distinct'],
                                                                                 rec(0xffffffff))), {cons}),
        ('not called (secure state, launch=3)', fr.synthetic(launch=(3, 3, 3), gate=(255,) * 3, gicc=g0,
                                                             observer=screen(FIXTURES['distinct'], NOT_CALLED)),
         {one, a1, cons}),
        ('two calls', fr.synthetic(**refused, observer=screen(FIXTURES['distinct'], rec(0xffffffff, calls=2))),
         {one}),
        ('a1 is not the GICC0 mailbox + 0x800',
         fr.synthetic(**refused, observer=screen(FIXTURES['distinct'],
                                                 rec(0xffffffff, r1=SYN_A1 + 0x1000, a1=SYN_A1 + 0x1000))), {a1}),
        ('one wrong digit in the record', fr.synthetic(**refused, observer=wrong_digit), {parse, one, a1, cons}),
        ('record lines missing', fr.synthetic(**refused, observer=probe_screen([], rec(0xffffffff), drop=(1, 2))),
         {parse, one, a1, cons}),
        ('CPU lines scrolled off the top (consistency not visible)',
         fr.synthetic(launch=(), gate=(), gicc=g0, cpus=(), observer=screen(FIXTURES['distinct'],
                                                                            rec(0xffffffff))), set()),
        ('tail line missing', fr.synthetic(observer=probe_screen([], rec(0), drop=(tail_at,))), {tail}),
        ('one wrong digit in the board-facts block', fr.synthetic(**refused, observer=wrong_fact), {facts}),
    ]
    out = []
    for label, lines, failing in cases:
        got = judge(lines)
        need(set(got['failing']) == failing and got['verdict'] == ('INVALID' if failing else 'MEASURED'),
             f'judge: {label}: failing {got["failing"]}, want {sorted(failing)}')
        out.append(dict(case=label, verdict=got['verdict'], failing=got['failing'],
                        consistency=got['criteria'][cons], r1_as_sent=got['r1_as_sent'],
                        gate=None if got['gate_judge'] is None else got['gate_judge']['verdict']))
    need([c['gate'] for c in out[3:5]] == ['PASS', 'FAIL'] and out[2]['r1_as_sent'] is False and
         out[1]['r1_as_sent'] is True and out[12]['consistency'] is None, 'judge: reported values')
    return out


def transcription_checks():
    """Each record parses back; any single wrong digit or a missing record line is rejected."""
    caught = 0
    for record in RECORDS.values():
        lines = screen(FIXTURES['distinct'], record)
        need(parse_record(lines) == record, 'record round trip')
        for row in (1, 2):
            for col in [c for m in re.finditer('=([0-9a-f]{8})', lines[row]) for c in range(*m.span(1))]:
                bad = list(lines)
                bad[row] = lines[row][:col] + '%x' % (int(lines[row][col], 16) ^ 1) + lines[row][col + 1:]
                try:
                    parse_record(bad)
                except ValueError:
                    caught += 1
                    continue
                raise SystemExit('FAIL: wrong digit accepted: ' + bad[row])
            try:
                parse_record(lines[:row] + lines[row + 1:])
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
