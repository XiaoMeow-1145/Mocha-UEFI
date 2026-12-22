#!/usr/bin/python3 -B
"""Replays and photo judge for the CPU1-3 CNTFRQ witness test (../cpu-ap-win4/PLAN.md, stage 2.5). Never
touches a device.

Derived from ../cpu-ap-psci03g/replay.py (copied, then edited; README.md lists every change). The image differs
from ../cpu-ap-psci03g (which ran on the board on 2026-12-20 20:07, PASS for CPU1-3) in this: the resident and
the witness gate are the v2 of ../cpu-ap-cntfrq (each AP records the CNTFRQ it reads at +0xf38; the gate
publishes it only if that equals the boot CPU's own nonzero CNTFRQ, result BAD_TIMER = 9 otherwise), the glue
has one new read-only function mab_cntfrq(), the publisher prints one more line (WINPROBE CNTFRQ ...), and the
observer's title and tail name the test. CPU1, CPU2 and CPU3 are configured and ../cpu-ap-launch powers them
in that order (PWRGATE_TOGGLE 0x109, 0x10a, 0x10b, once each), as in ../cpu-ap-psci03g.
mab_smc() is unchanged: one call (r0 = 0x84000003, r1 = 0, r2 = 0x40000000, r3-r7 = 0); no core is powered
unless the trampoline is intact before and after the call and the call returned r0 = 0.

Trampoline unit check: the 256 bytes mab_smc() writes to IRAM 0x40000000
(TRAMP, the entry literal, zeros) run alone in Unicorn as a Cortex-A15 with
the MMU off, for MPIDR Aff0 0..3 and two entry states: it must read only its
two literal words, write only its own 16-byte slot (MPIDR, CPSR, SCTLR, then
the mark), leave every CPSR bit as it found it and branch to the entry literal
after 14 instructions.

Observer replay (imported by build.py): runs the linked mocha_show_ap_facts()
and mocha_board_facts() with the machinery of ../cpu-ap-field/replay.py and
../cpu-board-facts/replay.py (both pinned). The record mocha_ap_iram[16] and
the IRAM slots of CPU1-3 (0x40000090..0x400000bf) hold fixtures; reads of both
are traced, a write to either fails the run. Checks: the title, then exactly
the 64 record bytes and the 12 slot words (in order), then seven record lines,
the "reading" line and a display flush, all before the 21 register loads and
6 CPU reads of December 12; the screen text, the three sums, the 27-value sum
and the stop in the single WFI loop. The three reader patches of
../cpu-board-facts must each be caught.

Publisher replay (imported by build.py): ../cpu-ap-board/replay.py's Session,
subclassed so that
  - IRAM 0x40000000 is modelled (4 KiB; the first 256 bytes from the scenario
    or a default pattern); CPU0 may access only 0x40000000..0x400000ff, with
    aligned words, from mab_smc;
  - the call model records r0-r7, the CPSR and IRAM at the call (r0-r7 must
    be 0x84000003, 0, 0x40000000, 0, 0, 0, 0, 0) and answers as the scenario
    says (r0 default 0; r1 and r2 as sent unless the scenario changes them);
    whether the address in r2 is taken is a separate scenario setting
    ("takes", default: r0 == 0);
  - a core powered by the PMC model starts at that address as a Cortex-A15
    with the MMU off in the scenario's entry state (../cpu-ap-launch's AP
    model, with IRAM mapped): the trampoline may write only its own slot; it
    then runs the real ap-entry.S and the v2 resident code; its CNTFRQ read
    is answered from the scenario (default: a synthetic 12 MHz, NOT a board
    value) and its one extra store, the receipt word at +0xf38, is allowed;
  - the one MRC of mab_cntfrq() on CPU0 is answered from the scenario (same
    default); the CNTFRQ line of each install must equal what the design
    gives for the scenario.
The ten scenarios of ../cpu-ap-board run with the expectation of this image
(one call; CPU1-3 powered in that order, only if r0 = 0)
and twenty-three more scenarios vary the answer, IRAM, the cores' behaviour and the CNTFRQ values. For every scenario: the IRAM accesses as designed, the record equal
to the model, and the photo judge on that install's lines plus the observer's
screen (with the PMC status the model ends with) gives the verdict and the
PLAN.md §5 row written down for the scenario.

--judge FILE  a transcription of the photo, one screen line per file line ->
              PASS or FAIL, the failing PLAN.md §4 items, the §5 row, values.
--selftest    the trampoline unit check, the judge and transcription checks.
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

_spec = importlib.util.spec_from_file_location('mocha_ap_field_replay_for_cntfrq3', TRIAD / 'cpu-ap-field/replay.py')
fr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fr)
bf, uc, arm, need = fr.bf, fr.uc, fr.arm, fr.need

OBSERVER, RECORD, WORDS = fr.OBSERVER, 'mocha_ap_iram', 16
FN, IRAM, IRAM_WORDS = 0x84000003, 0x40000000, 64     # CPU_ON id of the board's device tree (../cpu-psci-field-1)
TARGET = 0                            # r1 as the Android kernel sends it (../cpu-android-smp §2)
OLD_FN = 0x82000001                   # the registration call of ../cpu-ap-iram1; must never appear here
MARK = 0x314d5254                     # "TRM1"
# The trampoline (build.py TRAMP_S, assembled there and compared with these words and with the linked constant).
TRAMP = [0xe10f1000,                  # mrs   r1, cpsr
         0xee112f10,                  # mrc   p15, 0, r2, c1, c0, 0   SCTLR
         0xee103fb0,                  # mrc   p15, 0, r3, c0, c0, 5   MPIDR
         0xe2030003,                  # and   r0, r3, #3
         0xe28fc068,                  # adr   ip, slots (+0x80)
         0xe08cc200,                  # add   ip, ip, r0, lsl #4
         0xe58c3004,                  # str   r3, [ip, #4]
         0xe58c1008,                  # str   r1, [ip, #8]
         0xe58c200c,                  # str   r2, [ip, #12]
         0xe59f000c,                  # ldr   r0, mark
         0xe58c0000,                  # str   r0, [ip]
         0xf57ff04f,                  # dsb   sy
         0xe59f0004,                  # ldr   r0, entry
         0xe12fff10,                  # bx    r0
         MARK]
CODE = 14                             # instructions; word 14 is the mark, word 15 the entry literal
ENTRY_WORD, SLOTS = 15, 0x80
SHOWN = SLOTS + 16                    # the observer shows the slots of CPU1-3: 0x90..0xbf
REFUSED = 0xffffffe8                  # r0 read on 2026-12-13 13:37 and 14:33 (../2026-12-13-ap-smcarg-probe-1-field.json)
EMPTY = [0] + [0xffffffff] * 7
NOT_CALLED = EMPTY * 2                # the record's initial value (staged ap-board.c)
STEPS = 4
HEAD = ['Mocha R7 | CPU1-3 with CNTFRQ witness, then board facts (read only)']
READING = ['reading 21 registers and 6 CPU values', 'begin schema=board-facts/1']
TAIL = 'Mocha R7 | CNTFRQ test done | Windows will not start | hold power to turn off'
HEX = '([0-9a-fA-F]{8})'
IR1 = re.compile(r'iram steps=%s before=%s w0=%s w1=%s' % ((HEX,) * 4))
IR2 = re.compile(r'iram bad=%s tramp=%s later=%s entry=%s sum=%s' % ((HEX,) * 5))
REC1 = re.compile(r'smc calls=%s fn=%s a1=%s a2=%s cpsr=%s' % ((HEX,) * 5))
REC2 = re.compile(r'smc out r0=%s r1=%s r2=%s sum=%s' % ((HEX,) * 4))
SLOT = [re.compile(r'entry%d mark=%s mpidr=%s cpsr=%s sctlr=%s' % ((n,) + (HEX,) * 4) + (r' sum=%s' % HEX
                                                                                       if n == 3 else ''))
        for n in (1, 2, 3)]
LINES = 7
CNTFRQ = 0x00b71b00                   # synthetic 12 MHz, as ../cpu-ap-cntfrq's fixture; NOT a board value
CNTFRQ_OTHER = 0x0124f800             # synthetic 19.2 MHz; NOT a board value
CNTFRQ_KEY = (0, 14, 0, 0)            # opc1, CRn, CRm, opc2
TIMER_WORD = 0xf38                    # v2 receipt word 6 (../cpu-ap-cntfrq)
TIMER_LINE = re.compile(r'WINPROBE CNTFRQ cpu0=%s cpu1=%s cpu2=%s cpu3=%s' % ((HEX,) * 4))
BAD_TIMER = 9                         # MWG_BAD_TIMER of the v2 gate
FIXTURES = fr.FIXTURES                # board-facts values: synthetic, NOT predictions
IRAM_DEFAULT = [(0x9e3779b9 * (i + 1)) & 0xffffffff for i in range(IRAM_WORDS)]   # synthetic, NOT a prediction
ENTRY_TEST = 0xdc83b800               # page + 0x800 as in fr.synthetic()'s GICC0 mailbox; synthetic


def design(entry):
    """The 64 words mab_smc() writes: the trampoline, the entry literal, zeros (slots included)."""
    return TRAMP + [entry] + [0] * (IRAM_WORDS - len(TRAMP) - 1)


def io_block(orig, entry=ENTRY_TEST, readback=None, later=0, steps=STEPS):
    got = design(entry) if readback is None else readback
    bad = sum(a != b for a, b in zip(got, design(entry)))
    return [steps, bf.checksum(orig), orig[0], orig[1], bad, bf.checksum(got), later, entry]


def records(r0, cpsr=0x600000d3, orig=IRAM_DEFAULT, entry=ENTRY_TEST, r1=TARGET, r2=IRAM, calls=1, **io):
    return io_block(orig, entry, **io) + [calls, FN, TARGET, IRAM, cpsr, r0, r1, r2]


def slots(*cores):
    """Words 0x90..0xbf: CPU1-3, each [mark, MPIDR, CPSR, SCTLR] or zeros."""
    out = []
    for n in (1, 2, 3):
        st = dict(cores).get(n)
        out += [0] * 4 if st is None else [MARK, 0x80000000 | n, *st]
    return out


# Records and slots: synthetic, NOT predictions.
PASS_RECORD = records(0)
RECORDS = dict(pass_=PASS_RECORD, refused=records(REFUSED),
               no_call=io_block(IRAM_DEFAULT, readback=IRAM_DEFAULT, later=0xffffffff, steps=2) + EMPTY,
               not_called=NOT_CALLED, distinct=[0xb0000000 | i << 16 | i * 0x111 for i in range(WORDS)])
GOOD_STATE = (0x200001d3, 0x00c50078)     # CPU1's slot on 2026-12-20 19:06; used here as a fixture only
SLOTSETS = dict(all3=slots(*[(n, GOOD_STATE) for n in (1, 2, 3)]), cpu1=slots((1, GOOD_STATE)), empty=slots(),
                distinct=[0xc0000000 | i << 16 | i * 0x111 for i in range(12)])


def record_lines(record, shown):
    io, c = record[:8], record[8:16]
    return ['iram steps=%08x before=%08x w0=%08x w1=%08x' % tuple(io[:4]),
            'iram bad=%08x tramp=%08x later=%08x entry=%08x sum=%08x' % (*io[4:], bf.checksum(io)),
            'smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x' % tuple(c[:5]),
            'smc out r0=%08x r1=%08x r2=%08x sum=%08x' % (*c[5:], bf.checksum(c)),
            'entry1 mark=%08x mpidr=%08x cpsr=%08x sctlr=%08x' % tuple(shown[0:4]),
            'entry2 mark=%08x mpidr=%08x cpsr=%08x sctlr=%08x' % tuple(shown[4:8]),
            'entry3 mark=%08x mpidr=%08x cpsr=%08x sctlr=%08x sum=%08x' % (*shown[8:12], bf.checksum(shown))]


def screen(values, record, shown):
    """The observer's screen lines: title, the record and slots, then the December 12 block and this tail."""
    return HEAD + record_lines(record, shown) + READING + bf.screen(values)[len(bf.HEAD):-1] + [TAIL]


def parse_record(text):
    """The seven record lines, adjacent and in order, every sum matching its values -> (record, slot words)."""
    lines = [line.strip() for line in text]
    rxs = [IR1, IR2, REC1, REC2, *SLOT]
    found = [[(i, m) for i, line in enumerate(lines) if (m := rx.fullmatch(line))] for rx in rxs]
    need(all(len(f) == 1 for f in found), f'record lines found {[len(f) for f in found]} times, want once each')
    at = [f[0][0] for f in found]
    need(at == list(range(at[0], at[0] + LINES)), 'record lines are not adjacent and in order')
    g = [[int(v, 16) for v in f[0][1].groups()] for f in found]
    io, call = g[0] + g[1][:4], g[2] + g[3][:3]
    shown = g[4] + g[5] + g[6][:4]
    need(g[1][4] == bf.checksum(io), 'iram lines: sum does not match their values')
    need(g[3][3] == bf.checksum(call), 'call lines: sum does not match their values')
    need(g[6][4] == bf.checksum(shown), 'entry lines: sum does not match their values')
    return io + call, shown


# ---- trampoline unit check -------------------------------------------------------------------------
def tramp_unit(image=None):
    """The 256 bytes alone, MMU off, for MPIDR Aff0 0..3 and two entry states."""
    image = design(ENTRY_TEST) if image is None else image
    out = []
    for mpidr, (cpsr, sctlr) in itertools.product((0x80000000, 0x80000001, 0x80000002, 0x80000003, 0x80000101),
                                                  ((0x1d3, 0x00c50078), (0x193, 0x00c5007d))):
        m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        m.mem_map(IRAM, 0x1000)
        m.mem_write(IRAM, struct.pack('<%dI' % IRAM_WORDS, *image))
        m.mem_map(ENTRY_TEST & ~0xfff, 0x1000)                    # the branch target, so the hook sees it
        cp = {(0, 1, 0, 0): sctlr, (0, 0, 0, 5): mpidr}
        seen = dict(n=0, end=None, fault=None, reads=[], writes=[])

        def code(m, pc, size, _):
            if pc == ENTRY_TEST:
                seen['end'] = pc
                m.emu_stop()
                return
            if not IRAM <= pc < IRAM + 4 * CODE:
                seen['fault'] = 'pc 0x%08x' % pc
                m.emu_stop()
                return
            seen['n'] += 1
            op = struct.unpack('<I', m.mem_read(pc, 4))[0]
            if op & 0x0f000f10 == 0x0e000f10:
                key = (op >> 21 & 7, op >> 16 & 15, op & 15, op >> 5 & 7)
                if not op & 0x00100000 or key not in cp or op >> 28 != 0xe:
                    seen['fault'] = 'CP15 0x%08x' % op
                    m.emu_stop()
                    return
                m.reg_write(getattr(arm, 'UC_ARM_REG_R%d' % (op >> 12 & 15)), cp[key])
                m.reg_write(arm.UC_ARM_REG_PC, pc + 4)

        def access(m, kind, address, size, value, _):            # data accesses (fetches are not hooked)
            if kind == uc.UC_MEM_WRITE:
                seen['writes'].append((address - IRAM, size, value))
            else:
                seen['reads'].append((address - IRAM, size))
        m.hook_add(uc.UC_HOOK_CODE, code)
        m.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, access, begin=IRAM, end=IRAM + 0xfff)
        for i in range(13):
            m.reg_write(getattr(arm, f'UC_ARM_REG_R{i}'), (0x9e3779b1 * (i + 7)) & 0xffffffff)
        m.reg_write(arm.UC_ARM_REG_CPSR, cpsr)
        before = m.reg_read(arm.UC_ARM_REG_CPSR)
        try:
            m.emu_start(IRAM, 0, count=64)
        except uc.UcError as exc:
            seen['fault'] = str(exc)
        slot = SLOTS + 16 * (mpidr & 3)
        data = seen['reads']
        label = 'mpidr %08x cpsr %03x' % (mpidr, cpsr)
        need(seen['fault'] is None and seen['end'] == ENTRY_TEST and seen['n'] == CODE,
             f'trampoline {label}: {seen["fault"]}, end {seen["end"]}, {seen["n"]} instructions')
        need(seen['writes'] == [(slot + 4, 4, mpidr), (slot + 8, 4, before), (slot + 12, 4, sctlr), (slot, 4, MARK)],
             f'trampoline {label}: writes {seen["writes"]}')
        need(sorted(set(data)) == [(4 * CODE, 4), (4 * ENTRY_WORD, 4)], f'trampoline {label}: data reads {data}')
        need(m.reg_read(arm.UC_ARM_REG_CPSR) == before and m.reg_read(arm.UC_ARM_REG_R0) == ENTRY_TEST,
             f'trampoline {label}: CPSR or r0 at the branch')
        out.append(dict(mpidr='%08x' % mpidr, cpsr='%08x' % before, slot='0x%x' % slot, instructions=seen['n'],
                        branch_to='%08x' % ENTRY_TEST))
    return out


# ---- observer replay -------------------------------------------------------------------------------
class Run(fr.Run):
    """fr.Run with the record and the IRAM slots in memory: reads traced, writes fail; printf up to seven args."""

    def __init__(self, p, values, record, shown, patch=None):
        super().__init__(p, values, patch)
        self.rec = p.sym(RECORD)
        need(p.base <= self.rec and self.rec + 4 * WORDS <= p.lo, 'record not below the RAM disk')
        self.m.mem_write(self.rec, struct.pack('<%dI' % WORDS, *record))
        self.m.hook_add(uc.UC_HOOK_MEM_READ, self.rec_read, begin=self.rec, end=self.rec + 4 * WORDS - 1)
        self.m.hook_add(uc.UC_HOOK_MEM_WRITE, self.rec_write, begin=self.rec, end=self.rec + 4 * WORDS - 1)
        iram = [0x5a5a5a5a] * 1024
        iram[SHOWN // 4:SHOWN // 4 + 12] = shown
        self.m.mem_map(IRAM, 0x1000, uc.UC_PROT_READ)
        self.m.mem_write(IRAM, struct.pack('<1024I', *iram))
        self.m.hook_add(uc.UC_HOOK_MEM_READ, self.iram_read, begin=IRAM, end=IRAM + 0xfff)
        self.m.hook_add(uc.UC_HOOK_MEM_WRITE, self.iram_write, begin=IRAM, end=IRAM + 0xfff)

    def rec_read(self, m, access, address, size, value, _):
        self.events.append(('rec', address - self.rec, size))

    def rec_write(self, m, access, address, size, value, _):
        self.faults.append(f'record written at +0x{address - self.rec:x}')
        m.emu_stop()

    def iram_read(self, m, access, address, size, value, _):
        self.events.append(('iram', address - IRAM, size))

    def iram_write(self, m, access, address, size, value, _):
        self.faults.append(f'IRAM written at +0x{address - IRAM:x}')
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


def check(run, values, record, shown, label):
    need(not run.faults, f'{label}: {run.faults}')
    need(run.reads == [(a, 4) for _, a in bf.MMIO], f'{label}: read sequence {run.reads}')
    need(run.cp == ['CPSR'] + [n for n, _ in bf.CP15], f'{label}: CP15 sequence {run.cp}')
    got = list(struct.unpack('<27I', bytes(run.m.mem_read(run.out, 4 * 27))))
    need(got == values, f'{label}: out[] differs')
    ev = run.events
    need(ev[:1] == [('puts',)], f'{label}: first event {ev[:1]}')
    i = 1
    while i < len(ev) and ev[i][0] in ('rec', 'iram'):
        i += 1
    covered = sorted(b for kind, off, size in ev[1:i] if kind == 'rec' for b in range(off, off + size))
    need(covered == list(range(4 * WORDS)), f'{label}: record bytes read {covered}')
    slot_reads = [(off, size) for kind, off, size in ev[1:i] if kind == 'iram']
    need(slot_reads == [(SHOWN + 4 * j, 4) for j in range(12)], f'{label}: IRAM reads {slot_reads}')
    need(not any(e[0] in ('rec', 'iram') for e in ev[i:]), f'{label}: record or IRAM read after the first line')
    need(ev[i:i + LINES + 2] == [('printf',)] * LINES + [('puts',), ('video_sync_all',)],
         f'{label}: record and reading lines not printed and flushed before the reads: {ev[i:i + LINES + 2]}')
    i += LINES + 2
    body = ev[i:i + 27]
    need(len(body) == 27 and all(e[0] in ('read', 'cp15', 'cpsr') for e in body)
         and all(e[0] not in ('read', 'cp15', 'cpsr') for e in ev[i + 27:]), f'{label}: reads not contiguous')
    need(ev[-2:] == [('video_sync_all',), ('halt',)] and not any(e[0] == 'udelay' for e in ev),
         f'{label}: tail {ev[-3:]}')
    text = ''.join(run.text).split('\n')
    need(text[-1] == '' and text[:-1] == screen(values, record, shown), f'{label}: screen text differs')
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
            check(Run(p, FIXTURES['distinct'], PASS_RECORD, SLOTSETS['all3'], (off, word)).go(),
                  FIXTURES['distinct'], PASS_RECORD, SLOTSETS['all3'], label)
        except ValueError as exc:
            out.append(dict(patch=label, offset=hex(off), word='0x%08x' % word, caught_by=str(exc)[:200]))
            continue
        raise SystemExit('FAIL: patch not caught: ' + label)
    return out


def replay_all(p):
    cases = []
    for (fl, values), (rl, record), (sl, shown) in itertools.product(FIXTURES.items(), RECORDS.items(),
                                                                     SLOTSETS.items()):
        run = Run(p, values, record, shown).go()
        lines = check(run, values, record, shown, f'{fl}/{rl}/{sl}')
        case = dict(fixture=fl, record=rl, slots=sl, lines=len(lines), events=len(run.events),
                    halt='0x%08x' % run.halt)
        if fl == 'distinct' and sl == 'distinct':
            case['screen'] = lines
        cases.append(case)
    return dict(observer='0x%08x' % p.sym(OBSERVER), reader='0x%08x' % p.sym('mocha_board_facts'),
                record='0x%08x' % p.sym(RECORD), cases=cases, negative_controls=negative_controls(p))


# ---- publisher replay on this image's link ---------------------------------------------------------
def iram_session(R):
    """R.Session (../cpu-ap-board/replay.py) with IRAM, the call model and cores that start at the address."""
    made = {}

    def ap_class(lc):
        """Built on first use: the AP model is ../cpu-ap-launch/check.py's, which the linked replay carries."""
        if id(lc) in made:
            return made[id(lc)]

        class IramAP(lc.AP):
            """../cpu-ap-launch's AP model with IRAM mapped: the trampoline first, then ap-entry.S as before."""

            def __init__(self, world, n, fx, junk, s):
                self.s = s
                super().__init__(world, n, fx, junk)
                self.cp[CNTFRQ_KEY] = fx.get('cntfrq', CNTFRQ)      # what the v2 resident reads
                self.m.mem_map(IRAM, 0x1000)
                self.m.mem_write(IRAM, struct.pack('<1024I', *s.iram))
                self.m.hook_add(uc.UC_HOOK_MEM_WRITE, self.iram_store, begin=IRAM, end=IRAM + 0xfff)

            def code(self, m, pc, size, user):
                if not IRAM <= pc < IRAM + 4 * CODE:
                    return super().code(m, pc, size, user)
                op = struct.unpack('<I', m.mem_read(pc, 4))[0]
                if op & 0x0f000f10 == 0x0e000f10:
                    key = (op >> 21 & 7, op >> 16 & 15, op & 15, op >> 5 & 7)
                    if not op & 0x00100000 or op >> 28 != 0xe or key not in ((0, 1, 0, 0), (0, 0, 0, 5)):
                        self.term = 'trampoline CP15 0x%08x' % op
                        m.emu_stop()
                        return
                    m.reg_write(getattr(arm, 'UC_ARM_REG_R%d' % (op >> 12 & 15)), self.cp[key])
                    m.reg_write(arm.UC_ARM_REG_PC, pc + 4)

            def store(self, m, access, address, size, value, user):
                if size == 4 and address == self.page + TIMER_WORD:     # the v2 resident's one extra word
                    self.writes.append(('mem', address - self.page, value))
                    return
                return super().store(m, access, address, size, value, user)

            def iram_store(self, m, access, address, size, value, _):
                slot = IRAM + SLOTS + 16 * self.n
                self.s.ap_iram.append((self.n, address - IRAM, size, value))
                if size != 4 or not slot <= address < slot + 16:
                    self.term = 'stray IRAM store to 0x%08x' % address
                    m.emu_stop()
                    return
                self.s.iram[(address - IRAM) // 4] = value
        made[id(lc)] = IramAP
        return IramAP

    class IramSession(R.Session):
        def __init__(self, L, fx):
            self.calls, self.iram_events, self.ap_iram = [], [], []
            super().__init__(L, fx)
            self.iram_orig = list(self.fx.get('iram', IRAM_DEFAULT))
            need(len(self.iram_orig) == IRAM_WORDS, 'IRAM fixture size')
            self.iram = self.iram_orig + [0x5a5a5a5a] * (1024 - IRAM_WORDS)
            self.m.mmio_map(IRAM, 0x1000, self.iram_read, None, self.iram_write, None)
            self.m.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.iram_access,
                            begin=IRAM, end=IRAM + 0xfff)
            lo, size = L.one['mab_cntfrq']
            mrc = [a for a in range(lo, lo + size, 4) if self.vm.get(a) & 0xffff0fff == 0xee1e0f10]
            need(len(mrc) == 1, 'one CNTFRQ read (mrc p15, 0, rX, c14, c0, 0) in mab_cntfrq')
            self.timer_reads = 0
            self.m.hook_add(uc.UC_HOOK_CODE, self.cntfrq, begin=mrc[0], end=mrc[0])

        def cntfrq(self, m, pc, size, _):
            self.timer_reads += 1
            m.reg_write(R.REGS[self.vm.get(pc) >> 12 & 15], self.fx.get('cntfrq0', CNTFRQ))
            m.reg_write(arm.UC_ARM_REG_PC, pc + 4)

        def iram_access(self, m, access, address, size, value, _):
            fn = self.function_at(m.reg_read(arm.UC_ARM_REG_PC))
            kind = 'w' if access == uc.UC_MEM_WRITE else 'r'
            off = address - IRAM
            self.iram_events.append((kind, off, value & 0xffffffff if kind == 'w' else None))
            if fn != 'mab_smc' or size != 4 or off % 4 or off >= 4 * IRAM_WORDS:
                self.errors.append(f'IRAM {kind} +0x{off:x}/{size} from {fn}')
                m.emu_stop()

        def iram_read(self, m, off, size, _):
            return self.iram[off // 4]

        def iram_write(self, m, off, size, value, _):
            if not self.fx.get('iram_ro'):
                self.iram[off // 4] = value & 0xffffffff

        def smc(self, m, pc, size, _):
            regs = [m.reg_read(R.REGS[i]) for i in range(8)]
            self.calls.append(dict(regs=regs, cpsr=m.reg_read(arm.UC_ARM_REG_CPSR), iram=list(self.iram[:IRAM_WORDS])))
            self.events.append(('smc', *regs[:3]))
            if regs != [FN, TARGET, IRAM, 0, 0, 0, 0, 0]:
                self.errors.append(f'r0-r7 = {[hex(v) for v in regs]}, not (FN, 0, IRAM, 0, 0, 0, 0, 0)')
                m.emu_stop()
            ret = self.fx.get('smc_ret', 0)
            if self.fx.get('iram_clobber'):                 # IRAM changes while the call runs
                self.iram[self.fx['iram_clobber']] ^= 1
            if self.fx.get('takes', ret == 0):              # the entry address is taken (not read from r0)
                self.world.registered = regs[2]
            out = [v & 0xffffffff for v in self.fx.get('smc_out', regs[1:3])]
            self.calls[-1]['ret'], self.calls[-1]['out'] = ret, out
            m.reg_write(arm.UC_ARM_REG_R0, ret)
            m.reg_write(arm.UC_ARM_REG_R1, out[0])
            m.reg_write(arm.UC_ARM_REG_R2, out[1])
            m.reg_write(arm.UC_ARM_REG_PC, pc + 4)

        def power_on(self, n):
            w = self.world
            start = getattr(w, 'registered', None)
            if start is None:
                self.events.append(('ap', n, 'no address registered'))
                return
            if n in self.fx.get('ap_silent', ()):
                self.events.append(('ap', n, 'powered, does not run'))
                return
            w.entry_pa = w.base + 0x800                    # where mal_launch() copied ap-entry.S
            ap = w.aps[n] = ap_class(self.L.lc)(w, n, self.fx.get('ap', {}).get(n, {}), n, self)
            self.ap_run(n, lambda: ap.run(start))
    return IramSession


ONE = [[hex(FN), hex(TARGET), hex(IRAM)]]
APS = (1, 2, 3)
OK3 = dict(smc=ONE, pmc_writes=['0x109', '0x10a', '0x10b'], sgir=['0x20006', '0x40006', '0x80006'],
           launch=['POWERED'] * 3, gate=['OK'] * 3, cpus=[0, 1, 2, 3], aps=dict(CPU1='wait', CPU2='wait', CPU3='wait'))
NOT_POWERED = dict(smc=ONE, pmc_writes=[], sgir=[], launch=['SMC_REFUSED'] * 3, gate=['-'] * 3, cpus=[0], aps={})
NO_CALL = dict(NOT_POWERED, smc=[])


def without(ns, gate='NO_ARM', state=None, sgi=False):
    """OK3 with the cores in ns powered but not witnessed: no SGI unless sgi, the gate value, the AP's state."""
    return dict(OK3, sgir=[s for n, s in zip(APS, OK3['sgir']) if n not in ns or sgi],
                gate=[gate if n in ns else 'OK' for n in APS], cpus=[0] + [n for n in APS if n not in ns],
                aps={f'CPU{n}': 'wait' if n not in ns else state for n in APS if n not in ns or state})


R_PASS = 'pass: CPU1-3 witnessed; CNTFRQ equal on all four cores and not 0'
R_NOT_REACHED = 'the launch call was not reached (record empty)'
R_NOT_WRITTEN = 'trampoline readback differs: no call, nothing powered'
R_CHANGED = 'IRAM changed during the call: nothing powered'
R_REFUSED = 'r0 != 0: recorded only, nothing powered'
R_PARTIAL = 'partial: some cores witnessed, others not (see core_rows)'
R_MIXED = 'no core witnessed and the cores differ (see core_rows)'
R_HELD = 'ran the trampoline, no ARM: compare the slot with ap-entry.S'
R_NOT_RUN = 'partition on, trampoline not run (slot empty)'
R_PMC = 'PMC step not as expected (launch 5, 6 or 7)'
R_NO_READY = 'ARM seen, no RDY after the SGI (gate 6)'
R_RESIDENT = 'resident state or fields (gate 3, 4 or 5)'
R_TIMER = 'CNTFRQ differs from CPU0, or CPU0 reads 0 (gate 9): not published'
R_STRAY = 'a core that was not powered ran the trampoline: stop this route'
R_OTHER = 'other'
R_WITNESSED = 'witnessed'                 # one core only (core_rows); never the row of a photo
ROWS = (R_PASS, R_NOT_REACHED, R_NOT_WRITTEN, R_CHANGED, R_REFUSED, R_PARTIAL, R_MIXED, R_HELD, R_NOT_RUN, R_PMC,
        R_NO_READY, R_RESIDENT, R_TIMER, R_STRAY, R_OTHER)

# ../cpu-ap-board's scenarios: the PLAN.md §5 row each must get here.
BASE_ROWS = [R_PASS, R_NOT_REACHED, R_NOT_REACHED, R_NOT_REACHED, R_PASS, R_NOT_REACHED, R_NOT_REACHED, R_REFUSED,
             R_PARTIAL, R_PARTIAL]


def base_want(want):
    """../cpu-ap-board's expectation -> this image's: the same three cores; only the call is in the PSCI form
    (a refusal there: r0 != 0, so nothing is powered here either)."""
    return dict(want, smc=ONE) if want['smc'] else want


def extra_scenarios(R):
    def sc(name, fx, want, row):
        return dict(name=name, fx=fx, row=row, kept='parking#1',
                    steps=[('early', R.SET), ('install', dict(R.FOUR, actlr='0x40', **want)), ('remove', ['tables#1'])])
    on = R.FIELD['pmc_status']
    return [
        sc('the call returns ffffffe8, the address is not taken', dict(smc_ret=REFUSED), NOT_POWERED, R_REFUSED),
        sc('the call returns ffffffe8, the address is taken: still nothing powered', dict(smc_ret=REFUSED, takes=True),
           NOT_POWERED, R_REFUSED),
        sc('the call returns 1', dict(smc_ret=1), NOT_POWERED, R_REFUSED),
        sc('the call returns 0, the address is not taken', dict(takes=False), without(APS), R_NOT_RUN),
        sc('the call returns 0 with r1 and r2 changed', dict(smc_out=(0x5a5a5a5a, 0x00000001)), OK3, R_PASS),
        sc('IRAM writes have no effect: no call', dict(iram_ro=True), NO_CALL, R_NOT_WRITTEN),
        sc('IRAM word 1 changes during the call', dict(iram_clobber=1), NOT_POWERED, R_CHANGED),
        sc('IRAM all zero before', dict(iram=[0] * IRAM_WORDS), OK3, R_PASS),
        sc('CPU1 partition already on', dict(pmc_status=on | 1 << 9),
           dict(OK3, pmc_writes=['0x10a', '0x10b'], sgir=['0x40006', '0x80006'],
                launch=['ALREADY_ON', 'POWERED', 'POWERED'], gate=['BAD_CONFIG', 'OK', 'OK'], cpus=[0, 2, 3],
                aps=dict(CPU2='wait', CPU3='wait')), R_PARTIAL),
        sc('CPU1, CPU2 and CPU3 partitions already on', dict(pmc_status=on | 7 << 9),
           dict(NOT_POWERED, launch=['ALREADY_ON'] * 3), R_PMC),
        sc('CPU2 enters with FIQ unmasked (CPSR 0x193)', dict(ap={2: dict(cpsr=0x193)}),
           without((2,), state='hold in entry'), R_PARTIAL),
        sc('CPU3 enters with the MMU on (SCTLR 0x00c5007d)', dict(ap={3: dict(sctlr=0x00c5007d)}),
           without((3,), state='hold in entry'), R_PARTIAL),
        sc('every core enters with FIQ unmasked', dict(ap={n: dict(cpsr=0x193) for n in APS}),
           without(APS, state='hold in entry'), R_HELD),
        sc('CPU1 powered but does not run', dict(ap_silent=(1,)), without((1,)), R_PARTIAL),
        sc('CPU2 and CPU3 powered but do not run', dict(ap_silent=(2, 3)), without((2, 3)), R_PARTIAL),
        sc('no core runs', dict(ap_silent=APS), without(APS), R_NOT_RUN),
        sc('SGI to CPU1 lost', dict(drop_sgi=(1,)), without((1,), gate='NO_READY', state='wait', sgi=True),
           R_PARTIAL),
        sc('CPU2 reads a different CNTFRQ', dict(ap={2: dict(cntfrq=CNTFRQ + 1)}),
           without((2,), gate='BAD_TIMER', state='wait'), R_PARTIAL),
        sc('CPU3 reads CNTFRQ 0', dict(ap={3: dict(cntfrq=0)}), without((3,), gate='BAD_TIMER', state='wait'),
           R_PARTIAL),
        sc('CPU1-3 all read a CNTFRQ that is not CPU0\'s', dict(ap={n: dict(cntfrq=CNTFRQ_OTHER) for n in APS}),
           without(APS, gate='BAD_TIMER', state='wait'), R_TIMER),
        sc('CPU0 reads CNTFRQ 0', dict(cntfrq0=0), without(APS, gate='BAD_TIMER', state='wait'), R_TIMER),
        sc('all four read CNTFRQ 0', dict(cntfrq0=0, ap={n: dict(cntfrq=0) for n in APS}),
           without(APS, gate='BAD_TIMER', state='wait'), R_TIMER),
        sc('all four read the same other CNTFRQ',
           dict(cntfrq0=CNTFRQ_OTHER, ap={n: dict(cntfrq=CNTFRQ_OTHER) for n in APS}), OK3, R_PASS),
    ]


def timer_line(log):
    """The four values of the WINPROBE CNTFRQ line of one install, or None if there is no such line."""
    hits = [m for x in log if (m := TIMER_LINE.fullmatch(x))]
    need(len(hits) <= 1 and sum('CNTFRQ' in x for x in log) == len(hits), f'CNTFRQ lines {log}')
    return [int(v, 16) for v in hits[0].groups()] if hits else None


def timer_want(s, got):
    """The design: no line unless the gate ran; CPU0's value; an AP's value if the gate got as far as reading
    it (result OK, BAD_TIMER or NO_READY), else 0; all 0 if CPU0 reads 0 (the gate then compares nothing)."""
    if all(g == '-' for g in got['gate']):
        return None
    f0 = s.fx.get('cntfrq0', CNTFRQ)
    if not f0:
        return [0] * 4
    aps = s.fx.get('ap', {})
    return [f0] + [aps.get(n, {}).get('cntfrq', CNTFRQ) if g in ('OK', 'BAD_TIMER', 'NO_READY') else 0
                   for n, g in zip(APS, got['gate'])]


def iram_check(s, first_event, first_ap, first_call, reached, label):
    """IRAM for one install, as designed: untouched if mab_smc() was not called; otherwise 64 reads, the 64
    designed words, 64 readback reads, and (if the readback matched) the call with the design in place and 64
    more reads; only the slot of a core the model ran is written after that."""
    ev, ap, calls = s.iram_events[first_event:], s.ap_iram[first_ap:], s.calls[first_call:]
    if not reached:
        need(not ev and not ap and not calls, f'{label}: IRAM touched or a call made without mab_smc()')
        return None
    entry = s.world.base + 0x800
    want = [('r', 4 * i, None) for i in range(IRAM_WORDS)] + [('w', 4 * i, w) for i, w in enumerate(design(entry))]
    want += [('r', 4 * i, None) for i in range(IRAM_WORDS)]
    ro = bool(s.fx.get('iram_ro'))
    if not ro:
        want += [('r', 4 * i, None) for i in range(IRAM_WORDS)]
    need(ev == want, f'{label}: CPU0 IRAM accesses differ from the design')
    need(len(calls) == (0 if ro else 1), f'{label}: {len(calls)} calls')
    if calls:
        need(calls[0]['iram'] == design(entry), f'{label}: IRAM at the call is not the design')
    final = list(s.iram_orig if ro else design(entry))
    if s.fx.get('iram_clobber'):
        final[s.fx['iram_clobber']] ^= 1
    ran = sorted({n for n, *_ in ap})
    for n in ran:
        need([(o, z) for m, o, z, _ in ap if m == n] == [(SLOTS + 16 * n + k, 4) for k in (4, 8, 12, 0)],
             f'{label}: CPU{n} IRAM stores {ap}')
        a = s.world.aps[n]
        final[SLOTS // 4 + 4 * n:SLOTS // 4 + 4 * n + 4] = [MARK, a.cp[(0, 0, 0, 5)], a.fx.get('cpsr', 0x1d3),
                                                            a.cp[(0, 1, 0, 0)]]
    need(s.iram[:IRAM_WORDS] == final and s.iram[IRAM_WORDS:] == [0x5a5a5a5a] * (1024 - IRAM_WORDS),
         f'{label}: IRAM at the end differs from the design and the slots written')
    return dict(cpu0_reads=sum(k == 'r' for k, _, _ in ev), cpu0_writes=sum(k == 'w' for k, _, _ in ev),
                trampoline_ran_on=[f'CPU{n}' for n in ran])


def expected_record(s, reached):
    """The model's record after the first install."""
    if not reached:
        return NOT_CALLED
    entry = s.world.base + 0x800
    if s.fx.get('iram_ro'):
        return io_block(s.iram_orig, entry, readback=s.iram_orig, later=0xffffffff, steps=2) + EMPTY
    c = s.calls[0]
    later = 1 if s.fx.get('iram_clobber') else 0
    return io_block(s.iram_orig, entry, later=later) + [1, *c['regs'][:3], c['cpsr'], c['ret'], *c['out']]


def iram_case(R, linked, sc, S, p, row):
    """R.Linked.case with this image's expectation, then IRAM, the record and the photo verdict."""
    s = S(linked, sc['fx'])
    steps, kept, iram, first_log = [], None, [], None
    for kind, want in sc['steps']:
        if kind == 'early':
            need(not steps, 'mach_cpu_init runs first')
            got = s.early()
            for key in R.EARLY_COMPARED:
                need(got[key] == want[key], f"{sc['name']}: mach_cpu_init {key} = {got[key]!r}, want {want[key]!r}")
        elif kind == 'install':
            marks = len(s.iram_events), len(s.ap_iram), len(s.calls)
            reads = s.timer_reads
            got = s.install()
            got['cntfrq'] = timer_line(got['log'])
            need(got['cntfrq'] == timer_want(s, got),
                 f"{sc['name']}: install {s.k} CNTFRQ line {got['cntfrq']}, want {timer_want(s, got)}")
            need(s.timer_reads - reads == (got['cntfrq'] is not None),
                 f"{sc['name']}: install {s.k}: {s.timer_reads - reads} CNTFRQ reads on CPU0")
            got['cntfrq'] = got['cntfrq'] and ['%08x' % v for v in got['cntfrq']]
            want = base_want(want) if 'row' not in sc else want
            for key in R.COMPARED:
                need(got[key] == want[key], f"{sc['name']}: install {s.k} {key} = {got[key]!r}, want {want[key]!r}")
            reached = bool(s.iram_events[marks[0]:])
            need(reached == (want['launch'][:1] not in ([], ['SECURE_STATE'])), f"{sc['name']}: mab_smc() reached")
            iram.append(iram_check(s, *marks, reached, f"{sc['name']}: install {s.k}"))
            if s.k == 1:
                first_log, record = got['log'], expected_record(s, reached)
                shown = s.iram[SHOWN // 4:SHOWN // 4 + 12]
                pmc = s.pmc_status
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
    got_rec = [s.vm.get(p.sym(RECORD) + 4 * i) for i in range(WORDS)]
    need(got_rec == record, f"{sc['name']}: record {['%08x' % v for v in got_rec]}, want {['%08x' % v for v in record]}")
    values = list(FIXTURES['distinct'])
    values[9] = pmc                                   # PWRGATE_STATUS as the model left it
    lines = check(Run(p, values, got_rec, shown).go(), values, got_rec, shown, sc['name'])
    verdict = judge(first_log + lines)
    need(verdict['row'] == row and verdict['verdict'] == ('PASS' if row == R_PASS else 'FAIL'),
         f"{sc['name']}: judge {verdict['verdict']} {verdict['row']!r}, failing {verdict['failing']}; want {row!r}")
    return dict(scenario=sc['name'], fixture={k: (hex(v) if isinstance(v, int) else v)
                                              for k, v in sorted(s.fx.items()) if k != 'iram'},
                steps=steps, reserved_at_end=live, spurious_wake=wake, kept_pages_unchanged=bool(kept), iram=iram,
                record=['%08x' % v for v in got_rec], slots_shown=['%08x' % v for v in shown],
                verdict=verdict['verdict'], failing=verdict['failing'], row=verdict['row'])


def publisher_replay(R, linked, p, receipt_cases):
    """R.SCENARIOS with this image's expectation, and extra_scenarios(), each with IRAM, record and verdict."""
    S = iram_session(R)
    need(len(R.SCENARIOS) == len(BASE_ROWS), 'base scenarios')
    base = [iram_case(R, linked, sc, S, p, row) for sc, row in zip(R.SCENARIOS, BASE_ROWS)]
    extra = [iram_case(R, linked, sc, S, p, sc['row']) for sc in extra_scenarios(R)]
    want = {c['scenario']: c for c in receipt_cases}
    need([c['scenario'] for c in base] == list(want), 'scenario names differ from ../cpu-ap-board/receipt.json')
    for c in base:
        c2, old = json.loads(json.dumps(c)), want[c['scenario']]
        same = ([st for st in c2['steps'] if st['step'] != 'install'] ==
                [st for st in old['steps'] if st['step'] != 'install'] and
                c2['reserved_at_end'] == old['reserved_at_end'] and c2['fixture'] == old['fixture'])
        need(same, f"{c['scenario']}: early or remove steps, reserved pages or fixture differ from the receipt")
    every = base + extra
    installs = [st for c in every for st in c['steps'] if st['step'] == 'install']
    need(all(st['pmc_writes'] == [w for w in OK3['pmc_writes'] if w in st['pmc_writes']] for st in installs),
         'PMC writes other than 0x109, 0x10a, 0x10b, once each and in that order')
    need(all(not st['pmc_writes'] or st['smc'] == ONE for st in installs), 'power without the call')
    need(all(c['record'][13] == '00000000' for c in every
             if any(st['pmc_writes'] or st['sgir'] for st in c['steps'] if st['step'] == 'install')),
         'CPU1 powered or an SGI sent with r0 != 0')
    return dict(base_scenarios=len(base), extra_scenarios=len(extra),
                scenarios=[{k: c[k] for k in ('scenario', 'fixture', 'iram', 'record', 'slots_shown', 'verdict',
                                               'failing', 'row')} | dict(installs=[
                    {k: st[k] for k in (*R.COMPARED, 'cntfrq')} for st in c['steps'] if st['step'] == 'install'])
                    for c in every],
                cores_powered_only_after_the_call=True, pmc_writes_only_0x109_0x10a_0x10b_once_each_in_order=True,
                psci_form_at_every_call=True, cores_powered_only_if_r0_is_0=True,
                cntfrq_line_as_designed_at_every_install=True, cpu0_cntfrq_read_once_per_gate_run=True)


# ---- photo judge (PLAN.md §4 and §5) ---------------------------------------------------------------
CRIT = ('record lines parse, each sum matches',
        'iram: steps=4, bad=0, later=0, tramp as designed for the entry, entry at a page + 0x800',
        'call: calls=1, fn=84000003, a1=0, a2=40000000, r0=0',
        'slots: CPU1, CPU2 and CPU3 marked, mpidr 80000001, 80000002, 80000003',
        'CPU lines: CPU1, CPU2 and CPU3 launch=1 gate=0',
        'GICC lines: GICC0-GICC3, after the CPU lines, mpidr 0-3, four different mailboxes; '
        'GICC0 mailbox + 0x800 = entry',
        'board facts parse, sum matches; PMC: CPU1, CPU2 and CPU3 partitions on',
        'tail line seen',
        'CNTFRQ line: one, after the CPU lines; the four values equal and not 0')
MODES = {0x10: 'usr', 0x11: 'fiq', 0x12: 'irq', 0x13: 'svc', 0x16: 'mon', 0x17: 'abt', 0x1a: 'hyp', 0x1b: 'und',
         0x1f: 'sys'}


def core_row(c, slot, n):
    """One core, from its CPU line and its slot."""
    if c is None:
        return R_OTHER
    if c['launch'] in (5, 6, 7):
        return R_PMC
    if c['launch'] != 1:
        return R_OTHER
    if c['gate'] == 0:
        return R_WITNESSED if slot[0] == MARK and slot[1] == 0x80000000 | n else R_OTHER
    if c['gate'] == 2:
        return R_HELD if slot[0] == MARK else R_NOT_RUN
    if c['gate'] == 6:
        return R_NO_READY
    if c['gate'] in (3, 4, 5):
        return R_RESIDENT
    if c['gate'] == BAD_TIMER:
        return R_TIMER
    return R_OTHER


def core_rows(shown, cpus):
    by = {c['cpu']: c for c in cpus}
    return [core_row(by.get(n), shown[4 * k:4 * k + 4], n) for k, n in enumerate(APS)]


def row(record, shown, cpus, passed):
    """PLAN.md §5, fixed before any result."""
    if record is None:
        return None
    io, call = record[:8], record[8:]
    if io[0] == 0:
        return R_NOT_REACHED
    if call[0] == 0:                                  # IRAM still holds what was there before: slots not ours
        return R_NOT_WRITTEN if io[0] == 2 and io[4] else R_OTHER
    by = {c['cpu']: c for c in cpus}
    lines = sorted(by) == list(APS) and len(cpus) == 3
    if lines and any(any(shown[4 * k:4 * k + 4]) and by[n]['launch'] != 1 for k, n in enumerate(APS)):
        return R_STRAY
    if passed:
        return R_PASS
    if io[6]:
        return R_CHANGED
    if not lines:
        return R_OTHER
    if call[5]:                                       # r0 != 0: this image powers nothing (launch 4)
        return R_REFUSED if all(c['launch'] == 4 for c in cpus) else R_OTHER
    rows = core_rows(shown, cpus)
    if len(set(rows)) == 1:
        return R_OTHER if rows[0] == R_WITNESSED else rows[0]
    return R_PARTIAL if R_WITNESSED in rows else R_MIXED


def judge(text):
    lines = [line.strip() for line in text]
    base = fr.judge(lines)                   # CPU and GICC lines, the board-facts block
    try:
        (record, shown), record_error = parse_record(lines), None
    except ValueError as exc:
        record, shown, record_error = None, None, str(exc)
    cpus, giccs = base['cpus'], base['gicc']
    io, call = (None, None) if record is None else (record[:8], record[8:])
    cpu_at = [i for i, x in enumerate(lines) if fr.CPU_LINE.fullmatch(x)]
    gicc_at = [i for i, x in enumerate(lines) if fr.GICC_LINE.fullmatch(x)]
    facts = base['facts']
    timer_at = [i for i, x in enumerate(lines) if TIMER_LINE.fullmatch(x)]
    timer = [int(v, 16) for v in TIMER_LINE.fullmatch(lines[timer_at[0]]).groups()] if len(timer_at) == 1 else None
    criteria = dict(zip(CRIT, (
        record is not None,
        record is not None and io[0] == STEPS and io[4] == 0 and io[6] == 0 and
        io[5] == bf.checksum(design(io[7])) and io[7] & 0xfff == 0x800 and 0x80000000 <= io[7] < 0xf1f00000,
        record is not None and call[:4] == [1, FN, TARGET, IRAM] and call[5] == 0,
        record is not None and all(shown[4 * k] == MARK and shown[4 * k + 1] == 0x80000000 | n
                                   for k, n in enumerate(APS)),
        [(c['cpu'], c['launch'], c['gate']) for c in cpus] == [(n, 1, 0) for n in APS],
        [(g['gicc'], g['parking'], g['mpidr']) for g in giccs] == [(n, 1, n) for n in range(4)] and
        len({int(g['mailbox'], 16) for g in giccs}) == 4 and bool(cpu_at) and
        all(i > max(cpu_at) for i in gicc_at) and record is not None and int(giccs[0]['mailbox'], 16) + 0x800 == io[7],
        facts is not None and facts['pmc_cpu1_3_partitions_on'] == [1, 1, 1],
        TAIL in lines,
        timer is not None and bool(cpu_at) and timer_at[0] > max(cpu_at) and len(set(timer)) == 1 and
        timer[0] != 0)))
    failing = [k for k, ok in criteria.items() if not ok]
    return dict(
        verdict='FAIL' if failing else 'PASS', criteria=criteria, failing=failing,
        row=row(record, shown, cpus, not failing),
        core_rows=None if record is None else dict(zip(('CPU1', 'CPU2', 'CPU3'), core_rows(shown, cpus))),
        cntfrq=None if timer is None else dict(zip(('cpu0', 'cpu1', 'cpu2', 'cpu3'), ('%08x' % v for v in timer))),
        cntfrq_lines=len(timer_at),
        iram=None if record is None else dict(
            steps=io[0], before='%08x' % io[1], w0='%08x' % io[2], w1='%08x' % io[3], readback_differences=io[4],
            tramp='%08x' % io[5], tramp_as_designed=io[5] == bf.checksum(design(io[7])),
            differences_after_call=io[6], entry='%08x' % io[7]),
        call=None if record is None else dict(
            calls=call[0], fn='%08x' % call[1], a1='%08x' % call[2], a2='%08x' % call[3], cpsr='%08x' % call[4],
            r0='%08x' % call[5], r1='%08x' % call[6], r2='%08x' % call[7]),
        slots=None if record is None else [dict(
            cpu=n, mark=shown[4 * k] == MARK, mpidr='%08x' % shown[4 * k + 1], cpsr='%08x' % shown[4 * k + 2],
            mode=MODES.get(shown[4 * k + 2] & 0x1f, 'unknown') if shown[4 * k] == MARK else None,
            cpsr_low10_is_1d3=(shown[4 * k + 2] & 0x3ff) == 0x1d3, sctlr='%08x' % shown[4 * k + 3],
            sctlr_m_c_i_clear=not shown[4 * k + 3] & 0x1005) for k, n in enumerate(APS)],
        record_error=record_error, cpus=cpus, gicc=giccs, cpu0_only_reasons=base['cpu0_only_reasons'],
        board_init_f=base['board_init_f'], facts=facts, facts_error=base['facts_error'])


def facts_with(*on):
    """The synthetic board-facts values with these CPU partitions (1-3) on; synthetic."""
    v = list(FIXTURES['distinct'])
    v[9] = 0x0000c000 | sum(1 << 8 + n for n in on)
    return v


G4 = [(n, 1, n) for n in range(4)]


def photo(record=PASS_RECORD, shown=SLOTSETS['all3'], values=None, timer='design', **cpu):
    """A synthetic transcription: fr.synthetic() WINPROBE lines (this image's defaults), the CNTFRQ line after
    the CPU lines and the observer. timer: four values, None for no line, or 'design': no line unless a gate
    value was printed, CNTFRQ for CPU0 and for each core the gate read (0, 6 or 9), 0 for the others."""
    args = dict(launch=(1, 1, 1), gate=(0, 0, 0), gicc=G4)
    args.update(cpu)
    lines = fr.synthetic(**args, observer=screen(values or facts_with(1, 2, 3), record, shown))
    if timer == 'design':
        gate = args['gate'] if args.get('cpus', APS) else ()
        timer = [CNTFRQ] + [CNTFRQ if g in (0, 6, BAD_TIMER) else 0 for g in gate] \
            if any(g != 255 for g in gate) else None
    if timer is not None:
        need(len(timer) == 4, 'photo: four CNTFRQ values')
        at = max([i for i, x in enumerate(lines) if fr.CPU_LINE.fullmatch(x)], default=-1) + 1
        lines.insert(at, 'WINPROBE CNTFRQ cpu0=%08x cpu1=%08x cpu2=%08x cpu3=%08x' % tuple(timer))
    return lines


def judge_cases():
    """Each synthetic photo must get exactly the expected failing items and row."""
    parse, iram, call, slot, cpul, gicc, facts, tail, tmr = CRIT
    good = photo()
    no_power = dict(launch=(4, 4, 4), gate=(255,) * 3, gicc=G4[:1])
    off = facts_with()
    wrong = list(good)
    at = next(i for i, x in enumerate(wrong) if x.startswith('entry1 '))
    wrong[at] = wrong[at][:12] + '%x' % (int(wrong[at][12], 16) ^ 1) + wrong[at][13:]
    fiq = (0x193, 0x00c50078)

    def sl(*ns):
        return slots(*[(n, GOOD_STATE) for n in ns])
    shared = [x.replace('mailbox=dc83e000', 'mailbox=dc83d000') for x in good]
    need(shared != good, 'judge: the GICC3 line of the synthetic photo')
    swapped = list(SLOTSETS['all3'])
    swapped[5] = 0x80000003
    cases = [
        ('pass', good, set(), R_PASS),
        ('r0 = ffffffe8, nothing powered', photo(records(REFUSED), slots(), off, **no_power),
         {call, slot, cpul, gicc, facts, tmr}, R_REFUSED),
        ('r0 = 1, nothing powered', photo(records(1), slots(), off, **no_power),
         {call, slot, cpul, gicc, facts, tmr}, R_REFUSED),
        ('r0 = ffffffe8 but every core witnessed (an ungated image, not this one)', photo(records(REFUSED)), {call},
         R_OTHER),
        ('r0 = ffffffe8, launch=4, but the CPU1 slot is marked', photo(records(REFUSED), sl(1), off, **no_power),
         {call, slot, cpul, gicc, facts, tmr}, R_STRAY),
        ('the old registration call (fn 82000001)', photo(PASS_RECORD[:9] + [OLD_FN, IRAM, 0] + PASS_RECORD[12:]),
         {call}, R_OTHER),
        ('readback differs: no call', photo(RECORDS['no_call'], slots(), off, **no_power),
         {iram, call, slot, cpul, gicc, facts, tmr}, R_NOT_WRITTEN),
        ('IRAM changed during the call', photo(records(0, later=1), slots(), off, **no_power),
         {iram, slot, cpul, gicc, facts, tmr}, R_CHANGED),
        ('not reached: CPU0 only', photo(NOT_CALLED, slots(), off, launch=(), gate=(), cpus=(), gicc=G4[:1]),
         {iram, call, slot, cpul, gicc, facts, tmr}, R_NOT_REACHED),
        ('the stage 1 screen: CPU1 only, CPU2 and CPU3 not configured',
         photo(shown=sl(1), values=facts_with(1), launch=(1, 2, 2), gate=(0, 7, 7), gicc=G4[:2]),
         {slot, cpul, gicc, facts, tmr}, R_PARTIAL),
        ('CPU2 and CPU3 powered, slots empty', photo(shown=sl(1), gate=(0, 2, 2), gicc=G4[:2]),
         {slot, cpul, gicc, tmr}, R_PARTIAL),
        ('CPU3 held in ap-entry (slot shows CPSR 193)',
         photo(shown=slots((1, GOOD_STATE), (2, GOOD_STATE), (3, fiq)), gate=(0, 0, 2), gicc=G4[:3]),
         {cpul, gicc, tmr}, R_PARTIAL),
        ('no core ran the trampoline', photo(shown=slots(), gate=(2, 2, 2), gicc=G4[:1]),
         {slot, cpul, gicc, tmr}, R_NOT_RUN),
        ('every core held in ap-entry', photo(shown=slots(*[(n, fiq) for n in APS]), gate=(2, 2, 2), gicc=G4[:1]),
         {cpul, gicc, tmr}, R_HELD),
        ('CPU2 already on', photo(shown=sl(1, 3), launch=(1, 5, 1), gate=(0, 7, 0),
                                  gicc=[(0, 1, 0), (1, 1, 1), (2, 1, 3)]), {slot, cpul, gicc, tmr}, R_PARTIAL),
        ('no RDY for CPU3 after the SGI', photo(gate=(0, 0, 6), gicc=G4[:3]), {cpul, gicc}, R_PARTIAL),
        ('CPU1 resident state (gate 4), CPU2 and CPU3 not run', photo(shown=sl(1), gate=(4, 2, 2), gicc=G4[:1]),
         {slot, cpul, gicc, tmr}, R_MIXED),
        ('CPU3 not powered (launch=7) but its slot is marked',
         photo(values=facts_with(1, 2), launch=(1, 1, 7), gate=(0, 0, 7), gicc=G4[:3]),
         {cpul, gicc, facts, tmr}, R_STRAY),
        ('GICC3 line missing', photo(gicc=G4[:3]), {gicc}, R_OTHER),
        ('GICC2 and GICC3 share a mailbox', shared, {gicc}, R_OTHER),
        ('CPU3 partition off in the facts', photo(values=facts_with(1, 2)), {facts}, R_OTHER),
        ('CPU2 slot holds mpidr 80000003', photo(shown=swapped), {slot}, R_PARTIAL),
        ('tramp sum not as designed', photo(records(0, readback=design(ENTRY_TEST)[:20] + [1] +
                                                    design(ENTRY_TEST)[21:])), {iram}, R_OTHER),
        ('entry not at the GICC0 page', photo(records(0, entry=0xdc83c800)), {gicc}, R_OTHER),
        ('one wrong digit in a slot line', wrong, {parse, iram, call, slot, gicc}, None),
        ('slot lines missing', [x for x in good if not x.startswith('entry')], {parse, iram, call, slot, gicc},
         None),
        ('CPU lines scrolled off the top', photo(launch=(), gate=(), cpus=()), {cpul, gicc, tmr}, R_OTHER),
        ('CNTFRQ line scrolled off, CPU lines seen', photo(timer=None), {tmr}, R_OTHER),
        ('CPU2 reads a different CNTFRQ (gate 9)',
         photo(gate=(0, 9, 0), gicc=[(0, 1, 0), (1, 1, 1), (2, 1, 3)], timer=[CNTFRQ, CNTFRQ, CNTFRQ + 1, CNTFRQ]),
         {cpul, gicc, tmr}, R_PARTIAL),
        ('CPU0 reads CNTFRQ 0: every core gate 9', photo(gate=(9, 9, 9), gicc=G4[:1], timer=[0] * 4),
         {cpul, gicc, tmr}, R_TIMER),
        ('CPU1-3 read another CNTFRQ: every core gate 9',
         photo(gate=(9, 9, 9), gicc=G4[:1], timer=[CNTFRQ] + [CNTFRQ_OTHER] * 3), {cpul, gicc, tmr}, R_TIMER),
        ('every core witnessed but the four values are 0', photo(timer=[0] * 4), {tmr}, R_OTHER),
        ('every core witnessed but CPU3\'s value differs (not this image, or a wrong digit)',
         photo(timer=[CNTFRQ] * 3 + [CNTFRQ ^ 0x10]), {tmr}, R_OTHER),
        ('the CNTFRQ line twice', photo()[:1] + ['WINPROBE CNTFRQ cpu0=%08x cpu1=%08x cpu2=%08x cpu3=%08x'
                                                % ((CNTFRQ,) * 4)] + photo()[1:], {tmr}, R_OTHER),
        ('the CNTFRQ line before the CPU lines',
         [x for x in photo() if TIMER_LINE.fullmatch(x)] + [x for x in photo() if not TIMER_LINE.fullmatch(x)],
         {tmr}, R_OTHER),
        ('all four read the same other value', photo(timer=[CNTFRQ_OTHER] * 4), set(), R_PASS),
        ('tail line missing', good[:-1], {tail}, R_OTHER),
    ]
    out = []
    for label, lines, failing, want_row in cases:
        got = judge(lines)
        need(set(got['failing']) == failing and got['verdict'] == ('FAIL' if failing else 'PASS') and
             got['row'] == want_row, f'judge: {label}: failing {got["failing"]} row {got["row"]!r}, '
                                     f'want {sorted(failing)} {want_row!r}')
        out.append(dict(case=label, verdict=got['verdict'], failing=got['failing'], row=got['row'],
                        core_rows=got['core_rows']))
    held = judge(dict((c[0], c[1]) for c in cases)['CPU3 held in ap-entry (slot shows CPSR 193)'])
    h = held['slots'][2]
    need(h['mode'] == 'svc' and not h['cpsr_low10_is_1d3'] and h['sctlr_m_c_i_clear'] and
         held['core_rows'] == dict(CPU1=R_WITNESSED, CPU2=R_WITNESSED, CPU3=R_HELD), 'judge: reported slot values')
    return out


def transcription_checks():
    """Each record parses back; any single wrong digit or a missing record line is rejected."""
    caught = 0
    for record, shown in itertools.product(RECORDS.values(), SLOTSETS.values()):
        lines = screen(FIXTURES['distinct'], record, shown)
        need(parse_record(lines) == (record, shown), 'record round trip')
        for r in range(1, 1 + LINES):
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
    widths = {len(x) for x in screen(FIXTURES['distinct'], PASS_RECORD, SLOTSETS['all3'])}
    need(max(widths) <= 78, f'a screen line is wider than 78 characters: {max(widths)}')
    need(len(TAIL) <= 78 and len('WINPROBE CNTFRQ cpu0=%08x cpu1=%08x cpu2=%08x cpu3=%08x' % (0, 0, 0, 0)) <= 78,
         'the tail or the CNTFRQ line is wider than 78 characters')
    return caught


def selftest():
    return dict(trampoline=tramp_unit(), judge=judge_cases(), record_transcription_errors_rejected=transcription_checks(),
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
