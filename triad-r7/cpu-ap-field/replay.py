#!/usr/bin/python3 -B
"""Observer replay and photo judge for the CPU1-3 witness-gate field image. Never touches a device.

Observer replay (imported by build.py and pack.py): runs the linked
mocha_show_ap_facts() and mocha_board_facts() in Unicorn (Cortex-A15) with the
machinery of ../cpu-board-facts/replay.py (pinned): peripheral pages are
callbacks that return fixture values and record every access, CPSR and CP15
reads are intercepted, puts/printf/video_sync_all/udelay are recorded stubs.
Checks: exactly the 21 designed 32-bit loads in order, no peripheral write,
the CPSR read and five CP15 reads and nothing else, the reader stores only
into out[], the reading line is printed and flushed before the reads, the
screen text and checksum equal the fixture, the display is flushed last, and
the observer then reaches its single WFI loop: no delay, no return to the
launcher, so no Windows dispatch. Three in-memory patches of the reader (a
store, a GICC_IAR read, a CP15 write) must each be caught.

--judge FILE  a transcription of the photo (WINPROBE lines and observer block,
              one screen line per file line) -> the PLAN.md §2 verdict, with
              the §7 names of the launch and gate codes and the decoded facts.
--selftest    the judge and transcription checks on synthetic screens.
"""
import argparse
import hashlib
import importlib.util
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
    TRIAD / 'cpu-board-facts/replay.py': '22f7ce80bc03e5bc98bbf139e442dae0a6e4cb35b52c0d341b5b7c8866397b02',
    TRIAD / 'cpu-ap-launch/ap-launch.c': '2def80f1a606029d78d7ea27b19244753a1df3942971dcffcf7333c05addab19',
    TRIAD / 'cpu-witness-gate/witness-gate.c': '80d3c47eb80be2833e8f384e09de5b711f6c596077d04eb31f0684170b9a44f6',
}
for _path, _digest in PINNED.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned file changed: {_path}')

_spec = importlib.util.spec_from_file_location('mocha_board_facts_replay', TRIAD / 'cpu-board-facts/replay.py')
bf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bf)
uc, arm, need = bf.uc, bf.arm, bf.need

OBSERVER = 'mocha_show_ap_facts'
WFI, BACK_TO_WFI = 0xe320f003, 0xeafffffd           # wfi; b .-4 (back to the wfi)
HEAD = ['', 'Mocha R7 | board facts after the CPU1-3 launch (read only)', 'reading 21 registers and 6 CPU values',
        'begin schema=board-facts/1']
TAIL = 'Mocha R7 | AP gate test done | Windows will not start | hold power to turn off'
# Synthetic values, NOT predictions: distinct per register, their complement, all clear, all set.
FIXTURES = dict(bf.FIXTURES, zero=[0] * 27, ones=[0xffffffff] * 27)


def enum(text, name, prefix):           # as ../cpu-ap-launch/check.py enum()
    return re.findall(r'^\s*' + prefix + r'(\w+),', re.search(r'enum ' + name + r' \{(.*?)\};', text, re.S)[1], re.M)


LAUNCH = enum((TRIAD / 'cpu-ap-launch/ap-launch.c').read_text(), 'mal_result', 'MAL_')
GATE = enum((TRIAD / 'cpu-witness-gate/witness-gate.c').read_text(), 'mwg_result', 'MWG_')
need(LAUNCH[1] == 'POWERED' and GATE[0] == 'OK' and GATE[6] == 'NO_READY', 'result enums changed')
NOT_CHECKED = 255                        # ap-retain.c: gate[] starts as 0xff; the gate never looked at that core


def screen(values):
    """The observer's screen lines for these values (bf.screen() body and end line, this image's head and tail)."""
    return HEAD + bf.screen(values)[len(bf.HEAD):-1] + [TAIL]


class Linked:
    """The code and data below the RAM disk of a linked raw image, with cpu-mp-field Packed's interface."""
    sym = bf.Packed.sym

    def __init__(self, raw, nm_text):
        self.symbols = {}
        for line in nm_text.splitlines():
            fields = line.split()
            if len(fields) == 3:
                self.symbols.setdefault(fields[2], []).append(int(fields[0], 16))
        self.base, self.lo = self.sym('_start'), self.sym('diagnostic_media')
        self.head = raw[:self.lo - self.base]
        need(len(self.head) == self.lo - self.base, 'raw image shorter than its map')


def halt_site(p):
    """Address of the observer's only WFI, which must be followed by a branch back to it."""
    lo = p.sym(OBSERVER)
    hi = min(a for entries in p.symbols.values() for a in entries if a > lo)
    words = [w for (w,) in struct.iter_unpack('<I', bytes(p.head[lo - p.base:hi - p.base]))]
    sites = [i for i, w in enumerate(words) if w == WFI]
    need(len(sites) == 1, f'observer has {len(sites)} WFI instructions')
    need(sites[0] + 1 < len(words) and words[sites[0] + 1] == BACK_TO_WFI, 'the WFI is not followed by b .-4')
    return lo + 4 * sites[0]


class Run(bf.Run):
    """bf.Run, started at the observer and stopped when it reaches its WFI loop."""

    def __init__(self, p, values, patch=None):
        self.halt, self.halted = halt_site(p), False
        super().__init__(p, values, patch)

    def code(self, m, pc, size, user):
        if pc == self.halt:
            self.events.append(('halt',))
            self.halted = True
            m.emu_stop()
            return
        super().code(m, pc, size, user)

    def go(self):
        try:
            self.m.emu_start(self.p.sym(OBSERVER), bf.SENTINEL, count=6000)
        except uc.UcError as exc:
            self.faults.append(f'unicorn: {exc}')
        need(self.halted or self.faults,
             'observer did not reach its WFI loop (pc 0x%08x)' % self.m.reg_read(arm.UC_ARM_REG_PC))
        return self


def check(run, values, label):
    need(not run.faults, f'{label}: {run.faults}')
    need(run.reads == [(a, 4) for _, a in bf.MMIO], f'{label}: read sequence {run.reads}')
    need(run.cp == ['CPSR'] + [n for n, _ in bf.CP15], f'{label}: CP15 sequence {run.cp}')
    got = list(struct.unpack('<27I', bytes(run.m.mem_read(run.out, 4 * 27))))
    need(got == values, f'{label}: out[] differs')
    need(run.events[:3] == [('puts',), ('puts',), ('video_sync_all',)],
         f'{label}: reading line not flushed first: {run.events[:3]}')
    need(all(e[0] in ('read', 'cp15', 'cpsr') for e in run.events[3:30])
         and all(e[0] not in ('read', 'cp15', 'cpsr') for e in run.events[30:]), f'{label}: reads not contiguous')
    need(run.events[-2:] == [('video_sync_all',), ('halt',)] and not any(e[0] == 'udelay' for e in run.events),
         f'{label}: tail {run.events[-3:]}')
    text = ''.join(run.text).split('\n')
    need(text[-1] == '' and text[:-1] == screen(values), f'{label}: screen text differs')
    return text[:-1]


def negative_controls(p):
    """bf.PATCHES applied to this image's reader (the same object as on December 12; build.py checks that)."""
    lo, hi = bf.reader_span(p)
    words = list(struct.unpack('<%dI' % ((hi - lo) // 4), bytes(p.head[lo - p.base:hi - p.base])))
    out = []
    for label, off, word in bf.PATCHES:
        if off is None:                                    # "ldr rX, [rY, #0x18]" (GICC_HPPIR) -> #0x0c (GICC_IAR)
            off = 4 * max(i for i, w in enumerate(words) if w & 0xfff00fff == 0xe5900018)
            word = words[off // 4] & ~0xfff | 0x00c
        need(words[off // 4] != word, 'patch is a no-op: ' + label)
        try:
            check(Run(p, FIXTURES['distinct'], (off, word)).go(), FIXTURES['distinct'], label)
        except ValueError as exc:
            out.append(dict(patch=label, offset=hex(off), word='0x%08x' % word, caught_by=str(exc)[:200]))
            continue
        raise SystemExit('FAIL: patch not caught: ' + label)
    return out


def replay_all(p):
    cases = []
    for label, values in FIXTURES.items():
        run = Run(p, values).go()
        cases.append(dict(fixture=label, screen=check(run, values, label), events=len(run.events),
                          halt='0x%08x' % run.halt))
    return dict(observer='0x%08x' % p.sym(OBSERVER), reader='0x%08x' % p.sym('mocha_board_facts'),
                cases=cases, negative_controls=negative_controls(p))


# ---- photo judge (PLAN.md §2 and §7) ----
CPU_LINE = re.compile(r'WINPROBE CPU([0-9]+) launch=([0-9]+) gate=([0-9]+)')
GICC_LINE = re.compile(r'WINPROBE GICC([0-9]+) parking v([0-9]+) mailbox=([0-9a-fA-F]+) mpidr=([0-9]+)')
EARLY_LINE = re.compile(r'WINPROBE board_init_f SCTLR=([0-9a-fA-F]{8}) ACTLR=([0-9a-fA-F]{8}) NSACR=([0-9a-fA-F]{8})')
CPU0_ONLY = ('WINPROBE boot CPU ACTLR.SMP is clear, CPU0 only', 'WINPROBE boot CPU is not GIC interface 0, CPU0 only')


def name(table, code):
    if table is GATE and code == NOT_CHECKED:
        return 'not checked'
    return table[code] if code < len(table) else f'unknown {code}'


def decode_after(values):
    """bf.decode() without its pre-launch preconditions, plus the per-core flow controller words."""
    d = bf.decode(values)
    d.pop('launch_preconditions')
    v = dict(zip(bf.NAMES, values))
    d['flow_halt'] = {f'CPU{n}': '0x%08x' % v[f'FLOW_HALT_CPU{n}'] for n in (1, 2, 3)}
    d['flow_csr'] = {f'CPU{n}': '0x%08x' % v[f'FLOW_CPU{n}_CSR'] for n in (1, 2, 3)}
    return d


def judge(text):
    lines = [line.strip() for line in text]
    cpus = [(i, *map(int, m.groups())) for i, line in enumerate(lines) if (m := CPU_LINE.fullmatch(line))]
    giccs = [(i, int(m[1]), int(m[2]), m[3].lower(), int(m[4])) for i, line in enumerate(lines)
             if (m := GICC_LINE.fullmatch(line))]
    try:
        values, facts_error = bf.parse(lines), None
    except ValueError as exc:
        values, facts_error = None, str(exc)
    last_cpu = max((i for i, *_ in cpus), default=None)
    criteria = {
        'three CPU lines, CPU1 then CPU2 then CPU3': [n for _, n, _, _ in cpus] == [1, 2, 3],
        'launch=1 (POWERED) on all three': len(cpus) == 3 and all(launch == 1 for _, _, launch, _ in cpus),
        'gate=0 (OK) on all three': len(cpus) == 3 and all(gate == 0 for _, _, _, gate in cpus),
        'then GICC0..3 parking v1 with mpidr 0..3': (
            [(n, v, mpidr) for _, n, v, _, mpidr in giccs] == [(n, 1, n) for n in range(4)]
            and last_cpu is not None and all(i > last_cpu for i, *_ in giccs)
            and len({mailbox for _, _, _, mailbox, _ in giccs}) == 4),
        'observer block parses and its sum matches': values is not None,
    }
    early = [m.groups() for line in lines if (m := EARLY_LINE.fullmatch(line))]
    facts = decode_after(values) if values else None
    return dict(
        verdict='PASS' if all(criteria.values()) else 'FAIL', criteria=criteria,
        cpus=[dict(cpu=n, launch=launch, launch_name=name(LAUNCH, launch), gate=gate, gate_name=name(GATE, gate),
                   partition_on=None if facts is None else facts['pmc_cpu1_3_partitions_on'][n - 1]
                   if n in (1, 2, 3) else None) for _, n, launch, gate in cpus],
        gicc=[dict(gicc=n, parking=v, mailbox=mailbox, mpidr=mpidr) for _, n, v, mailbox, mpidr in giccs],
        cpu0_only_reasons=[line for line in lines if line in CPU0_ONLY],
        board_init_f=[dict(sctlr=s, actlr=a, nsacr=n) for s, a, n in early],
        tail_seen=TAIL in lines, facts=facts, facts_error=facts_error)


GOOD = dict(launch=(1, 1, 1), gate=(0, 0, 0), gicc=[(n, 1, n) for n in range(4)])


def synthetic(launch=GOOD['launch'], gate=GOOD['gate'], gicc=GOOD['gicc'], cpus=(1, 2, 3), values=None,
              before=(), observer=None):
    """A synthetic photo transcription in the publisher's and observer's formats (ap-retain.c, observe.h)."""
    lines = list(before)
    lines += [f'WINPROBE CPU{n} launch={a} gate={b}' for n, a, b in zip(cpus, launch, gate)]
    lines += ['WINPROBE GICC performance GSIV=176']
    lines += [f'WINPROBE GICC{n} parking v{v} mailbox={0xdc83b000 + 0x1000 * n:x} mpidr={m}' for n, v, m in gicc]
    lines += ['WINPROBE ACPI RSDP=dc83f000 GICD=50041000 GICC=50042000 timer=29/30/27/26']
    return lines + (observer if observer is not None else screen(values or FIXTURES['distinct']))


def judge_cases():
    """Each synthetic screen must get exactly the expected failing criteria."""
    keys = list(judge(synthetic())['criteria'])
    order, launch, gate, gicc, facts = keys
    wrong_digit = screen(FIXTURES['distinct'])
    wrong_digit[6] = wrong_digit[6][:-1] + '%x' % (int(wrong_digit[6][-1], 16) ^ 1)
    smp = 'WINPROBE boot CPU ACTLR.SMP is clear, CPU0 only'
    cases = [
        ('all three pass', synthetic(), set()),
        ('CPU3 no RDY1 (gate=6)', synthetic(gate=(0, 0, 6), gicc=GOOD['gicc'][:3]), {gate, gicc}),
        ('CPU2 already on (launch=5, gate not checked)', synthetic(launch=(1, 5, 1), gate=(0, 255, 0),
                                                                  gicc=[(0, 1, 0), (1, 1, 1), (2, 1, 3)]),
         {launch, gate, gicc}),
        ('monitor refused (launch=4 x3)', synthetic(launch=(4, 4, 4), gate=(255,) * 3, gicc=GOOD['gicc'][:1]),
         {launch, gate, gicc}),
        ('only three GICC lines', synthetic(gicc=GOOD['gicc'][:3]), {gicc}),
        ('GICC2 with mpidr 3', synthetic(gicc=[(0, 1, 0), (1, 1, 1), (2, 1, 3), (3, 1, 3)]), {gicc}),
        ('CPU lines out of order', synthetic(cpus=(2, 1, 3)), {order}),
        ('one wrong digit in the observer block', synthetic(observer=wrong_digit), {facts}),
        ('observer block missing', synthetic(observer=[]), {facts}),
        ('CPU0 only: ACTLR.SMP clear', synthetic(cpus=(), gicc=GOOD['gicc'][:1],
                                                 before=['WINPROBE board_init_f SCTLR=10c51078 ACTLR=00000000 '
                                                         'NSACR=00060c00', smp]),
         {order, launch, gate, gicc}),
        ('tail line missing (not part of the criterion)', synthetic(observer=screen(FIXTURES['distinct'])[:-1]),
         set()),
    ]
    out = []
    for label, lines, failing in cases:
        got = judge(lines)
        bad = {k for k, ok in got['criteria'].items() if not ok}
        need(bad == failing and got['verdict'] == ('FAIL' if failing else 'PASS'),
             f'judge: {label}: failing {sorted(bad)}, want {sorted(failing)}')
        out.append(dict(case=label, verdict=got['verdict'], failing=sorted(bad),
                        cpus=[(c['launch_name'], c['gate_name']) for c in got['cpus']]))
    need(out[2]['cpus'][1] == ('ALREADY_ON', 'not checked') and out[1]['cpus'][2] == ('POWERED', 'NO_READY'),
         'judge: code names')
    return out


def transcription_checks():
    """This image's screen parses back to the values; any single wrong digit or missing line is rejected."""
    caught = 0
    for values in FIXTURES.values():
        lines = screen(values)
        need(bf.parse(lines) == values, 'transcription round trip')
        body = range(len(HEAD), len(HEAD) + len(bf.LINES) + 1)       # value lines and the end line
        for row in body:
            for col in [c for m in re.finditer('=([0-9a-f]{8})', lines[row]) for c in range(*m.span(1))]:
                bad = list(lines)
                bad[row] = lines[row][:col] + '%x' % (int(lines[row][col], 16) ^ 1) + lines[row][col + 1:]
                try:
                    bf.parse(bad)
                except ValueError:
                    caught += 1
                    continue
                raise SystemExit('FAIL: wrong digit accepted: ' + bad[row])
            try:
                bf.parse(lines[:row] + lines[row + 1:])
            except ValueError:
                caught += 1
                continue
            raise SystemExit('FAIL: missing line accepted')
    return caught


def selftest():
    return dict(judge=judge_cases(), transcription_errors_rejected=transcription_checks())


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
