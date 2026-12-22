#!/usr/bin/python3 -B
"""Offline replay of the published board-facts image; nothing touches a device.

Runs the linked mocha_show_facts() and mocha_board_facts() from the packed
image bytes in Unicorn (Cortex-A15). Peripheral pages are callbacks that
return fixture values and record every access; CP15 and CPSR reads are
intercepted; puts, printf, video_sync_all and udelay are recorded stubs.

Checks: exactly the 21 designed 32-bit loads in the designed order, no
peripheral write, five CP15 reads and one CPSR read and nothing else, the
reader stores only into its out[] buffer, the "reading" line is printed and
flushed first and all reads follow it before any other output, the text and
checksum match the fixture, and the 30 s delay follows the display flush. Three in-memory patches of the reader (a store, a
GICC_IAR read, a CP15 write) must each be caught.

--decode FILE turns a transcription of the printed lines into the values and
what they mean for the launch design (../cpu-ap-launch, ../cpu-ap-retain).
"""
import argparse
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
_spec = importlib.util.spec_from_file_location('mocha_cpu_mp_field_replay', HERE.parent / 'cpu-mp-field/replay.py')
_mp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mp)
Packed = _mp.Packed
MP_REPLAY_SHA = '1b96a9cab36fd7b91e8f6786f23130128690bdd1e3a69f4cf99865b1df402891'

OUT = ROOT / 'build/windows-triad-r7/ram-passive-board-facts-1'
IMAGE, NM = OUT / 'mocha-triad-passive-board-facts-1.img', OUT / 'firmware.nm'
IMAGE_SHA = '9d8ba2c6f29a42c5b01a05f7e2c5d13d9292ab94834efd5fe6d7a644a6f5640e'
NM_SHA = '7b20e291182800dd488c4da7b7f5473693b978eda4b7323b3aac241cfeb5828e'
RESULT = HERE / 'replay.json'

CP15 = [('MIDR', (0, 0, 0, 0)), ('MPIDR', (0, 0, 0, 5)), ('SCTLR', (0, 1, 0, 0)), ('ACTLR', (0, 1, 0, 1)),
        ('NSACR', (0, 1, 1, 2))]
MMIO = [('HIDREV', 0x70000804), ('MC_SECURITY_CFG0', 0x70019070), ('PWRGATE_TOGGLE', 0x7000e430),
        ('PWRGATE_STATUS', 0x7000e438), ('FLOW_CLUSTER', 0x6000702c), ('FLOW_HALT_CPU1', 0x60007014),
        ('FLOW_CPU1_CSR', 0x60007018), ('FLOW_HALT_CPU2', 0x6000701c), ('FLOW_CPU2_CSR', 0x60007020),
        ('FLOW_HALT_CPU3', 0x60007024), ('FLOW_CPU3_CSR', 0x60007028), ('GICD_CTLR', 0x50041000),
        ('GICD_TYPER', 0x50041004), ('GICD_IIDR', 0x50041008), ('GICD_ISENABLER0', 0x50041100),
        ('GICD_ITARGETSR0', 0x50041800), ('GICC_CTLR', 0x50042000), ('GICC_PMR', 0x50042004),
        ('GICC_BPR', 0x50042008), ('GICC_HPPIR', 0x50042018), ('GICC_IIDR', 0x500420fc)]
NAMES = ['CPSR'] + [n for n, _ in CP15] + [n for n, _ in MMIO]
PAGES = sorted({a & ~0xfff for _, a in MMIO})
STACK, SENTINEL = 0x10000000, 0x10100000
LINES = [
    'cpu cpsr={} midr={} mpidr={}', 'cp15 sctlr={} actlr={} nsacr={}', 'soc hidrev={} mc_sec0={}',
    'pmc toggle={} status={}', 'flow cluster={}', 'flow cpu1 halt={} csr={}', 'flow cpu2 halt={} csr={}',
    'flow cpu3 halt={} csr={}', 'gicd ctlr={} typer={} iidr={}', 'gicd isen0={} itgt0={}',
    'gicc ctlr={} pmr={} bpr={}', 'gicc hppir={} iidr={}']
HEAD = ['', 'Mocha R7 | board facts before Windows (read only)', 'reading 21 registers and 6 CPU values',
        'begin schema=board-facts/1']
TAIL = 'Mocha R7 | read only | Windows continues in 30 seconds'
# Synthetic values: distinct per register so a misplaced value is visible. NOT predictions.
FIXTURES = {
    'distinct': [0xa0000000 | i << 16 | i * 0x111 for i in range(27)],
    'complement': [~(0xa0000000 | i << 16 | i * 0x111) & 0xffffffff for i in range(27)],
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def reader_span(p):
    """Instructions of mocha_board_facts: from its symbol through its single BX LR."""
    lo = p.sym('mocha_board_facts')
    words = struct.iter_unpack('<I', bytes(p.head[lo - p.base:lo - p.base + 0x400]))
    rets = [i for i, (w,) in enumerate(words) if w == 0xe12fff1e]
    need(rets and rets[0] < 0x100, 'reader return not found')
    return lo, lo + 4 * (rets[0] + 1)


def checksum(values):
    s = 0
    for v in values:
        s = ((s << 1 | s >> 31) & 0xffffffff) ^ v
    return s


def screen(values):
    it = iter('%08x' % v for v in values)
    body = [line.format(*(next(it) for _ in range(line.count('{}')))) for line in LINES]
    return HEAD + body + ['end result=read sum=%08x' % checksum(values), TAIL]


class Run:
    def __init__(self, p, values, patch=None):
        self.p, self.values = p, values
        self.reads, self.cp, self.events, self.text, self.faults = [], [], [], [], []
        m = self.m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        m.mem_map(p.base, (len(p.head) + 0xfff) & ~0xfff, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(p.base, p.head)
        m.mem_map(STACK, 0x10000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        m.mem_map(SENTINEL, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for page in PAGES:
            m.mmio_map(page, 0x1000, self.mmio_read, page, self.mmio_write, page)
        self.reader = reader_span(p)
        if patch:
            m.mem_write(self.reader[0] + patch[0], struct.pack('<I', patch[1]))
        self.stubs = {p.sym('puts'): self.puts, p.sym('printf'): self.printf,
                      p.sym('video_sync_all'): lambda: self.events.append(('video_sync_all',)),
                      p.sym('udelay'): lambda: self.events.append(('udelay', m.reg_read(arm.UC_ARM_REG_R0)))}
        m.hook_add(uc.UC_HOOK_CODE, self.code)
        m.hook_add(uc.UC_HOOK_MEM_WRITE, self.store, begin=STACK, end=STACK + 0xffff)
        m.reg_write(arm.UC_ARM_REG_SP, STACK + 0x8000)
        m.reg_write(arm.UC_ARM_REG_LR, SENTINEL)
        m.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
        self.out = None

    def go(self):
        try:
            self.m.emu_start(self.p.sym('mocha_show_facts'), SENTINEL, count=4000)
        except uc.UcError as exc:
            self.faults.append(f'unicorn: {exc}')
        need(self.m.reg_read(arm.UC_ARM_REG_PC) == SENTINEL or self.faults, 'did not return')
        return self

    def string(self, address):
        data = bytes(self.m.mem_read(address, 128))
        return data[:data.index(b'\0')].decode('ascii')

    def ret(self):
        self.m.reg_write(arm.UC_ARM_REG_PC, self.m.reg_read(arm.UC_ARM_REG_LR))

    def puts(self):
        self.events.append(('puts',))
        self.text.append(self.string(self.m.reg_read(arm.UC_ARM_REG_R0)))

    def printf(self):
        fmt = self.string(self.m.reg_read(arm.UC_ARM_REG_R0))
        args = iter(self.m.reg_read(r) for r in (arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3))
        need(fmt.count('%') <= 3 and fmt.count('%') == fmt.count('%08x'), 'unexpected format ' + fmt)
        self.events.append(('printf',))
        self.text.append(re.sub('%08x', lambda _: '%08x' % next(args), fmt))

    def code(self, m, pc, size, _):
        if pc in self.stubs:
            self.stubs[pc]()
            self.ret()
            return
        if not self.reader[0] <= pc < self.reader[1]:
            return
        if self.out is None:
            self.out = m.reg_read(arm.UC_ARM_REG_R0)
        op = struct.unpack('<I', m.mem_read(pc, 4))[0]
        if op & 0x0fff0fff == 0x010f0000:                         # MRS Rd, CPSR
            m.reg_write(getattr(arm, 'UC_ARM_REG_R%d' % (op >> 12 & 15)), self.values[0])
            self.cp.append('CPSR')
            self.events.append(('cpsr',))
            m.reg_write(arm.UC_ARM_REG_PC, pc + 4)
        elif op & 0x0f000f10 == 0x0e000f10:                       # MRC/MCR p15
            key = (op >> 21 & 7, op >> 16 & 15, op & 15, op >> 5 & 7)
            if not op & 0x00100000:
                self.faults.append(f'CP15 write {key}')
                m.emu_stop()
                return
            name = dict((k, n) for n, k in CP15).get(key)
            if name is None:
                self.faults.append(f'unexpected CP15 read {key}')
                m.emu_stop()
                return
            m.reg_write(getattr(arm, 'UC_ARM_REG_R%d' % (op >> 12 & 15)), self.values[NAMES.index(name)])
            self.cp.append(name)
            self.events.append(('cp15',))
            m.reg_write(arm.UC_ARM_REG_PC, pc + 4)

    def mmio_read(self, m, off, size, page):
        address = page + off
        name = dict((a, n) for n, a in MMIO).get(address)
        self.reads.append((address, size))
        self.events.append(('read',))
        if name is None or size != 4:
            self.faults.append(f'unexpected read 0x{address:08x}/{size}')
            m.emu_stop()
            return 0
        return self.values[NAMES.index(name)]

    def mmio_write(self, m, off, size, value, page):
        self.faults.append(f'peripheral write 0x{page + off:08x}={value:#x}')
        m.emu_stop()

    def store(self, m, access, address, size, value, _):
        pc = m.reg_read(arm.UC_ARM_REG_PC)
        if self.reader[0] <= pc < self.reader[1]:
            if self.out is None or not (self.out <= address and address + size <= self.out + 4 * 27):
                self.faults.append(f'reader store outside out[] at 0x{address:08x}')
                m.emu_stop()


def check(run, values, label):
    need(not run.faults, f'{label}: {run.faults}')
    need(run.reads == [(a, 4) for _, a in MMIO], f'{label}: read sequence {run.reads}')
    need(run.cp == ['CPSR'] + [n for n, _ in CP15], f'{label}: CP15 sequence {run.cp}')
    got = list(struct.unpack('<27I', bytes(run.m.mem_read(run.out, 4 * 27))))
    need(got == values, f'{label}: out[] differs')
    pre = [('puts',), ('puts',), ('video_sync_all',)]
    need(run.events[:3] == pre, f'{label}: reading line not flushed first: {run.events[:3]}')
    need(all(e[0] in ('read', 'cp15', 'cpsr') for e in run.events[3:30])
         and all(e[0] not in ('read', 'cp15', 'cpsr') for e in run.events[30:]), f'{label}: reads not contiguous')
    need(run.events[-2:] == [('video_sync_all',), ('udelay', 30_000_000)], f'{label}: tail {run.events[-2:]}')
    text = ''.join(run.text).split('\n')
    need(text[-1] == '' and text[:-1] == screen(values), f'{label}: screen text differs')
    return text[:-1]


PATCHES = [
    ('HIDREV load turned into a store', 0x34, 0xe5832000),   # str r2, [r3]  (was ldr r3, [r3, #0x804])
    ('GICC_HPPIR read moved to GICC_IAR', None, None),
    ('MIDR read turned into a CP15 write', 0x08, 0xee003f10),  # mcr p15, 0, r3, c0, c0, 0
]


def negative_controls(p):
    lo, hi = reader_span(p)
    words = list(struct.unpack('<%dI' % ((hi - lo) // 4), bytes(p.head[lo - p.base:hi - p.base])))
    out = []
    for label, off, word in PATCHES:
        if off is None:                                    # find "ldr rX, [rY, #0x18]" after GICC base load
            off = 4 * max(i for i, w in enumerate(words) if w & 0xfff00fff == 0xe5900018)
            word = words[off // 4] & ~0xfff | 0x00c
        need(words[off // 4] != word, 'patch is a no-op: ' + label)
        try:
            check(Run(p, FIXTURES['distinct'], (off, word)).go(), FIXTURES['distinct'], label)
        except ValueError as exc:
            out.append(dict(patch=label, offset=hex(off), word='0x%08x' % word, caught_by=str(exc)))
            continue
        raise SystemExit('FAIL: patch not caught: ' + label)
    return out


# What ../cpu-ap-launch and ../cpu-ap-retain assume about the board when CPU0 reaches
# winprobe_install_acpi. Each row names the field that a single perturbation flips.
PRECONDITIONS = [
    ('boot CPU is MPIDR affinity 0', lambda v: v['MPIDR'] & 0xffffff == 0, ('MPIDR', 1)),
    ('CPU0 in SVC mode (CPSR.M = 0x13)', lambda v: v['CPSR'] & 0x1f == 0x13, ('CPSR', 0x1f)),
    ('G cluster active (FLOW cluster control bit 0 = 0)', lambda v: v['FLOW_CLUSTER'] & 1 == 0,
     ('FLOW_CLUSTER', 1)),
    ('PMC toggle idle (PWRGATE_TOGGLE bit 8 = 0)', lambda v: v['PWRGATE_TOGGLE'] >> 8 & 1 == 0,
     ('PWRGATE_TOGGLE', 0x100)),
    ('CPU1-3 partitions off (PWRGATE_STATUS bits 9-11 = 0)', lambda v: v['PWRGATE_STATUS'] >> 9 & 7 == 0,
     ('PWRGATE_STATUS', 1 << 10)),
    ('CPU0 on GIC interface 0 (ITARGETSR0 = 0x01010101)', lambda v: v['GICD_ITARGETSR0'] == 0x01010101,
     ('GICD_ITARGETSR0', 0x02020202)),
    ('NSACR.NS_SMP set on CPU0 (bit 18)', lambda v: v['NSACR'] >> 18 & 1 == 1, ('NSACR', 0)),
]
# Synthetic: every value 0 except the bits the preconditions need. Not a prediction.
HOLDS = dict.fromkeys(NAMES, 0) | dict(CPSR=0x13, NSACR=1 << 18, GICD_ITARGETSR0=0x01010101)


def decoder_checks():
    base = [HOLDS[n] for n in NAMES]
    need(all(r['holds'] for r in decode(base)['launch_preconditions']), 'decoder: base fixture fails')
    out = []
    for i, (label, _, (field, value)) in enumerate(PRECONDITIONS):
        v = list(base)
        v[NAMES.index(field)] = value
        rows = [r['holds'] for r in decode(v)['launch_preconditions']]
        need(rows == [j != i for j in range(len(rows))], 'decoder: perturbing %s flips %s' % (field, rows))
        out.append(dict(check=label, perturbed=field, value='0x%08x' % value))
    return out


def transcription_checks():
    """A transcribed screen parses back to the values; any single wrong digit is rejected."""
    caught = 0
    for values in FIXTURES.values():
        lines = screen(values)
        need(parse(lines) == values, 'transcription round trip')
        for row in range(len(HEAD), len(HEAD) + len(LINES)):
            for col in [c for m in re.finditer('=([0-9a-f]{8})', lines[row]) for c in range(*m.span(1))]:
                bad = list(lines)
                bad[row] = lines[row][:col] + '%x' % (int(lines[row][col], 16) ^ 1) + lines[row][col + 1:]
                try:
                    parse(bad)
                except ValueError:
                    caught += 1
                    continue
                raise SystemExit('FAIL: wrong digit accepted: ' + bad[row])
        for row in range(len(HEAD), len(HEAD) + len(LINES)):
            try:
                parse(lines[:row] + lines[row + 1:])
            except ValueError:
                caught += 1
                continue
            raise SystemExit('FAIL: missing line accepted')
    return caught


def decode(values):
    v = dict(zip(NAMES, values))
    typer = v['GICD_TYPER']
    return {
        'cpsr_mode': '0x%02x' % (v['CPSR'] & 0x1f),
        'boot_cpu_mpidr_aff': '0x%06x' % (v['MPIDR'] & 0xffffff),
        'actlr_smp': v['ACTLR'] >> 6 & 1,
        'nsacr_ns_smp': v['NSACR'] >> 18 & 1,
        'chip_id': '0x%02x' % (v['HIDREV'] >> 8 & 0xff),
        'mc_security_cfg0_bit0': v['MC_SECURITY_CFG0'] & 1,
        'pmc_toggle_start_busy': v['PWRGATE_TOGGLE'] >> 8 & 1,
        'pmc_cpu1_3_partitions_on': [v['PWRGATE_STATUS'] >> b & 1 for b in (9, 10, 11)],
        'pmc_cpu0_partition_on': v['PWRGATE_STATUS'] >> 14 & 1,
        'flow_cluster_lp': v['FLOW_CLUSTER'] & 1,
        'gicd_enable_this_view': v['GICD_CTLR'] & 1,
        'gic_cpu_interfaces': (typer >> 5 & 7) + 1,
        'gic_security_extensions': typer >> 10 & 1,
        'gic_lines': 32 * ((typer & 0x1f) + 1),
        'sgi_enabled_mask': '0x%04x' % (v['GICD_ISENABLER0'] & 0xffff),
        'boot_cpu_interface_mask': '0x%08x' % v['GICD_ITARGETSR0'],
        'launch_boot_interface_check': 'pass' if v['GICD_ITARGETSR0'] == 0x01010101 else 'CPU0 only',
        'gicc_enable_this_view': v['GICC_CTLR'] & 1,
        'gicc_pmr': '0x%02x' % (v['GICC_PMR'] & 0xff),
        'gicc_pending_intid': v['GICC_HPPIR'] & 0x3ff,
        'launch_preconditions': [dict(check=c, holds=bool(test(v))) for c, test, _ in PRECONDITIONS],
    }


def parse(text):
    values = []
    for want in LINES:
        pattern = re.escape(want).replace(r'\{\}', '([0-9a-fA-F]{8})')
        m = next((re.fullmatch(pattern, line.strip()) for line in text if re.fullmatch(pattern, line.strip())),
                 None)
        need(m is not None, 'line missing from transcription: ' + want)
        values += [int(x, 16) for x in m.groups()]
    total = next((re.fullmatch(r'end result=read sum=([0-9a-fA-F]{8})', line.strip()) for line in text
                  if line.strip().startswith('end result=')), None)
    need(total is not None and int(total[1], 16) == checksum(values), 'checksum does not match the values')
    return values


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--decode', metavar='FILE', help='transcribed screen lines, one per line')
    args = ap.parse_args()
    if args.decode:
        values = parse(Path(args.decode).read_text().splitlines())
        print(json.dumps(dict(values={n: '0x%08x' % x for n, x in zip(NAMES, values)},
                              meaning=decode(values)), indent=2))
        return
    need(sha(IMAGE) == IMAGE_SHA and sha(NM) == NM_SHA, 'published image or map changed')
    need(sha(HERE.parent / 'cpu-mp-field/replay.py') == MP_REPLAY_SHA, 'cpu-mp-field/replay.py changed')
    p = Packed(IMAGE, NM)
    need(p.digest == IMAGE_SHA, 'packed digest')
    cases = []
    for label, values in FIXTURES.items():
        text = check(Run(p, values).go(), values, label)
        cases.append(dict(fixture=label, screen=text, decoded=decode(values)))
    result = dict(
        schema='mocha-board-facts-replay/1',
        status='Host replay of the published image bytes. No device was touched; values are synthetic.',
        image=dict(path=str(IMAGE.relative_to(ROOT)), sha256=IMAGE_SHA, map_sha256=NM_SHA,
                   reader='0x%08x' % p.sym('mocha_board_facts'), observer='0x%08x' % p.sym('mocha_show_facts')),
        reads=[dict(register=n, address='0x%08x' % a) for n, a in MMIO],
        cp15_reads=['CPSR (MRS)'] + [f'{n} (MRC p15,{k[0]},c{k[1]},c{k[2]},{k[3]})' for n, k in CP15],
        checks=['exactly the 21 loads above, in order, 32-bit each', 'no peripheral write',
                'CPSR then MIDR, MPIDR, SCTLR, ACTLR, NSACR read; no CP15 write',
                'the reader stores only into out[27]',
                'the reading line is printed and flushed first; all 27 reads follow before any other output',
                'screen text and checksum equal the fixture', 'video_sync_all then udelay(30000000) last'],
        cases=cases,
        negative_controls=negative_controls(p),
        decoder_perturbations=decoder_checks(),
        transcription_errors_rejected=transcription_checks(),
        unicorn=uc.__version__)
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        need(RESULT.is_file() and RESULT.read_text() == text, 'replay.json differs')
        print('OK: %d fixtures, %d negative controls caught, %d decoder rows, %d transcription errors '
              'rejected; image %s' % (len(cases), len(result['negative_controls']),
                                      len(result['decoder_perturbations']),
                                      result['transcription_errors_rejected'], IMAGE_SHA[:16]))
    elif args.write:
        need(not RESULT.exists(), 'replay.json exists')
        RESULT.open('x').write(text)
        print('wrote', RESULT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
