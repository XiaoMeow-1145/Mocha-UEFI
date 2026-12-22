#!/usr/bin/python3 -B
"""Offline replay of the linked GPU facts observer; nothing touches a device.

build.py links the observer into the identity control firmware and calls
replay_all() with the linked firmware.bin and its symbol table. The linked
mocha_show_gpu_facts() and mocha_gpu_facts() run in Unicorn (Cortex-A15).
Peripheral pages are callbacks that return fixture values and record every
access. puts, printf, video_sync_all, udelay, i2c_get_chip_for_busnum and
dm_i2c_reg_read are recorded stubs; executing any other code is a failure.

For each synthetic fixture (NOT a prediction) the checks are:
  - exactly the six designed 32-bit loads, in order, and no peripheral write;
  - the reader stores only into its out[]; the observer only into its stack;
  - one chip lookup: bus 0, address 0x58, one offset byte, as
    board/xiaomi/mocha/mocha.c pin_mux_mmc() does;
  - PMIC reads 0x44 0x28 0x2b 0x2b 0x28 0x44 in that order, on the device
    that lookup returned, ending at the first failure, none if it failed;
  - each "reading" line is printed and flushed before the reads it announces;
  - the screen text and checksum match the fixture; the 30 s delay follows
    the last flush.

--decode FILE turns a transcription of the printed lines into the values and
what they mean, with the decoders of ../gpu-pwr-clock and ../gpu-smps45-state
built for this host. --selftest runs the decoder and transcription checks.
"""
import argparse
import ctypes
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
PWR, SMPS = TRIAD / 'gpu-pwr-clock', TRIAD / 'gpu-smps45-state'
DECODERS = {
    PWR / 'decode.c': '2ba6f1a7c59ffcf3a74ed3996903d74b806f92d6a727fedb016912d9a32f2181',
    PWR / 'decode.h': '53e07da6f6a5172383e49ba9b7ac55875b7839ea3f0243ec8f0aefe4f82829fa',
    SMPS / 'state.c': 'ec4260fd13d3e553e68984a3f3a015f2a8489028e2856f5f72ab4c8095dc4787',
    SMPS / 'state.h': 'a6488cd3fe3ac3ee92a7fbed9e5b0160a3e623acb460c63d6a0f64886df4be03',
}

MMIO = [('PMC_GPU_RG_CNTRL_0', 0x7000e6d4), ('CLK_OUT_ENB_X', 0x60006280), ('RST_DEVICES_X', 0x6000628c),
        ('PLLP_OUTC', 0x6000667c), ('MC_CLIENT_HOTRESET_CTRL_1', 0x70019970),
        ('MC_CLIENT_HOTRESET_STAT_1', 0x70019974)]
PMIC_REGS = (0x44, 0x28, 0x2b, 0x2b, 0x28, 0x44)
NAMES = [n for n, _ in MMIO] + ['PMIC_CHIP', 'R44', 'R28', 'R2B', 'R2B_AGAIN', 'R28_AGAIN', 'R44_AGAIN']
NOT_READ = 0x80000000
BUS, CHIP, OFFSET_LEN = 0, 0x58, 1
PAGES = sorted({a & ~0xfff for _, a in MMIO})
STACK, SENTINEL, DEVICE = 0x10000000, 0x10100000, 0x0d0c0b00
STUBS = ('puts', 'printf', 'video_sync_all', 'udelay', 'i2c_get_chip_for_busnum', 'dm_i2c_reg_read')
HEAD = ['', 'Mocha R7 | GPU facts before Windows (read only)', 'reading 6 registers', 'begin schema=gpu-facts/1']
BODY = ['pmc gpu_rg={}', 'car enb_x={} rst_x={} pllp_outc={}', 'mc hotrst_ctrl1={} hotrst_stat1={}',
        'reading PMIC 0x58 on I2C bus 0', 'pmic chip={}', 'pmic r44={} r28={} r2b={}', 'pmic r2b={} r28={} r44={}']
TAIL = 'Mocha R7 | read only | Windows continues in 30 seconds'
ENODEV, ETIMEDOUT, EREMOTEIO = 19, 110, 121


class Failure(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Failure(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def u32(v):
    return v & 0xffffffff


def checksum(values):
    s = 0
    for v in values:
        s = ((s << 1 | s >> 31) & 0xffffffff) ^ v
    return s


def screen(values):
    it = iter('%08x' % v for v in values)
    body = [line.format(*(next(it) for _ in range(line.count('{}')))) for line in BODY]
    return HEAD + body + ['end result=read sum=%08x' % checksum(values), TAIL]


def printed(sc):
    """The 13 values the observer prints for a fixture."""
    pmic = [NOT_READ] * len(PMIC_REGS)
    if sc['chip'] == 0:
        for i, v in enumerate(sc['pmic']):
            pmic[i] = u32(v)
    return list(sc['mmio']) + [u32(sc['chip'])] + pmic


DISTINCT = [0xb0000000 | i << 16 | i * 0x111 for i in range(len(MMIO))]
# Synthetic values: distinct per field so a misplaced value is visible. NOT predictions.
SCENARIOS = [
    dict(name='distinct', mmio=DISTINCT, chip=0, pmic=[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]),
    dict(name='complement', mmio=[u32(~v) for v in DISTINCT], chip=0, pmic=[0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa]),
    dict(name='zero', mmio=[0] * len(MMIO), chip=0, pmic=[0] * len(PMIC_REGS)),
    dict(name='chip lookup fails (-ENODEV)', mmio=DISTINCT, chip=-ENODEV, pmic=[]),
    *(dict(name=f'PMIC read {k} fails (-EREMOTEIO)', mmio=DISTINCT, chip=0,
           pmic=[0x10 + i for i in range(k)] + [-EREMOTEIO]) for k in range(len(PMIC_REGS))),
]


class Linked:
    """Code and read-only data of a linked firmware.bin, below the RAM disk."""

    def __init__(self, firmware_bin, nm_text):
        rows = [(int(p[0], 16), p[1], p[2]) for p in (line.split() for line in nm_text.splitlines()) if len(p) == 3]
        self.count = {}
        self.sym = {}
        for a, _, n in rows:
            self.count[n] = self.count.get(n, 0) + 1
            self.sym.setdefault(n, a)
        start, low = self.addr('_start'), self.addr('diagnostic_media')
        data = Path(firmware_bin).read_bytes()
        need(len(data) >= low - start, 'linked image extent')
        self.base, self.head = start, data[:low - start]
        self.text = sorted({(a, n) for a, t, n in rows if t in 'tTW'})
        self.starts = sorted({a for a, _ in self.text})

    def addr(self, name):
        need(self.count.get(name) == 1, f'symbol {name} not unique: {self.count.get(name)}')
        return self.sym[name]

    def span(self, name):
        lo = self.addr(name)
        later = [a for a in self.starts if a > lo]
        need(later and later[0] < self.base + len(self.head), 'no symbol after ' + name)
        return lo, later[0]

    def reader_span(self):
        lo = self.addr('mocha_gpu_facts')
        words = struct.iter_unpack('<I', self.head[lo - self.base:lo - self.base + 0x100])
        rets = [i for i, (w,) in enumerate(words) if w == 0xe12fff1e]
        need(rets, 'reader return not found')
        return lo, lo + 4 * (rets[0] + 1)

    def function_at(self, pc):
        best = None
        for a, n in self.text:
            if a > pc:
                break
            best = n
        return best


class Run:
    def __init__(self, linked, sc):
        self.l, self.sc = linked, sc
        self.reads, self.events, self.text, self.faults, self.i2c = [], [], [], [], []
        self.values = dict(zip((a for _, a in MMIO), sc['mmio']))
        m = self.m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        m.mem_map(linked.base, (len(linked.head) + 0xfff) & ~0xfff, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(linked.base, linked.head)
        m.mem_map(STACK, 0x10000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        m.mem_map(SENTINEL, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for page in PAGES:
            m.mmio_map(page, 0x1000, self.mmio_read, page, self.mmio_write, page)
        self.observer = linked.span('mocha_show_gpu_facts')
        self.reader = linked.reader_span()
        self.stubs = {linked.addr(n): getattr(self, 'stub_' + n) for n in STUBS}
        m.hook_add(uc.UC_HOOK_CODE, self.code)
        m.hook_add(uc.UC_HOOK_MEM_WRITE, self.store, begin=STACK, end=STACK + 0xffff)
        m.reg_write(arm.UC_ARM_REG_SP, STACK + 0x8000)
        m.reg_write(arm.UC_ARM_REG_LR, SENTINEL)
        m.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
        self.out = None

    def go(self):
        try:
            self.m.emu_start(self.observer[0], SENTINEL, count=20000)
        except uc.UcError as exc:
            self.faults.append(f'unicorn: {exc} at 0x{self.m.reg_read(arm.UC_ARM_REG_PC):08x}')
        if self.m.reg_read(arm.UC_ARM_REG_PC) != SENTINEL and not self.faults:
            self.faults.append('observer did not return')
        return self

    def fault(self, message):
        self.faults.append(message)
        self.m.emu_stop()

    def reg(self, n):
        return self.m.reg_read(getattr(arm, 'UC_ARM_REG_R%d' % n))

    def string(self, address):
        data = bytes(self.m.mem_read(address, 128))
        return data[:data.index(b'\0')].decode('ascii')

    def stub_puts(self):
        self.events.append(('puts',))
        self.text.append(self.string(self.reg(0)))

    def stub_printf(self):
        fmt = self.string(self.reg(0))
        if not (fmt.count('%') <= 3 and fmt.count('%') == fmt.count('%08x')):
            return self.fault('unexpected format ' + fmt)
        args = iter(self.reg(i) for i in (1, 2, 3))
        self.events.append(('printf',))
        self.text.append(re.sub('%08x', lambda _: '%08x' % next(args), fmt))

    def stub_video_sync_all(self):
        self.events.append(('video_sync_all',))

    def stub_udelay(self):
        self.events.append(('udelay', self.reg(0)))

    def stub_i2c_get_chip_for_busnum(self):
        bus, address, offset_len, devp = (self.reg(i) for i in range(4))
        self.i2c.append(('chip', bus, address, offset_len))
        self.events.append(('chip',))
        if not STACK <= devp <= STACK + 0x10000 - 4:
            return self.fault(f'device pointer 0x{devp:08x} outside the stack')
        if self.sc['chip'] == 0:
            self.m.mem_write(devp, struct.pack('<I', DEVICE))
        self.m.reg_write(arm.UC_ARM_REG_R0, u32(self.sc['chip']))

    def stub_dm_i2c_reg_read(self):
        k = sum(1 for e in self.i2c if e[0] == 'read')
        self.i2c.append(('read', self.reg(0), self.reg(1)))
        self.events.append(('pmic',))
        if k >= len(self.sc['pmic']):
            return self.fault(f'PMIC read {k} after a failure or beyond the six')
        self.m.reg_write(arm.UC_ARM_REG_R0, u32(self.sc['pmic'][k]))

    def code(self, m, pc, size, _):
        if pc in self.stubs:
            self.stubs[pc]()
            m.reg_write(arm.UC_ARM_REG_PC, m.reg_read(arm.UC_ARM_REG_LR))
            return
        if self.observer[0] <= pc < self.observer[1]:
            return
        if self.reader[0] <= pc < self.reader[1]:
            if self.out is None:
                self.out = m.reg_read(arm.UC_ARM_REG_R0)
            return
        self.fault(f'code outside the observer at 0x{pc:08x} ({self.l.function_at(pc)})')

    def mmio_read(self, m, off, size, page):
        address = page + off
        self.reads.append((address, size))
        self.events.append(('read',))
        if address not in self.values or size != 4:
            self.fault(f'unexpected read 0x{address:08x}/{size}')
            return 0
        return self.values[address]

    def mmio_write(self, m, off, size, value, page):
        self.fault(f'peripheral write 0x{page + off:08x}={value:#x}')

    def store(self, m, access, address, size, value, _):
        pc = m.reg_read(arm.UC_ARM_REG_PC)
        if self.reader[0] <= pc < self.reader[1]:
            if self.out is None or not (self.out <= address and address + size <= self.out + 4 * len(MMIO)):
                self.fault(f'reader store outside out[] at 0x{address:08x}')


def expected_events(sc):
    k = 0 if sc['chip'] else len(sc['pmic'])
    return (['puts', 'puts', 'video_sync_all'] + ['read'] * len(MMIO) +
            ['puts', 'printf', 'printf', 'printf', 'puts', 'video_sync_all', 'chip'] + ['pmic'] * k +
            ['printf'] * 4 + ['puts', 'video_sync_all', 'udelay'])


def check(run, sc):
    label = sc['name']
    need(not run.faults, f'{label}: {run.faults}')
    need(run.reads == [(a, 4) for _, a in MMIO], f'{label}: read sequence {run.reads}')
    calls = [('chip', BUS, CHIP, OFFSET_LEN)]
    if sc['chip'] == 0:
        calls += [('read', DEVICE, r) for r in PMIC_REGS[:len(sc['pmic'])]]
    need(run.i2c == calls, f'{label}: I2C calls {run.i2c}')
    need([e[0] for e in run.events] == expected_events(sc), f'{label}: event order {run.events}')
    need(run.events[-1] == ('udelay', 30_000_000), f'{label}: tail {run.events[-1]}')
    values = printed(sc)
    text = ''.join(run.text).split('\n')
    need(text[-1] == '' and text[:-1] == screen(values), f'{label}: screen text differs: {text}')
    return dict(fixture=label, mmio_reads=len(run.reads), i2c_calls=len(run.i2c),
                screen_lines=len(text) - 1, sum='%08x' % checksum(values))


def replay_all(firmware_bin, nm_text):
    linked = Linked(firmware_bin, nm_text)
    return [check(Run(linked, sc).go(), sc) for sc in SCENARIOS]


# ---------------------------------------------------------------------------
# Decoding a transcription


class PwrConfig(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint) for n in
                ('ClockEnable', 'DividerResetReleased', 'LocalOn', 'Override', 'Multiplier', 'Divisor')]


class Target(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint) for n in ('Base', 'Address', 'AddressBits', 'RegisterBytes')]


RESERVE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(Target))
READ_BYTE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_uint, ctypes.POINTER(ctypes.c_ubyte))
RELEASE = ctypes.CFUNCTYPE(None, ctypes.c_void_p)


class Ops(ctypes.Structure):
    _fields_ = [('Reserve', RESERVE), ('ReadByte', READ_BYTE), ('Release', RELEASE)]


class View(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint) for n in
                ('ActiveMode', 'StatusField', 'SleepMode', 'RoofFloor', 'Selector', 'DoubleRange', 'NominalUv')]


SMPS_RESULTS = ('SmpsObserved', 'SmpsInvalid', 'SmpsUnavailable', 'SmpsWrongTarget', 'SmpsReadFailed',
                'SmpsOtherTopology', 'SmpsChanged', 'SmpsNoSetpoint', 'SmpsReservedSelector',
                'SmpsOutsideBoardRange')


class Decoders:
    """The two pinned decoders, compiled for this host into a scratch directory."""

    def __init__(self, scratch):
        for path, digest in DECODERS.items():
            need(path.is_file() and not path.is_symlink() and sha(path) == digest, f'decoder changed: {path}')
        lib = Path(scratch) / 'gpu-facts-decoders.so'
        subprocess.run(['gcc', '-std=c11', '-O1', '-Wall', '-Werror', '-shared', '-fPIC', '-o', str(lib),
                        str(PWR / 'decode.c'), str(SMPS / 'state.c')], check=True)
        self.lib = ctypes.CDLL(str(lib))
        self.lib.MochaPwrDecode.argtypes = (ctypes.c_uint, ctypes.c_char_p, ctypes.c_uint, ctypes.POINTER(PwrConfig))
        self.lib.MochaSmps45Observe.argtypes = (ctypes.POINTER(Ops), ctypes.c_void_p, ctypes.POINTER(View))

    def pll_p_out5(self, word):
        cfg = PwrConfig()
        ok = self.lib.MochaPwrDecode(0x67c, struct.pack('<I', word), 4, ctypes.byref(cfg))
        need(ok == 1, 'PLLP_OUTC decoder refused the word')
        return {n: getattr(cfg, n) for n, _ in PwrConfig._fields_}

    def smps45(self, pmic):
        """Feeds the printed bytes, in order, to MochaSmps45Observe; a failure stops it."""
        state = dict(reads=0, releases=0, reserved=0)

        def reserve(_, target):
            state['reserved'] += 1
            target.contents.Base, target.contents.Address = 0x7000d000, CHIP
            target.contents.AddressBits, target.contents.RegisterBytes = 7, 1
            return 1

        def read_byte(_, reg, out):
            k = state['reads']
            state['reads'] += 1
            if k >= len(pmic) or reg != PMIC_REGS[k] or pmic[k] > 0xff:
                return 0
            out[0] = pmic[k]
            return 1

        def release(_):
            state['releases'] += 1

        ops = Ops(RESERVE(reserve), READ_BYTE(read_byte), RELEASE(release))
        view = View()
        result = self.lib.MochaSmps45Observe(ctypes.byref(ops), None, ctypes.byref(view))
        need(state['reserved'] == state['releases'] == 1, 'SMPS45 reservation not released once')
        return dict(result=SMPS_RESULTS[result], bytes_used=state['reads'],
                    view={n: getattr(view, n) for n, _ in View._fields_})


def pmic_fields(pmic):
    """Raw bit fields of the bytes that were read, for reading only; the state rows use MochaSmps45Observe."""
    got = {n: v for n, v in zip(('r44', 'r28', 'r2b', 'r2b_again', 'r28_again', 'r44_again'), pmic) if v <= 0xff}
    out = {}
    if 'r44' in got:
        out['smps457_combined_bit5'] = got['r44'] >> 5 & 1
    if 'r28' in got:
        out.update(active_bits_1_0=got['r28'] & 3, sleep_bits_3_2=got['r28'] >> 2 & 3,
                   status_bits_5_4=got['r28'] >> 4 & 3, roof_floor_bit6=got['r28'] >> 6 & 1)
    if 'r2b' in got:
        out.update(selector_bits_6_0=got['r2b'] & 0x7f, range_x2_bit7=got['r2b'] >> 7)
    out['second_sample_equal'] = {a: got[a] == got[b] if a in got and b in got else None
                                  for a, b in (('r44', 'r44_again'), ('r28', 'r28_again'), ('r2b', 'r2b_again'))}
    return out


def errno_text(v):
    return '-%d' % (0x100000000 - v) if v >= 0xfffff001 else '0x%08x' % v


def validate(values):
    chip, pmic = values[len(MMIO)], values[len(MMIO) + 1:]
    if chip:
        need(chip >= 0xfffff001, 'chip code is neither 0 nor a negative errno')
        need(all(v == NOT_READ for v in pmic), 'PMIC values after a failed chip lookup')
        return
    failed = False
    for v in pmic:
        if failed:
            need(v == NOT_READ, 'PMIC value after a failed read')
        elif v >= 0xfffff001:
            failed = True
        else:
            need(v <= 0xff, 'PMIC value is neither a byte nor a negative errno')


def parse(lines):
    lines = [x.strip() for x in lines if x.strip()]
    need('begin schema=gpu-facts/1' in lines, 'no "begin schema=gpu-facts/1" line')
    at = lines.index('begin schema=gpu-facts/1')
    body = lines[at + 1:at + 2 + len(BODY)]
    need(len(body) == len(BODY) + 1, 'lines missing after begin')
    values = []
    for template, line in zip(BODY, body):
        pattern = '([0-9a-fA-F]{8})'.join(re.escape(part) for part in template.split('{}'))
        m = re.fullmatch(pattern, line)
        need(m, f'line does not match "{template}": {line}')
        values += [int(g, 16) for g in m.groups()]
    m = re.fullmatch(r'end result=read sum=([0-9a-fA-F]{8})', body[-1])
    need(m, 'end line missing or malformed: ' + body[-1])
    need(int(m.group(1), 16) == checksum(values), 'checksum differs: a value was misread or mistyped')
    validate(values)
    return values


# Each row names the field and value that, alone, make it false.
STATE = [
    ('SMPS45 configured on (0x28 ACTIVE, bits 1:0, not 0)', lambda d: d['smps45_view'] and
     d['smps45_view']['ActiveMode'] != 0, ('R28', 0x10)),
    ('SMPS45 status on (0x28 STATUS, bits 5:4, not 0)', lambda d: d['smps45_view'] and
     d['smps45_view']['StatusField'] != 0, ('R28', 0x01)),
    ('GPU rail clamp released (PMC_GPU_RG_CNTRL_0 bit 0 = 0)', lambda d: d['values']['PMC_GPU_RG_CNTRL_0'] & 1 == 0,
     ('PMC_GPU_RG_CNTRL_0', 1)),
    ('gpu_ref clock enabled (CLK_OUT_ENB_X bit 24 = 1)', lambda d: d['values']['CLK_OUT_ENB_X'] >> 24 & 1 == 1,
     ('CLK_OUT_ENB_X', 0)),
    ('GPU out of reset (RST_DEVICES_X bit 24 = 0)', lambda d: d['values']['RST_DEVICES_X'] >> 24 & 1 == 0,
     ('RST_DEVICES_X', 1 << 24)),
    ('pll_p_out5 on (PLLP_OUTC bits 17 and 16 = 1)', lambda d: d['pll_p_out5']['LocalOn'] == 1,
     ('PLLP_OUTC', 0x00010000)),
    ('GPU memory client not held (MC_CLIENT_HOTRESET_CTRL_1 bit 2 = 0)',
     lambda d: d['values']['MC_CLIENT_HOTRESET_CTRL_1'] >> 2 & 1 == 0, ('MC_CLIENT_HOTRESET_CTRL_1', 4)),
]
BOOT0_ROWS = 5   # rail on (both), clamp released, gpu_ref on, out of reset


def decode(values, dec):
    v = dict(zip(NAMES, values))
    chip, pmic = values[len(MMIO)], values[len(MMIO) + 1:]
    d = dict(values={k: '%08x' % x for k, x in v.items()})
    d['values'] = v
    d['pll_p_out5'] = dec.pll_p_out5(v['PLLP_OUTC'])
    if chip:
        d['pmic'] = 'chip lookup failed: ' + errno_text(chip)
        d['smps45'], d['smps45_view'] = None, None
    else:
        failed = [i for i, x in enumerate(pmic) if x > 0xff]
        d['pmic'] = ('read %d (register 0x%02x) failed: %s' % (failed[0], PMIC_REGS[failed[0]],
                                                              errno_text(pmic[failed[0]]))
                     if failed else 'six bytes read')
        d['pmic_fields'] = pmic_fields(pmic)
        s = dec.smps45(pmic)
        d['smps45'] = s
        d['smps45_view'] = s['view'] if s['result'] == 'SmpsObserved' else None
    rows = []
    for label, test, _ in STATE:
        try:
            holds = test(d)
        except (KeyError, TypeError):
            holds = None
        rows.append(dict(check=label, holds=None if holds is None else bool(holds)))
    d['state'] = rows
    boot0 = rows[:BOOT0_ROWS]
    d['boot0_read_proposal'] = ('conditions hold: a BOOT_0 read may be proposed (own consent; not a safety proof)'
                                if all(r['holds'] for r in boot0) else
                                'not proposed: ' + '; '.join(r['check'] for r in boot0 if not r['holds']))
    d['values'] = {k: '%08x' % x for k, x in v.items()}
    return d


# Synthetic: every check holds. Not a prediction.
HOLDS = dict.fromkeys(NAMES, 0) | dict(CLK_OUT_ENB_X=1 << 24, PLLP_OUTC=0x00030000, R28=0x11, R28_AGAIN=0x11,
                                       R2B=0x3d, R2B_AGAIN=0x3d)


def decoder_checks(dec):
    base = [HOLDS[n] for n in NAMES]
    d = decode(base, dec)
    need(d['smps45']['result'] == 'SmpsObserved' and d['smps45']['view']['NominalUv'] == 1050000,
         'decoder: base SMPS45 sample')
    need(all(r['holds'] for r in d['state']) and d['boot0_read_proposal'].startswith('conditions hold'),
         'decoder: base fixture fails')
    out = []
    for i, (label, _, (field, value)) in enumerate(STATE):
        v = list(base)
        v[NAMES.index(field)] = value
        if field == 'R28':
            v[NAMES.index('R28_AGAIN')] = value
        rows = [r['holds'] for r in decode(v, dec)['state']]
        need(rows == [j != i for j in range(len(rows))], f'decoder: perturbing {field} flips {rows}')
        out.append(dict(check=label, perturbed=field, value='0x%08x' % value))
    # SMPS45 outcomes that leave both rail rows unknown.
    for label, change, result in [('combined SMPS457 rail', dict(R44=0x20, R44_AGAIN=0x20), 'SmpsOtherTopology'),
                                  ('control changed between samples', dict(R28_AGAIN=0x12), 'SmpsChanged'),
                                  ('no voltage setpoint', dict(R2B=0, R2B_AGAIN=0), 'SmpsNoSetpoint'),
                                  ('third read failed', dict(R2B=u32(-EREMOTEIO), R2B_AGAIN=NOT_READ,
                                                             R28_AGAIN=NOT_READ, R44_AGAIN=NOT_READ),
                                   'SmpsReadFailed')]:
        v = [(HOLDS | change)[n] for n in NAMES]
        validate(v)
        d = decode(v, dec)
        need(d['smps45']['result'] == result and d['state'][0]['holds'] is None and d['state'][1]['holds'] is None
             and d['boot0_read_proposal'].startswith('not proposed'), f'decoder: {label} gives {d["smps45"]}')
        need(d['pmic_fields']['active_bits_1_0'] == 1 and d['pmic_fields']['status_bits_5_4'] == 1,
             f'decoder: {label} loses the raw 0x28 fields')
        out.append(dict(check=label, smps45=result, rail_rows='unknown'))
    v = [(HOLDS | dict(PMIC_CHIP=u32(-ENODEV)) | dict.fromkeys(NAMES[len(MMIO) + 1:], NOT_READ))[n] for n in NAMES]
    validate(v)
    d = decode(v, dec)
    need(d['pmic'] == 'chip lookup failed: -19' and d['state'][0]['holds'] is None, 'decoder: failed lookup')
    out.append(dict(check='chip lookup failed', pmic=d['pmic'], rail_rows='unknown'))
    return out


def transcription_checks():
    """A transcribed screen parses back; any single wrong digit or missing line is rejected."""
    caught = missing = 0
    samples = [printed(sc) for sc in SCENARIOS] + [[HOLDS[n] for n in NAMES]]
    for values in samples:
        lines = screen(values)
        need(parse(lines) == values, 'transcription round trip')
        for row in range(len(HEAD), len(HEAD) + len(BODY) + 1):
            for col in [c for m in re.finditer('=([0-9a-f]{8})', lines[row]) for c in range(*m.span(1))]:
                bad = list(lines)
                bad[row] = lines[row][:col] + '%x' % (int(lines[row][col], 16) ^ 1) + lines[row][col + 1:]
                try:
                    parse(bad)
                except Failure:
                    caught += 1
                    continue
                raise SystemExit('FAIL: wrong digit accepted: ' + bad[row])
        for row in range(len(HEAD) - 1, len(HEAD) + len(BODY) + 1):
            try:
                parse(lines[:row] + lines[row + 1:])
            except Failure:
                missing += 1
                continue
            raise SystemExit('FAIL: missing line accepted: ' + lines[row])
    inconsistent = []
    for label, change in [('byte after a failed read', dict(R44=u32(-EREMOTEIO), R28=1)),
                          ('not-read marker before any failure', dict(R28=NOT_READ)),
                          ('value after a failed lookup', dict(PMIC_CHIP=u32(-ENODEV)))]:
        values = [(HOLDS | change)[n] for n in NAMES]
        try:
            parse(screen(values))
        except Failure as exc:
            inconsistent.append(dict(pattern=label, rejected_by=str(exc)))
            continue
        raise SystemExit('FAIL: inconsistent PMIC values accepted: ' + label)
    return dict(samples=len(samples), single_digit_errors_rejected=caught, missing_lines_rejected=missing,
                inconsistent_pmic_values=inconsistent)


def selftest():
    with tempfile.TemporaryDirectory(prefix='mocha-gpu-facts-decode-', dir='/var/tmp') as tmp:
        dec = Decoders(tmp)
        return dict(decoder=decoder_checks(dec), transcription=transcription_checks(),
                    decoders={str(p.relative_to(TRIAD)): d for p, d in DECODERS.items()})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--decode', metavar='FILE', help='transcription of the lines from begin to end')
    mode.add_argument('--selftest', action='store_true')
    args = ap.parse_args()
    if args.selftest:
        print(json.dumps(selftest(), indent=2))
        return
    values = parse(Path(args.decode).read_text().splitlines())
    with tempfile.TemporaryDirectory(prefix='mocha-gpu-facts-decode-', dir='/var/tmp') as tmp:
        print(json.dumps(decode(values, Decoders(tmp)), indent=2))


if __name__ == '__main__':
    try:
        main()
    except Failure as exc:
        raise SystemExit('FAIL: ' + str(exc))
