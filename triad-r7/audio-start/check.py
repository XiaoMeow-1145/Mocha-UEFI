#!/usr/bin/python3 -B
"""Host-only checks of the unsigned link whose stream begins at the start of the buffer, and a decoder for its records.
Signs, installs and boots nothing."""
import argparse
import importlib.util
import json
import struct
import sys
from hashlib import sha256
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'triad-r7/audio-contract'))

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

DIAG1 = ('audio-level-1', 'dc9307cf1956f3446bf9523139f0537883d715eaebf3fcce01b32c33dd5c5507')   # previous link
NEW = ('audio-start-3', '17336ec21b60a6f1c8ba221f3607ef781c300d7fefe5f8cd2f0218ed0495e7da')
D1_CHECK = 'triad-r7/audio-diag-1/check.py'
D1_PIN = 'b54b813c82e50f97bb1a3fe156d1543ce971e4cea32980b31a686b04e5cb53f7'
OLD_BYTES, RECORD_BYTES = 264, 264 + 4 * 22 + 4 * 18 + 4 * 12 + 4 * 13 + 4 * 4
PHASES = ('engine_started_or_resumed', 'progress_measured', 'amplifiers_unmuted', 'snapshot_taken')
ROUTE_NAMES = ('codec_1a', 'codec_1b', 'codec_1d', 'codec_28', 'codec_2b', 'codec_2f', 'codec_79', 'codec_71')
AMP_NAMES = ('status_after_latch', 'cf_controls_before_enable', 'status_before_enable', 'status_after_enable',
             'status_end_of_wait', 'wait_ms')   # wait_ms 501 means the 500 ms limit ran out
XFER_NAMES = ('what', 'i2c_1c_before', 'i2c_60_before', 'i2c_68_last', 'i2c_1c_after', 'i2c_60_after', 'status', 'rounds')
BUS_NAMES = ('car_010_before', 'car_004_before', 'pin_i2c1_a_before', 'pin_i2c1_b_before', 'gpio_c_before',
             'car_124_before', 'i2c_00', 'i2c_1c', 'i2c_68', 'i2c_64', 'i2c_6c', 'i2c_8c', 'i2c_5c', 'i2c_60',
             'i2c_20', 'i2c_1c_before_reset', 'i2c_1c_after_reset', 'i2c_00_after_reset', 'car_010_after', 'car_004_after')
PATHS = {0: 'not recorded', 1: 'the shared event could not be created', 2: 'waiting for the shared event failed',
         3: 'controller register 0x1c bit 8 (busy) still set after one controller reset',
         4: 'configuration load timed out', 5: 'FIFO flush timed out', 6: 'entered',
         8: 'entered after one controller reset cleared busy'}
BUS, EVENT, BUSY, WAIT_TIMEOUT = 7, 0x02001000, 0x80000011, 0x102


def load_d1():
    path = ROOT / D1_CHECK
    if sha256(path.read_bytes()).hexdigest() != D1_PIN:
        raise ValueError('unexpected ' + D1_CHECK)
    spec = importlib.util.spec_from_file_location('diag1_check', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def decode(raw, d1=None):
    """One 540-byte record -> named fields. Register meanings are not interpreted here."""
    d1 = d1 or load_d1()
    if len(raw) != RECORD_BYTES or raw[:4] != b'MDG7':
        raise ValueError('not a seventh-version MochaAud diagnostic record')
    original, size = ORIGINAL_DECODE or d1.decode, d1.RECORD_BYTES
    d1.RECORD_BYTES = OLD_BYTES            # the first 264 bytes keep the first version's layout
    try:
        out = original(b'MDG1' + raw[4:OLD_BYTES])
    finally:
        d1.RECORD_BYTES = size
    words = struct.unpack('<22I', raw[OLD_BYTES:OLD_BYTES + 88])
    more = struct.unpack('<18I', raw[OLD_BYTES + 88:OLD_BYTES + 160])
    amps = struct.unpack('<12I', raw[OLD_BYTES + 160:OLD_BYTES + 208])
    tail = struct.unpack('<13I', raw[OLD_BYTES + 208:OLD_BYTES + 260])
    phase = struct.unpack('<4I', raw[OLD_BYTES + 260:])
    out['bus_entry'] = dict(path=words[0], path_meaning=PATHS.get(words[0], '?'), wait_status='0x%08x' % words[1],
                            registers={n: '0x%08x' % v for n, v in zip(BUS_NAMES, words[2:])})
    def message(w):
        if not w[0]:
            return None
        one = {n: '0x%08x' % v for n, v in zip(XFER_NAMES, w)}
        one.update(what=dict(address='0x%02x' % (w[0] >> 8 & 0xff), register='0x%02x' % (w[0] & 0xff),
                             read=bool(w[0] & 0x10000), length=w[0] >> 20 & 0x3ff), rounds=w[7])
        return one
    out['transfers'] = dict(started=more[0], started_with_bit8_set=more[1],
                            first=message(more[2:10]), first_failed=message(more[10:18]))
    out['amplifiers'] = {
        side: {n: (None if not v >> 31 else v & 0xffff if n == 'wait_ms' else '0x%04x' % (v & 0xffff))
               for n, v in zip(AMP_NAMES, amps[i * 6:i * 6 + 6])} for i, side in enumerate(('left', 'right'))}
    out['codec_route'] = {n: '0x%08x' % v for n, v in zip(ROUTE_NAMES, tail[:8])}
    out['request_ms'] = tail[8] / 10000
    out['counts'] = dict(zip(('runs_from_stopped', 'runs_from_paused', 'pauses', 'stops'), tail[9:]))
    out['run_phases_ms'] = {n: v / 10000 for n, v in zip(PHASES, phase)}   # since the request began; RUN only
    return out


ORIGINAL_DECODE = None


def bus_cases(d1, boot, links, layout):
    """Run the linked MochaBusEnter of both links on the same inputs."""

    class Machine(d1.Machine):
        def __init__(self, link):
            super().__init__(link, layout)
            self.trace, self.kernel, self.pending, self.wait, self.clear_after = [], [], 0, 0, None
            self.reset_works = False
            self.delays = 0
            self.u.hook_add(UC_HOOK_MEM_WRITE, self.traced, begin=d1.MMIO, end=d1.MMIO + 0x1000 * d1.REGIONS - 1)

        def reg(self, region, offset, value):
            self.u.mem_write(d1.MMIO + region * 0x1000 + offset, struct.pack('<I', value))

        def traced(self, u, access, address, size, value, user):
            self.trace.append((address - d1.MMIO, value & 0xffffffff))
            if address - d1.MMIO == 0x300 and value & 0x1000 and self.reset_works:
                for offset in range(0, 0x90, 4):
                    self.reg(BUS, offset, 0)
            if address - d1.MMIO in (BUS * 0x1000 + 0x8c, BUS * 0x1000 + 0x5c):
                self.pending = address          # self-clearing controller bits

        def code(self, u, address, size, user):
            if self.pending:
                u.mem_write(self.pending, b'\0\0\0\0')
                self.pending = 0
            if address == d1.STOP:
                u.emu_stop()
                return
            name = self.names.get(address)
            if name in ('RtlCreateRegistryKey', 'RtlWriteRegistryValue'):
                return super().code(u, address, size, user)
            result = 0
            if name == 'KeWaitForSingleObject':
                boot.need(u.reg_read(UC_ARM_REG_R0) == EVENT, 'wait on something else')
                result = self.wait
            elif name == 'KeSetEvent':
                boot.need(u.reg_read(UC_ARM_REG_R0) == EVENT, 'release of something else')
            elif name == 'KeDelayExecutionThread':
                self.delays += 1
                if self.clear_after == self.delays:
                    self.reg(BUS, 0x1c, 0)
            elif name == 'IoCreateSynchronizationEvent':
                result = 0
            elif name not in ('KeStallExecutionProcessor', 'RtlInitUnicodeString'):
                raise ValueError('unexpected kernel call %r' % name)
            if name != 'KeStallExecutionProcessor':
                self.kernel.append(name)
            u.reg_write(UC_ARM_REG_R0, result)

    def enter(link, *, lock=EVENT, wait=0, busy=None, clear_after=None, reset_works=False):
        m = Machine(link)
        m.u.mem_write(d1.HW + 13 * 4, struct.pack('<I', lock))
        m.wait, m.clear_after, m.reset_works = wait, clear_after, reset_works
        if busy is not None:
            m.reg(BUS, 0x1c, busy)
        if 'MochaDiagBegin' in m.fn:
            m.call('MochaDiagBegin')
        m.call('MochaBusEnter', d1.HW)
        status = m.u.reg_read(UC_ARM_REG_R0)
        record = None
        if link is links['new']:
            m.registry = []
            m.board(carBytes=0x500)
            m.call('MochaDiagSave', d1.HW, 1, 3, status)
            record = decode([e for e in m.registry if e[0] == 'write'][0][5], d1)['bus_entry']
        return status, m.trace, m.kernel, record

    RESET = [(0x300, 0x1000), (0x304, 0x1000)]
    out = {}
    for label, args, want_status, want_path, same in [
            ('entered', {}, 0, 6, True),
            ('busy_cleared_by_reset', dict(busy=0x100, reset_works=True), 0, 8, True),
            ('busy_survives_reset', dict(busy=0x100), BUSY, 3, True),
            ('wait_times_out', dict(wait=WAIT_TIMEOUT), BUSY, 2, True),
            ('event_cannot_be_created', dict(lock=0), 0xc00000a3, 1, True)]:
        old = enter(links['old'], **args)
        new = enter(links['new'], **args)
        boot.need(new[0] == want_status, label + ': status')
        strip = lambda calls: [c for c in calls if c != 'KeDelayExecutionThread']
        if same:
            boot.need(old[0] == new[0] and old[1] == new[1] and strip(old[2]) == strip(new[2]),
                      label + ': differs from the previous link')
        record = new[3]
        boot.need(record['path'] == want_path, label + ': path %r' % record)
        out[label] = dict(status='0x%08x' % new[0], register_writes=len(new[1]), record=record,
                          previous_link_status='0x%08x' % old[0])
    normal = enter(links['new'])[1]
    cleared, stuck = enter(links['new'], busy=0x100, reset_works=True), enter(links['new'], busy=0x100)
    # The only added device writes are the reset pair, placed right after the first five set-up writes.
    # After the reset the controller's own registers start from zero, so read-modify-write
    # values inside the controller differ; the places written, their order, and every value
    # written outside the controller must not.
    expected = normal[:5] + RESET + normal[5:]
    outside = lambda trace: [(a, v) for a, v in trace if a >> 12 != BUS]
    boot.need([a for a, _ in cleared[1]] == [a for a, _ in expected] and outside(cleared[1]) == outside(expected),
              'busy-then-reset path writes something unexpected')
    boot.need([(a & 0xfff, v) for a, v in cleared[1] if a >> 12 == BUS] ==
              [(0x64, 0), (0x6c, 0x00190001), (0x00, 0xc00), (0x20, 4), (0x8c, 1), (0x5c, 3)],
              'controller configuration after reset')
    boot.need(stuck[1] == normal[:5] + RESET and stuck[2][-1] == 'KeSetEvent', 'still-busy path must stop and release the lock')
    r = out['busy_cleared_by_reset']['record']['registers']
    boot.need((r['i2c_1c'], r['i2c_1c_before_reset'], r['i2c_1c_after_reset'], r['i2c_00_after_reset']) ==
              ('0x00000100', '0x00000100', '0x00000000', '0x00000000'), 'reset readings')
    r = out['busy_survives_reset']['record']['registers']
    boot.need(r['i2c_1c_after_reset'] == '0x00000100', 'reset readings when busy survives')
    boot.need(out['wait_times_out']['register_writes'] == 0, 'wait failure')
    return out


def transfer_cases(d1, boot, links, layout):
    """Run the linked I2C message routine of both links against a small model of the controller.

    The model: 0x68 bits clear when written with 1; once the expected number of words has been
    written to 0x50 the chosen outcome appears in 0x68 (and, for a read that is acknowledged,
    the data words in 0x54 with their count in 0x60); 0x1c bit 8 either stays clear or reads as
    set whenever the controller is configured, as in the field record.
    """
    B = d1.MMIO + BUS * 0x1000
    OUTCOME = dict(ack=0x80, no_ack=0x08, arbitration=0x04, silent=None)

    class Wire(d1.Machine):
        def __init__(self, link, stuck, outcome, expect, data=b'', fifo=0x80):
            super().__init__(link, layout)
            self.trace, self.todo, self.sent, self.payload = [], [], 0, []
            self.stuck, self.outcome, self.expect, self.fifo = stuck, outcome, expect, fifo
            self.rx = [int.from_bytes(data[i:i + 4].ljust(4, b'\0'), 'little') for i in range(0, len(data), 4)]
            for offset in range(0, 0x90, 4):
                self.put(offset, 0)
            self.put(0x1c, 0x100 if stuck else 0)
            self.put(0x60, fifo)
            base = link['pe'].OPTIONAL_HEADER.ImageBase
            self.u.hook_add(UC_HOOK_CODE, self.step, begin=base, end=base + len(link['blob']) * 2)
            self.u.hook_add(UC_HOOK_MEM_WRITE, self.traced, begin=d1.MMIO, end=d1.MMIO + 0x1000 * d1.REGIONS - 1)
            self.u.hook_add(UC_HOOK_MEM_READ, self.popped, begin=B + 0x54, end=B + 0x57)

        def put(self, offset, value):
            self.u.mem_write(B + offset, struct.pack('<I', value))

        def get(self, offset):
            return struct.unpack('<I', self.u.mem_read(B + offset, 4))[0]

        def i2c(self, *_):              # the real routine runs here, not the first version's stand-in
            pass

        def step(self, *_):
            while self.todo:
                self.put(*self.todo.pop(0))

        def traced(self, u, access, address, size, value, user):
            value &= 0xffffffff
            self.trace.append((address - d1.MMIO, value))
            if address - d1.MMIO == 0x300 and value & 0x1000:      # controller reset
                self.todo += [(offset, 0) for offset in range(0, 0x90, 4)]
                self.sent = -10 ** 6
            offset = address - B
            if offset == 0x68:
                self.todo.append((0x68, self.get(0x68) & ~value))
            elif offset in (0x8c, 0x5c):
                self.todo.append((offset, 0))
            elif offset == 0x00:
                self.todo += [(0x1c, 0x100 if self.stuck else 0), (0x60, 0x80)]
            elif offset == 0x50:
                self.sent += 1
                if self.sent > 3:
                    self.payload.append(value)
                if self.sent == self.expect and OUTCOME[self.outcome] is not None:
                    self.todo.append((0x68, OUTCOME[self.outcome]))
                    if self.outcome == 'ack' and self.rx:
                        self.todo += [(0x54, self.rx[0]), (0x60, 0x80 | len(self.rx))]

        def popped(self, *_):
            if self.rx:
                self.rx.pop(0)
                self.todo += [(0x60, 0x80 | len(self.rx))] + ([(0x54, self.rx[0])] if self.rx else [])

        def code(self, u, address, size, user):
            self.step()
            if address == d1.STOP:
                u.emu_stop()
                return
            name = self.names.get(address)
            if name in ('RtlCreateRegistryKey', 'RtlWriteRegistryValue'):
                return super().code(u, address, size, user)
            if name not in ('KeStallExecutionProcessor', 'KeDelayExecutionThread'):
                raise ValueError('unexpected kernel call %r' % name)
            u.reg_write(UC_ARM_REG_R0, 0)

        def run(self, name, *args, stack=()):
            u = self.u
            sp = d1.STACK + 0x8000
            u.mem_write(sp, b''.join(struct.pack('<I', v) for v in stack) or b'\0')
            u.reg_write(UC_ARM_REG_SP, sp)
            u.reg_write(UC_ARM_REG_LR, d1.STOP | 1)
            for reg, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), (*args, 0, 0, 0, 0)):
                u.reg_write(reg, value)
            u.emu_start(self.fn[name] | 1, 0, count=8000000)
            boot.need(u.reg_read(UC_ARM_REG_PC) == d1.STOP, name + ' did not return')
            return u.reg_read(UC_ARM_REG_R0)

    BUF = d1.HW + 0x8000

    def message(link, *, stuck, outcome, write=None, fifo=0x80):
        data = bytes([0xa5, 0x3c])
        expect = 3 + (len(write) + 1 + 3) // 4 if write else 7
        m = Wire(link, stuck, outcome, expect, b'' if write else data, fifo)
        if 'MochaDiagBegin' in m.fn:
            m.run('MochaDiagBegin')
        if write:
            m.u.mem_write(BUF, write)
            status = m.run('MochaBusPut', d1.HW, 0x34, 0x06, BUF, stack=(len(write),))
            got = None
        else:
            m.u.mem_write(BUF, b'\xee\xee')
            status = m.run('MochaBusGet', d1.HW, 0x34, 0x03, BUF, stack=(2,))
            got = bytes(m.u.mem_read(BUF, 2))
        trace, payload = list(m.trace), list(m.payload)
        record = None
        if link is links['new']:
            m.registry = []
            m.board(carBytes=0x500)
            m.run('MochaDiagSave', d1.HW, 1, 3, status)
            record = decode([e for e in m.registry if e[0] == 'write'][0][5], d1)['transfers']
        return dict(status=status, trace=trace, got=got, payload=payload, record=record)

    NO_DEVICE, IO_ERROR, TIMEOUT, NOT_READY = 0xc000000e, 0xc0000185, 0xc00000b5, 0xc00000a3
    out = {}
    for label, args, want, previous, same in [
            ('read_acknowledged_bit8_clear', dict(stuck=False, outcome='ack'), 0, 0, True),
            ('read_acknowledged_bit8_set', dict(stuck=True, outcome='ack'), 0, None, True),
            ('write_acknowledged_bit8_set', dict(stuck=True, outcome='ack', write=b'\x60\x00'), 0, None, True),
            ('no_acknowledge_bit8_clear', dict(stuck=False, outcome='no_ack'), NO_DEVICE, NO_DEVICE, True),
            ('no_acknowledge_bit8_set', dict(stuck=True, outcome='no_ack'), NO_DEVICE, None, True),
            ('arbitration_lost_bit8_set', dict(stuck=True, outcome='arbitration'), IO_ERROR, None, True),
            ('nothing_happens_bit8_set', dict(stuck=True, outcome='silent'), TIMEOUT, None, True),
            ('fifo_not_idle', dict(stuck=False, outcome='ack', fifo=0), NOT_READY, NOT_READY, True)]:
        old, new = message(links['old'], **args), message(links['new'], **args)
        previous = want if previous is None else previous
        boot.need(new['status'] == want and old['status'] == previous, label + ': status %08x / %08x' % (new['status'], old['status']))
        if same:
            boot.need(old['trace'] == new['trace'] and old['got'] == new['got'], label + ': differs from the previous link')
        else:
            boot.need(old['trace'] == [], label + ': the previous link wrote before refusing')
        r = new['record']
        boot.need(r['started'] == 1 and r['started_with_bit8_set'] == int(args['stuck']), label + ': counts')
        boot.need(r['first']['status'] == '0x%08x' % want and r['first']['what']['address'] == '0x34', label + ': first message')
        boot.need((r['first_failed'] is None) == (want == 0), label + ': failed message slot')
        if want and r['first_failed']:
            boot.need(r['first_failed'] == r['first'], label + ': the two slots disagree')
        out[label] = dict(status='0x%08x' % want, previous_link_status='0x%08x' % previous,
                          register_writes=len(new['trace']), record=r)
        new['label'] = label
        out[label]['_'] = new
    clear, stuck = out['read_acknowledged_bit8_clear']['_'], out['read_acknowledged_bit8_set']['_']
    boot.need(clear['got'] == stuck['got'] == bytes([0xa5, 0x3c]), 'read data')
    boot.need(clear['trace'] == stuck['trace'], 'bit 8 changes what is written for a message')
    wire = 0x34 << 1
    boot.need([v for a, v in clear['trace'] if a == BUS * 0x1000 + 0x50][1:3] == [0, wire | 1 << 16] and
              clear['payload'][0] == 0x03 and clear['payload'][-1] == (wire | 1 << 19 | 1 << 17), 'read message shape')
    boot.need(out['write_acknowledged_bit8_set']['_']['payload'] == [0x00006006], 'write payload (register, then data)')
    for label in ('no_acknowledge_bit8_set', 'arbitration_lost_bit8_set', 'nothing_happens_bit8_set'):
        boot.need((0x300, 0x1000) in out[label]['_']['trace'], label + ': a failed message must reset the controller')
    boot.need(out['nothing_happens_bit8_set']['record']['first']['rounds'] == 24000, 'polling limit')
    boot.need(out['fifo_not_idle']['register_writes'] == 0, 'a message started with the FIFO not idle')
    for case in out.values():
        del case['_']
    return out


def amp_cases(d1, boot, links, layout):
    """Run the linked amplifier enable/unmute routine of both links against a register model of the pair.

    The model keeps each amplifier's registers, builds the status register from them, and lets the
    scenario decide when "cold started" (bit 11) drops: never set, a number of milliseconds after the
    output stage is enabled, or never. It is this file's own model, not a description of the chip.
    """
    LEFT, RIGHT, ACS, MUTE, ON = 0x34, 0x37, 0x0800, 0x0020, 0x0018
    PROTOCOL = 0xc0000186

    class Pair(d1.Machine):
        def __init__(self, link, cold, clears_after, fault_after_enable=None, fault=None):
            super().__init__(link, layout)
            level = 0x0000                             # what both links leave in register 6 beforehand
            self.reg = {a: {3: 0x0080, 4: 0x88ab if a == LEFT else 0x8893, 5: 0x13a2, 6: level | 0x0021, 7: 0x8fdd,
                            9: 0x8264, 0x0a: 0x38d1 if a == LEFT else 0x38c8, 0x70: 0, 0x71: 0, 0x80: 3}
                        for a in (LEFT, RIGHT)}
            self.cold = {a: a in cold for a in (LEFT, RIGHT)}
            self.clears_after, self.fault_after_enable, self.fault = clears_after, fault_after_enable, fault
            self.enabled_at, self.ms, self.puts, self.unmuted_while_cold = {}, 0, [], False
            self.u.hook_add(UC_HOOK_CODE, self.put, begin=self.fn['MochaBusPut'], end=self.fn['MochaBusPut'])

        def status(self, addr):
            value = 0x825f
            on = self.reg[addr][9] & ON
            if self.cold[addr] and not (self.clears_after is not None and addr in self.enabled_at and
                                        self.ms - self.enabled_at[addr] >= self.clears_after):
                value |= ACS
            if on:
                value |= 0x5000
            if self.fault == addr or (on and self.fault_after_enable == addr):
                value |= 0x0400
            return value

        def args(self, u):
            length = struct.unpack('<I', u.mem_read(u.reg_read(UC_ARM_REG_SP), 4))[0]
            boot.need(u.reg_read(UC_ARM_REG_R0) == d1.HW, 'bus call on another board')
            return u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2), u.reg_read(UC_ARM_REG_R3), length

        def done(self, u):
            u.reg_write(UC_ARM_REG_R0, 0)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

        def i2c(self, u, address, size, user):          # MochaBusGet
            addr, reg, out, length = self.args(u)
            if reg == 0x72:
                boot.need(length == 3, 'memory read shape')
                u.mem_write(out, b'\0\0\0')
            else:
                boot.need(length == 2, 'register read shape')
                value = self.status(addr) if reg == 0 else self.reg[addr][reg]
                u.mem_write(out, value.to_bytes(2, 'big'))
            self.done(u)

        def put(self, u, address, size, user):          # MochaBusPut
            addr, reg, data, length = self.args(u)
            boot.need(length == 2, 'register write shape')
            value = int.from_bytes(u.mem_read(data, 2), 'big')
            self.puts.append((addr, reg, value))
            if reg == 9 and value & ON and not self.reg[addr][9] & ON:
                self.enabled_at[addr] = self.ms
            if reg == 6 and not value & MUTE and self.status(addr) & ACS:
                self.unmuted_while_cold = True
            self.reg[addr][reg] = value
            self.done(u)

        def code(self, u, address, size, user):
            if address == d1.STOP:
                u.emu_stop()
                return
            name = self.names.get(address)
            if name in ('RtlCreateRegistryKey', 'RtlWriteRegistryValue'):
                return super().code(u, address, size, user)
            if name == 'KeDelayExecutionThread':
                interval = struct.unpack('<q', u.mem_read(u.reg_read(UC_ARM_REG_R2), 8))[0]
                boot.need(interval < 0 and -interval % 10000 == 0, 'delay shape')
                self.ms += -interval // 10000
            elif name != 'KeStallExecutionProcessor':
                raise ValueError('unexpected kernel call %r' % name)
            u.reg_write(UC_ARM_REG_R0, 0)

    def unmute(link, cold=(), clears_after=None, **more):
        m = Pair(link, cold, clears_after, **more)
        if 'MochaDiagBegin' in m.fn:
            m.call('MochaDiagBegin')
        m.board(validAmps=3, touchedAmps=3)
        m.call('MochaAmpsMute', d1.HW, 0)
        status = m.u.reg_read(UC_ARM_REG_R0)
        want = 0x00                                    # both links: no fixed attenuation
        boot.need(all(value >> 8 == want for _, reg, value in m.puts if reg == 6), 'amplifier level written')
        puts = [(a, reg, value & 0xff if reg == 6 else value) for a, reg, value in m.puts]      # level compared above
        ms, final = m.ms, {a: (m.reg[a][6], m.reg[a][9]) for a in (LEFT, RIGHT)}
        record = None
        if link is links['new']:
            m.registry = []
            m.board(carBytes=0x500)
            m.call('MochaDiagSave', d1.HW, 1, 3, status)
            full = decode([e for e in m.registry if e[0] == 'write'][0][5], d1)
            record = dict(amplifiers=full['amplifiers'], failed_compare=full.get('failed_compare'))
        return dict(status=status, puts=puts, ms=ms, final=final, record=record, unmuted_while_cold=m.unmuted_while_cold)

    def playing(result):
        return all(not r6 & MUTE and r9 & ON == ON for r6, r9 in result['final'].values())

    def parked(result):
        return all(r6 & MUTE and not r9 & ON for r6, r9 in result['final'].values())

    def never_unmuted(result):
        return not any(reg == 6 and not value & MUTE for _, reg, value in result['puts'])

    both = (LEFT, RIGHT)
    out = {}
    for label, args, want, previous in [
            ('flag_clear_from_the_start', {}, 0, 0),
            ('flag_drops_20ms_after_enable', dict(cold=both, clears_after=20), 0, 0),
            ('flag_drops_at_once_on_enable', dict(cold=both, clears_after=0), 0, 0),
            ('flag_never_drops', dict(cold=both), PROTOCOL, PROTOCOL),
            ('flag_drops_only_after_600ms', dict(cold=both, clears_after=600), PROTOCOL, PROTOCOL),
            ('left_only_cold_drops_after_5ms', dict(cold=(LEFT,), clears_after=5), 0, 0),
            ('other_fault_before_enable', dict(fault=RIGHT), PROTOCOL, PROTOCOL),
            ('other_fault_once_enabled', dict(cold=both, clears_after=20, fault_after_enable=RIGHT), PROTOCOL, PROTOCOL)]:
        old, new = unmute(links['old'], **args), unmute(links['new'], **args)
        boot.need(new['status'] == want and old['status'] == previous,
                  label + ': status %08x / %08x' % (new['status'], old['status']))
        boot.need(not new['unmuted_while_cold'] and not old['unmuted_while_cold'], label + ': unmuted while cold')
        boot.need(playing(new) if want == 0 else parked(new) and never_unmuted(new), label + ': end state')
        boot.need(parked(old) and never_unmuted(old) if previous else playing(old), label + ': previous link end state')
        out[label] = dict(status='0x%08x' % want, previous_link_status='0x%08x' % previous, register_writes=len(new['puts']),
                          delay_ms=new['ms'], record=new['record'], _=new, _old=old)
    warm = out['flag_clear_from_the_start']
    boot.need(warm['_']['puts'] == warm['_old']['puts'] and warm['delay_ms'] == 0, 'warm path differs from the previous link')
    for label in ('flag_drops_20ms_after_enable', 'flag_drops_at_once_on_enable', 'left_only_cold_drops_after_5ms'):
        boot.need(out[label]['_']['puts'] == warm['_']['puts'], label + ': writes differ from the warm path')
    for label, case in out.items():
        boot.need(case['_']['puts'] == case['_old']['puts'] and case['_']['ms'] == case['_old']['ms'],
                  label + ': differs from the previous link')
    boot.need([value for a, reg, value in unmute(links['new'])['puts'] if reg == 6] == [0x01, 0x01], 'unmute writes')
    boot.need(out['flag_drops_20ms_after_enable']['record']['amplifiers']['left'] ==
              dict(status_after_latch=None, cf_controls_before_enable='0x0000', status_before_enable='0x8a5f',
                   status_after_enable='0xda5f', status_end_of_wait='0xd25f', wait_ms=20), 'record of a successful wait')
    boot.need(out['flag_never_drops']['record']['amplifiers']['left']['wait_ms'] == 501 and   # 501 = the 500 ms ran out
              out['flag_never_drops']['record']['failed_compare']['got'] == '0xda5f' and
              out['flag_never_drops']['delay_ms'] >= 500, 'record of a failed wait')
    for label in ('flag_never_drops', 'flag_drops_only_after_600ms', 'other_fault_once_enabled'):
        boot.need(any(reg == 9 and value & ON for _, reg, value in out[label]['_']['puts']), label + ': stage was not enabled')
    old, new = out['other_fault_before_enable']['_old'], out['other_fault_before_enable']['_']
    boot.need(old['puts'] == new['puts'] and not any(reg == 9 and value & ON for _, reg, value in new['puts']),
              'a fault before enable must refuse exactly as before')
    boot.need(out['other_fault_once_enabled']['delay_ms'] < 500, 'another fault must end the wait at once')
    for case in out.values():
        del case['_'], case['_old']
    return out


def start_cases(d1, boot, links):
    """Cold RUN, pause/resume, stop/RUN and three failures: where the stream is when RUN returns."""
    import re
    mod = d1.helper('triad-r7/audio-buffer-latch/lifecycle.py')
    need = boot.need
    PLAY, WRITE = mod.OUT + 0x40, mod.OUT + 0x44
    CH, IF, I2S, ON = mod.CHANNEL, mod.APBIF, mod.I2S, mod.ENABLE

    def make(link, *, unmute_status=0, fifo_stuck=False):
        symbols = (link['folder'] / 'MochaAud.map').read_text('ascii').replace('\r\n', '\n')
        image = mod.DriverImage(link['blob'])
        layout = json.loads((link['folder'] / 'arm-layout.json').read_text())
        quiet = {mod.map_address(symbols, n, image, 'codec.obj'): n for n in ('MochaDiagSnapshot', 'MochaDiagSave')}

        class Playback(mod.Playback):
            def __init__(self, *args):
                super().__init__(*args)
                self.targets.update(quiet)
                self.log, self.resets = [], 0

            def on(self, region):
                return bool(self.registers.get((region, 0), 0) & ON)

            def api(self, name, a, b, c, d, e, f):
                if name in quiet.values():
                    return 0
                if name == 'MochaAmpsMute':
                    self.log.append(('mute' if b else 'unmute', dict(channel=self.on(CH), i2s=self.on(I2S), fifo=self.on(IF),
                                                                     bytes_played=self.transferred)))
                    if not b and unmute_status:
                        return unmute_status
                return super().api(name, a, b, c, d, e, f)

            def mmread(self, cpu, offset, size, region):
                if fifo_stuck and self.resets > 1 and (region, offset) == (IF, 4):
                    return ON                                  # the second FIFO reset never completes
                return super().mmread(cpu, offset, size, region)

            def mmwrite(self, cpu, offset, size, value, region):
                if (region, offset) == (CH, 0) and value & ON and not self.on(CH):
                    self.transferred = 0                       # the hardware byte counter starts with the channel
                    # StopEngine's own enable/disable pair is made with the request held (0x0c set)
                    held = bool(self.registers.get((CH, 0x0c), 0) & ON)
                    self.log.append(('channel_stop_pulse' if held else 'channel_on', dict(us=self.us)))
                if (region, offset) == (IF, 4) and value & ON:
                    self.resets += 1
                    self.log.append(('fifo_reset', dict(channel=self.on(CH), fifo=self.on(IF))))
                super().mmwrite(cpu, offset, size, value, region)

            def call(self, pc, *args):
                """The harness's own call loop allows 256 kernel calls; the stuck-FIFO wait alone makes 1000.
                Same loop, larger allowance, used for that case only."""
                if not fifo_stuck:
                    return super().call(pc, *args)
                k = sys.modules[next(c for c in type(self).__mro__ if 'call' in vars(c) and c.__name__ != 'Playback').__module__]
                need(self.depth < 6, 'unexpected nested driver calls')
                prev = self.u.context_save()
                sp = k.STACK + 0xf000 - self.depth * 0x2000
                self.depth += 1
                try:
                    for reg, value in zip(k.REG, (*args, 0, 0, 0, 0)):
                        self.u.reg_write(reg, value)
                    for i, value in enumerate(args[4:]):
                        self.w(sp + i * 4, value)
                    self.u.reg_write(UC_ARM_REG_SP, sp)
                    self.u.reg_write(UC_ARM_REG_LR, k.RET | 1)
                    for _ in range(4096):
                        self.u.emu_start(pc | 1, k.RET, count=20000)
                        pc = self.u.reg_read(UC_ARM_REG_PC)
                        if pc == k.RET:
                            return self.u.reg_read(k.REG[0])
                        need(pc in self.targets, 'guest did not return')
                        lr, sp0 = self.u.reg_read(UC_ARM_REG_LR), self.u.reg_read(UC_ARM_REG_SP)
                        argv = [self.u.reg_read(i) for i in k.REG] + [self.r(sp0 + i * 4) for i in range(2)]
                        self.u.reg_write(k.REG[0], self.api(self.targets[pc], *argv))
                        pc = lr
                    raise ValueError('driver exceeded callback budget')
                finally:
                    self.depth -= 1
                    self.u.context_restore(prev)

            def advance_time(self, us):
                period = self.field('period', 4)
                before = self.transferred // period if period else 0
                super().advance_time(us)
                if period and self.transferred // period > before:
                    self.registers[CH, 4] = self.registers.get((CH, 4), 0) | mod.EOC   # end of a period, not yet serviced

            def position(self):
                address = mod.map_address(symbols, 'MochaBoardPosition', image, 'board.obj')
                status = self.call(address, mod.HW, PLAY, WRITE)
                return status, self.r(PLAY), self.r(WRITE)

            def engine(self):
                return dict(channel=self.on(CH), i2s=self.on(I2S), fifo=self.on(IF),
                            started=bool(self.field('started')), running=bool(self.field('running')))

        h = Playback(image, symbols, layout)
        h.symbols = symbols
        return h

    def word(h, name):
        found = re.findall(r'\s' + name + r'\s+([0-9a-f]{8})\s', h.symbols)
        need(len(found) == 1, 'map: ' + name)
        return int(found[0], 16)

    out = {}
    for label, link in links.items():
        h = make(link)
        h.buffer()
        for state in (mod.ACQUIRE, mod.PAUSE):
            need(h.state(state) == 0, label + ': before RUN')
        h.log.clear()
        t0 = h.us
        need(h.state(mod.RUN) == 0 and h.engine() == dict(channel=True, i2s=True, fifo=True, started=True, running=True),
             label + ': cold RUN')
        status, play, write = h.position()
        events = [e for e, _ in h.log]
        unmute = dict(h.log)['unmute']
        cold = dict(position_when_RUN_returns=play, write_cursor=write, request_ms=(h.us - t0) / 1000, events=events,
                    at_unmute=unmute)
        h.advance_time(10000)
        after10 = h.position()[1]
        need(h.state(mod.PAUSE) == 0 and not h.field('running'), label + ': pause')
        paused = h.position()[1]
        h.log.clear()
        need(h.state(mod.RUN) == 0 and h.field('running'), label + ': resume')
        resumed = h.position()[1]
        resume_events = [e for e, _ in h.log]
        need(h.state(mod.STOP) == 0 and not h.field('started'), label + ': stop')
        h.log.clear()
        need(h.state(mod.RUN) == 0, label + ': second cold RUN')
        again = h.position()[1]
        out[label] = dict(cold_RUN=cold, position_10ms_later=after10, position_paused=paused,
                          position_after_resume=resumed, resume_events=resume_events,
                          position_after_stop_and_RUN=again, second_cold_events=[e for e, _ in h.log])
    old, new = out['old'], out['new']
    period = 192000 * 55 // 1000
    need(old['cold_RUN']['position_when_RUN_returns'] >= period - 64 and old['cold_RUN']['at_unmute']['i2s'],
         'the previous link should return from RUN with the measurement interval already played')
    need(new['cold_RUN']['position_when_RUN_returns'] == 0 and new['position_after_stop_and_RUN'] == 0,
         'RUN must return with the stream at the start of the buffer')
    need(new['cold_RUN']['events'] == ['fifo_reset', 'channel_on', 'fifo_reset', 'unmute', 'channel_on'] and
         old['cold_RUN']['events'] == ['fifo_reset', 'channel_on', 'unmute'], 'order of events in a cold RUN')
    at = new['cold_RUN']['at_unmute']
    need((at['channel'], at['i2s'], at['fifo']) == (False, False, False) and
         0 <= at['bytes_played'] - old['cold_RUN']['at_unmute']['bytes_played'] <= 16,
         'amplifiers must be unmuted with the engine held: %r / %r' % (at, old['cold_RUN']['at_unmute']))
    need(new['second_cold_events'] == new['cold_RUN']['events'], 'second cold RUN differs from the first')
    need(1800 <= new['position_10ms_later'] <= 1920 + 64, 'the restarted stream does not advance at 48 kHz')
    need(new['resume_events'] == old['resume_events'] == ['unmute'] and
         abs(new['position_after_resume'] - new['position_paused']) <= 16 * 4 + 12000 and
         new['position_after_resume'] >= new['position_paused'] > 0, 'resume must continue, not restart')

    # While the engine only measures its rate, no period is reported and the position reads zero.
    h = make(links['new'])
    h.start_playback()
    need(h.method(h.stream, 13, mod.EVENT) == 0, 'notification')
    interrupt, priming = h.board['DmaInterrupt'], word(h, 'Priming')
    need(h.u.mem_read(priming, 1) == b'\0', 'priming flag left set after RUN')
    h.advance_time(5000)
    h.u.mem_write(priming, b'\1')
    h.registers[CH, 4] = mod.EOC
    need(h.call(interrupt, mod.IRQ, mod.HW) == 1 and not h.dpc_queued and h.position()[1:] == (0, 0),
         'a period was reported, or a position given, while priming')
    h.u.mem_write(priming, b'\0')
    h.registers[CH, 4] = mod.EOC
    need(h.call(interrupt, mod.IRQ, mod.HW) == 1 and h.dpc_queued and h.position()[1] > 0, 'no period after priming')
    h.dpc_queued = False
    out['while_priming'] = dict(period_reported=False, position=[0, 0])

    def failed(label, want, stall=False, **how):
        h = make(links['new'], **how)
        h.buffer()
        for state in (mod.ACQUIRE, mod.PAUSE):
            need(h.state(state) == 0, label + ': before RUN')
        h.log.clear()
        h.stalled = stall
        status = h.state(mod.RUN)
        h.stalled = False
        events = [e for e, _ in h.log]
        need(status == want, label + ': status %08x' % status)
        need(h.engine() == dict(channel=False, i2s=False, fifo=False, started=False, running=False) and h.field('fault')
             and h.u.mem_read(word(h, 'Priming'), 1) == b'\0' and not h.field('state', 4), label + ': not shut down')
        need(events.count('channel_on') == 1 and not h.locks and not h.bus_held, label + ': engine restarted after a failure')
        need(h.state(mod.STOP) == 0 and not h.field('fault') and h.state(mod.RUN) == (0 if not how else want),
             label + ': STOP did not clear the latch')
        out[label] = dict(status='0x%08x' % status, events=events)

    failed('clock_not_running', mod.TIMEOUT, stall=True)
    failed('unmute_refused', 0xc000026e, unmute_status=0xc000026e)
    failed('fifo_reset_never_completes', mod.TIMEOUT, fifo_stuck=True)
    need('unmute' not in out['clock_not_running']['events'] and 'unmute' not in out['fifo_reset_never_completes']['events'],
         'amplifiers unmuted although the engine was not ready')

    # The record keeps when each phase of RUN ended.
    h = make(links['new'])
    h.buffer()
    for state in (mod.ACQUIRE, mod.PAUSE):
        h.state(state)
    need(h.state(mod.RUN) == 0, 'RUN for the record')
    raw = b'MDG7' + bytes(h.u.mem_read(word(h, 'MochaDiag'), RECORD_BYTES))[4:]
    record = decode(raw, d1)
    p = record['run_phases_ms']
    need(0 <= p[PHASES[0]] < p[PHASES[1]] <= p[PHASES[2]] <= p[PHASES[3]] <= record['request_ms'] and
         54.9 <= p[PHASES[1]] - p[PHASES[0]] <= 55.1 and record['step'] == 10 and
         record['counts'] == dict(runs_from_stopped=1, runs_from_paused=0, pauses=0, stops=0), 'phase times in the record')
    out['record'] = dict(run_phases_ms=p, request_ms=record['request_ms'])
    return out


def run():
    global ORIGINAL_DECODE
    d1 = load_d1()
    boot = d1.helper('triad-r7/audio-boot-start/check.py')
    old, new = boot.load(*DIAG1), boot.load(*NEW)
    boot.need(sorted(old['imports']) == sorted(new['imports']), 'import set changed')
    boot.need((new['folder'] / 'unsigned/MochaAud.inf').read_bytes() ==
              (old['folder'] / 'unsigned/MochaAud.inf').read_bytes(), 'INF changed')
    layout = json.loads((new['folder'] / 'arm-layout.json').read_text())
    # Reuse the first version's record and lifecycle checks on the longer record.
    ORIGINAL_DECODE = d1.decode
    d1.RECORD_BYTES = RECORD_BYTES
    d1.decode = lambda raw: decode(raw, d1)
    # The first version's record check counts the snapshot's I2C reads; the eight route
    # read-backs added here are answered the same way but counted apart.
    route_reads = []

    class Machine(d1.Machine):
        def i2c(self, u, address, size, user):
            super().i2c(u, address, size, user)
            if self.i2c_reads[-1][0] == 0x1c and self.i2c_reads[-1][1] in (0x1a, 0x1b, 0x1d, 0x28, 0x2b, 0x2f, 0x79, 0x71):
                route_reads.append(self.i2c_reads.pop())

    plain, d1.Machine = d1.Machine, Machine
    try:
        records = d1.records(boot, new, layout)
    finally:
        d1.Machine = plain
    seen = [case['record']['codec_route'] for case in records.values()]
    boot.need({'codec_%02x' % r: '0x00001c%02x' % r for r in (0x1a, 0x1b, 0x1d, 0x28, 0x2b, 0x2f, 0x79, 0x71)} in seen
              and route_reads, 'codec route read-back')
    for case in records.values():
        boot.need(case['record']['bus_entry']['path'] == 0, 'bus entry recorded without a bus entry')
        boot.need(case['record']['transfers']['started'] == 0, 'message recorded without a message')
    return dict(
        links=dict(previous=dict(directory='build/windows-triad-r7/' + DIAG1[0], sys_sha256=DIAG1[1]),
                   new=dict(directory='build/windows-triad-r7/' + NEW[0], sys_sha256=NEW[1],
                            map_sha256=new['report']['map_sha256'], bytes=len(new['blob']), signed=False,
                            imports=len(new['imports']), sources=new['report']['sources'])),
        patch={'triad-r7/audio-start/start.patch': boot.digest(HERE / 'start.patch')},
        record=dict(bytes=RECORD_BYTES, run_phases=PHASES, route_registers=ROUTE_NAMES, amplifier_fields=AMP_NAMES, message_fields=XFER_NAMES, bus_entry_registers=BUS_NAMES, bus_entry_paths={str(k): v for k, v in PATHS.items()}),
        bus_entry=bus_cases(d1, boot, dict(old=old, new=new), layout),
        messages=transfer_cases(d1, boot, dict(old=old, new=new), layout),
        amplifier_enable=amp_cases(d1, boot, dict(old=old, new=new), layout),
        records={k: dict(i2c_reads=v['i2c_reads'], registry_values=v['registry_values']) for k, v in records.items()},
        lifecycle=d1.lifecycle(boot, new),
        stream_start=start_cases(d1, boot, dict(old=old, new=new)),
        limits='Host only. MochaBusEnter, single I2C messages, the diagnostic routines and the lifecycle paths run as '
               'ARM code in Unicorn, and so does the amplifier enable/unmute routine; kernel calls, registers, the I2C controller, DMA, codec and amplifiers are modelled; '
               'the controller and amplifier models are this file\'s own and were not compared with hardware. The whole cold RUN '
               'sequence was not replayed through the real message routine. In the stream-start cases the board state '
               'machine, DMA engine and interrupt routine run as ARM code while the chip and clock helpers are stand-ins and '
               'the DMA byte counter is a model that never raises end-of-period by itself; the monitor thread was not run '
               'after a restart, and what the Windows audio engine does with the reported position was not modelled. Not signed, not '
               'installed, never loaded by Windows.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--write', action='store_true', help='create receipt.json')
    mode.add_argument('--verify', action='store_true', help='compare a fresh run with receipt.json')
    args = cli.parse_args()
    text = (json.dumps(run(), indent=2, sort_keys=True) + '\n').encode('ascii')
    receipt = HERE / 'receipt.json'
    if args.verify:
        if receipt.read_bytes() != text:
            raise ValueError('fresh result differs from receipt.json')
        print('verify OK:', sha256(text).hexdigest())
    else:
        receipt.write_bytes(text)
        print('wrote receipt.json:', sha256(text).hexdigest())
