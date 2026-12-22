#!/usr/bin/python3 -B
"""Direct linked ARMNT CAR-accessor replay. All register pages are synthetic."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct

from unicorn import UcError, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                               UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP)

SHARED = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'audio-contract/replay.py'))
DriverImage, require = SHARED['DriverImage'], SHARED['require']
PINS = {
    'unsigned/MochaAud.sys': 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05',
    'MochaAud.map': 'd12314cb75a4238920fe9c475bfdb72d223ffb63d09550dc9ab2f6bcaba94b90',
    'arm-layout.json': '74d009d2b3a0604a15824ad08c1a46086e424f790962840f4fca3a1ffa12f4ba',
}
# Oracle from the 4079747d board.c/tegra.c callers, independent of car.obj.
RO = (0x004, 0x008, 0x010, 0x014, 0x050, 0x358, 0x360, 0x55c)
WO = (0x300, 0x304, 0x30c, 0x320, 0x324, 0x328, 0x430, 0x434, 0x440, 0x444)
RW = (0x124, 0x1d8, 0x3d0, 0x3ec, 0x49c, 0x4a0)
WORDS = tuple(sorted(RO + WO + RW))
OPS = {'read': 'MochaCarRead', 'write': 'MochaCarWrite', 'bits': 'MochaCarBits'}
RIGHTS = {'read': RO + RW, 'write': WO + RW, 'bits': RW}
X_BANK = tuple(range(0x280, 0x298, 4))
PAGE, ALL = 4096, 0xffffffff
BOARD, STACK = 0x2100000, 0x2400000
LOW, HIGH = 0x31000320, 0x12000068  # Disjoint, non-page-aligned VAs, high below low.
FIRST_HIGH, END, SPARE_END = 0x298, 0x500, 0x560
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def load_link(folder):
    files = {k: (folder / k).read_bytes() for k in PINS}
    for k, digest in PINS.items():
        require(sha256(files[k]).hexdigest() == digest, 'wrong linked-accessor input: ' + k)
    image = DriverImage(files['unsigned/MochaAud.sys'])
    text = files['MochaAud.map'].decode('ascii').replace(chr(13), '')
    layout = json.loads(files['arm-layout.json'])
    fields = ('sizeof', 'regs', 'carBytes', 'carHigh', 'carHighBytes')
    require(tuple(layout[k] for k in fields) == (368, 0, 224, 360, 364), 'wrong board object ABI')
    targets = {}
    for op, name in OPS.items():
        rows = re.findall(r'^ *([0-9a-fA-F]{4}):([0-9a-fA-F]{8}) +' + re.escape(name) +
                          r' +([0-9a-fA-F]{8}) +f +car[.]obj *$', text, re.M)
        require(len(rows) == 1, 'missing or ambiguous linked car.obj symbol: ' + name)
        sec, off, addr = (int(x, 16) for x in rows[0])
        require(1 <= sec <= len(image.pe.sections) and not (addr & 1) and
                addr == image.base + image.pe.sections[sec-1].VirtualAddress + off, 'MAP/PE mismatch: ' + name)
        image.checked_rva(addr, 2, executable=True)
        targets[op] = addr
    return image, targets, layout


def initial_word(address):
    return (0xa5340f7b ^ ((address >> 2) * 0x9e3779b9)) & ALL


class Machine:
    def __init__(self, image, targets, layout):
        self.u = image.machine()
        self.stop, self.targets, self.layout = image.base, targets, layout
        self.u.mem_map(BOARD, PAGE, UC_PROT_READ)
        self.u.mem_map(STACK, PAGE, UC_PROT_READ | UC_PROT_WRITE)
        for va in (LOW, HIGH):
            page = va & -PAGE
            self.u.mmio_map(page, PAGE, self.read, page, self.write, page)

    def state(self, low, high, end, high_bytes):
        for field, value in zip(('regs', 'carHigh', 'carBytes', 'carHighBytes'), (low, high, end, high_bytes)):
            self.u.mem_write(BOARD + self.layout[field], struct.pack('<I', value))

    def read(self, cpu, offset, size, page):
        va = page + offset
        v = self.words.get(va, initial_word(va))
        self.events.append(['R', va, size, v])
        return v

    def write(self, cpu, offset, size, value, page):
        va = page + offset
        self.events.append(['W', va, size, value])
        self.words[va] = value

    def call(self, op, b, off, mask, value):
        self.events, self.words = [], {}
        sp = STACK + PAGE - 16
        for reg, arg in zip(ARGS, (b, off, mask if op == 'bits' else value, value)):
            self.u.reg_write(reg, arg)
        self.u.reg_write(UC_ARM_REG_SP, sp)
        self.u.reg_write(UC_ARM_REG_LR, self.stop | 1)
        self.u.emu_start(self.targets[op] | 1, self.stop, count=512)
        require(self.u.reg_read(UC_ARM_REG_PC) == self.stop and self.u.reg_read(UC_ARM_REG_SP) == sp,
                'accessor did not return normally')
        return self.u.reg_read(UC_ARM_REG_R0) if op == 'read' else None


class Batch:
    def __init__(self, machine, name):
        self.machine, self.name = machine, name
        self.calls = self.allowed = self.reads = self.writes = self.x_calls = self.x_events = 0
        self.digest = sha256()
        self.positive = []

    def probe(self, op, board, off, allowed, *, mask=0x0fc3785a):
        value = (0xb678e389 ^ (off * 0x10204081)) & ALL
        expected = []
        result = None if op != 'read' else 0
        if allowed:
            va = LOW + off if off < 0x280 else HIGH + (off - FIRST_HIGH)
            old = initial_word(va)
            if op != 'write':
                expected.append(['R', va, 4, old])
            if op != 'read':
                expected.append(['W', va, 4, value if op == 'write' else (old & ~mask) | (value & mask)])
            else:
                result = old
        where = f'{self.name} {OPS[op]}({off:#x})'
        try:
            actual = self.machine.call(op, board, off, mask, value)
        except (UcError, ValueError) as e:
            raise ValueError(f'{where}: {e}') from e
        events = self.machine.events
        require((actual, events) == (result, expected),
                f'{where}: expected {(result, expected)}, got {(actual, events)}')
        row = [op, off, mask if op == 'bits' else None, value if op != 'read' else None, actual, events]
        self.digest.update(json.dumps(row, separators=(',', ':')).encode('ascii') + bytes([10]))
        self.calls += 1
        self.allowed += bool(allowed)
        self.reads += sum(e[0] == 'R' for e in events)
        self.writes += sum(e[0] == 'W' for e in events)
        if off in X_BANK:
            self.x_calls += 1
            self.x_events += len(events)
        if allowed:
            self.positive.append(row)

    def report(self):
        return {'calls': self.calls, 'accepted': self.allowed, 'denied': self.calls-self.allowed,
                'mmio_reads': self.reads, 'mmio_writes': self.writes,
                'x_bank_calls': self.x_calls, 'x_bank_mmio': self.x_events,
                'trace_sha256': self.digest.hexdigest()}


def replay(folder: Path) -> dict:
    """Return a deterministic, JSON-serializable report; raise on any oracle mismatch."""
    image, targets, layout = load_link(Path(folder))
    machine = Machine(image, targets, layout)
    ordinary, malformed = {}, {}
    offsets = (*range(SPARE_END + 4), 0x1000, 0x7ffffffc, 0x80000000, 0xfffffff8, 0xfffffffc, ALL)
    for end in (END, SPARE_END):
        name = hex(end)
        b = Batch(machine, name)
        machine.state(LOW, HIGH, end, end-FIRST_HIGH)
        for off in offsets:
            for op, rights in RIGHTS.items():
                b.probe(op, BOARD, off, off in rights and off + 4 <= end)
        for off in RW:
            for mask in (0, ALL):
                b.probe('bits', BOARD, off, True, mask=mask)
        require(b.x_calls == 3*len(X_BANK) and not b.x_events, 'missing X-bank rejection coverage')
        ordinary[name] = dict(b.report(), positive=b.positive)

    # Misaligned/overflowing pointers are checked on the selected mapping. A
    # missing pointer or invalid span length invalidates the complete pair.
    normal = (LOW, HIGH, END, END-FIRST_HIGH)
    low_words = tuple(w for w in WORDS if w < 0x280)
    high_words = tuple(w for w in WORDS if w >= FIRST_HIGH)
    cases = {
        'null_board': (0, normal, WORDS),
        'missing_low': (BOARD, (0, *normal[1:]), WORDS),
        'missing_high': (BOARD, (LOW, 0, *normal[2:]), WORDS),
        'missing_both': (BOARD, (0, 0, *normal[2:]), WORDS),
        'low_va_unaligned': (BOARD, (LOW+1, *normal[1:]), low_words),
        'high_va_unaligned': (BOARD, (LOW, HIGH+2, *normal[2:]), high_words),
        'low_va_word_wrap': (BOARD, (0xfffffffc, *normal[1:]), low_words),
        'high_va_word_wrap': (BOARD, (LOW, 0xfffffffc, *normal[2:]), high_words),
    }
    for end, size in ((0, 0), (0x280, 0x268), (0x297, ALL), (0x298, 0), (0x4fc, 0x264),
                      (0x504, 0x26c), (0x55c, 0x2c4), (0x564, 0x2cc), (ALL, ALL-FIRST_HIGH),
                      (END, 0), (END, 3), (END, 0x267), (END, 0x26c), (END, 0x2c8),
                      (SPARE_END, 0x268), (SPARE_END, 0x2c7), (SPARE_END, ALL)):
        cases[f'end_{end:x}_high_bytes_{size:x}'] = (BOARD, (LOW, HIGH, end, size), WORDS)
    for name, (board, state, words) in cases.items():
        machine.state(*state)
        b = Batch(machine, name)
        for off in words:
            for op in OPS:
                b.probe(op, board, off, False)
        malformed[name] = b.report()
    return {'pins': PINS.copy(), 'symbols': {OPS[k]: v for k, v in targets.items()},
            'mmio_model': {'low_va': LOW, 'high_va': HIGH, 'high_start': FIRST_HIGH,
                           'word_bytes': 4, 'x_offsets': list(X_BANK)},
            'rights': {'read_only': list(RO), 'write_only': list(WO), 'read_modify_write': list(RW)},
            'positive_columns': ['operation', 'offset', 'mask', 'input', 'return', 'events [R/W, VA, size, value]'],
            'layouts': ordinary, 'malformed_states': malformed}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path, help='exact private candidate link directory')
    print(json.dumps(replay(parser.parse_args().folder), indent=2, sort_keys=True))
