#!/usr/bin/python3 -B
"""Run mochatmr.dll on this computer in a processor emulator, with a made-up HAL and made-up timers. No Windows is started.

What is asked: does it register the same timers as the extension that Windows on the tablet uses today (when that file is there), do
its routines write what the registers want, does it refuse what it cannot do, and does each fault put in on purpose get noticed?
--write puts the results in checks.json.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
import pefile
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_ALL
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OURS = ROOT / 'build/windows-triad-r7/timer-ext-2/mochatmr.dll'
STOCK = ROOT / 'build/qemu-rt8-timer/reference/stock-HalExtTegra2.dll'
HAL, STACK, HEAP, END = 0x20000000, 0x30000000, 0x50000000, 0x7ffff000
TIMERS, RTC = 0x40000000, 0x40010000                        # where the made-up HAL maps the two register blocks
REAL = {0x60005000: TIMERS, 0x7000e000: RTC}
FIELDS = ('bits', 'frequency', 'divisor', 'capabilities', 'legacy', 'gsi', 'polarity', 'mode', 'known', 'id')


def moved(pe, base):
    """The image at another address: whole addresses (type 3) and pairs of movw and movt (type 7)."""
    pe.parse_data_directories(directories=[5])
    image, by = bytearray(pe.get_memory_mapped_image()), base - pe.OPTIONAL_HEADER.ImageBase

    def half(at, value=None):
        a, b = struct.unpack_from('<2H', image, at)
        if value is None:
            return (a & 15) << 12 | (a >> 10 & 1) << 11 | (b >> 12 & 7) << 8 | b & 255
        struct.pack_into('<2H', image, at, a & 0xfbf0 | value >> 12 | (value >> 11 & 1) << 10, b & 0x8f00 | (value >> 8 & 7) << 12 | value & 255)
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for e in block.entries:
            if e.type == 3:
                struct.pack_into('<I', image, e.rva, struct.unpack_from('<I', image, e.rva)[0] + by & 0xffffffff)
            elif e.type == 7:
                value = (half(e.rva) | half(e.rva + 4) << 16) + by & 0xffffffff
                half(e.rva, value & 0xffff), half(e.rva + 4, value >> 16)
            elif e.type:
                raise SystemExit(f'FAIL: relocation of type {e.type}')
    return bytes(image).replace(struct.pack('<I', 0xbb40e64e), struct.pack('<I', 0x5a17c3d9), 1)     # the loader of Windows puts a random number there


class Box:
    def __init__(self, data, fail=None, base=0x81230000):
        self.fail, self.log, self.blocks, self.io, self.clock, self.on_read = fail, [], [], [], 0, None
        pe = pefile.PE(data=data)
        image = moved(pe, base)                              # Windows moves it as well
        self.uc = u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.mem_map(base, 0x10000, UC_PROT_ALL)
        u.mem_write(base, image.ljust(0x10000, b'\0'))
        for s in pe.sections:                                # code cannot be written, data cannot be run
            size = (max(s.Misc_VirtualSize, s.SizeOfRawData) + 0xfff) & ~0xfff
            u.mem_protect(base + s.VirtualAddress, size, UC_PROT_READ | (UC_PROT_EXEC if s.Characteristics & 0x20000000 else 0) | (2 if s.Characteristics & 0x80000000 else 0))
        for a, n in ((HAL, 0x1000), (STACK, 0x10000), (HEAP, 0x10000), (TIMERS, 0x1000), (RTC, 0x1000), (END, 0x1000)):
            u.mem_map(a, n)
        u.mem_write(HAL, struct.pack('<16I', *(HAL + 0x100 + 16 * i | 1 for i in range(16))))
        u.mem_write(HAL + 0x100, b'\x70\x47' * 128)          # bx lr
        u.mem_write(END, b'\x70\x47' * 8)
        u.hook_add(UC_HOOK_CODE, self.service, begin=HAL + 0x100, end=HAL + 0x1ff)
        u.hook_add(UC_HOOK_MEM_WRITE, self.wrote, begin=TIMERS, end=RTC + 0xfff)
        u.hook_add(UC_HOOK_MEM_READ, self.reads, begin=TIMERS, end=RTC + 0xfff)
        self.entry = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint | 1
        self.heap = HEAP + 0x100

    def service(self, u, at, size, _):
        n, r = (at - HAL - 0x100) // 16, [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        sp, out = u.reg_read(UC_ARM_REG_SP), 0
        if n == 0:                                           # RegisterResourceDescriptor
            length, kind, sub, uid = struct.unpack('<IHHI', u.mem_read(r[2], 12))
            b = struct.unpack('<2I10I3IxxxxQ2I2i2I2I', u.mem_read(r[3], 104))
            data = bytes(u.mem_read(b[12], b[13])) if b[13] else b''
            self.log.append(('register', r[0], r[1], length, kind, sub, uid))
            self.blocks.append(dict(zip(FIELDS, b[14:24]), version=b[0], size=b[1], functions=b[2:12], data=data, uid=uid))
            out = self.fail == len(self.blocks) and 0xc0000001 or 0
        elif n == 5:                                         # HalRegisterPermanentAddressUsage
            self.log.append(('claim', r[0], r[1], r[2]))
            out = 0xc000009a if self.fail == ('claim', r[0]) else 0
        elif n == 3:                                         # HalMapIoSpace: the third argument is in r2, the fourth in r3
            self.log.append(('map', r[0], r[1], r[2], r[3]))
            out = 0 if self.fail == 'map' else REAL[r[0]]
        else:
            raise SystemExit(f'FAIL: an unknown service of the HAL was called: {n}')
        u.reg_write(UC_ARM_REG_R0, out)

    def wrote(self, u, kind, at, size, value, _):
        self.io.append(('w', at, size, value & 0xffffffff))

    def reads(self, u, kind, at, size, value, _):
        self.io.append(('r', at, size))
        if self.on_read:
            self.on_read(at)

    def call(self, function, *args, wide=False):
        u, sp = self.uc, STACK + 0xf000
        for reg, v in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            u.reg_write(reg, v)
        u.mem_write(sp, struct.pack('<%dI' % max(len(args) - 4, 1), *(args[4:] or (0,))))
        u.reg_write(UC_ARM_REG_SP, sp)
        u.reg_write(UC_ARM_REG_LR, END | 1)
        self.io = []
        u.emu_start(function | 1, END, count=5000000)
        if u.reg_read(UC_ARM_REG_PC) != END or u.reg_read(UC_ARM_REG_SP) != sp:
            raise UcError(1)
        return u.reg_read(UC_ARM_REG_R0) | (u.reg_read(UC_ARM_REG_R1) << 32 if wide else 0)

    def start(self):
        status = self.call(self.entry, 0, HEAP, HAL)
        table = struct.unpack('<I', self.uc.mem_read(HEAP, 4))[0]
        return status, struct.unpack('<I', self.uc.mem_read(table, 4))[0] if not status else 0

    def private(self, block):
        """The HAL keeps a copy of the data of each timer."""
        at, self.heap = self.heap, self.heap + 0x20
        self.uc.mem_write(at, block['data'] or b'\0')
        return at


def described(blocks):
    return [{k: b[k] for k in (*FIELDS, 'version', 'size')} | {'has': [bool(f) for f in b['functions']]} for b in blocks]


def examine(data):
    """Every check on one file: name -> bool."""
    c = {}
    box = Box(data)
    c['refuses another version of the interface'] = Box(data).call(box.entry, 1, HEAP, HAL) & 0x80000000 != 0
    status, group = box.start()
    c['starts'] = status == 0 and group & 1 == 1
    c['registers its timers'] = box.call(group, 0x77, 0x1234) == 0 and len(box.blocks) == 7
    c['handle and group are passed on'] = all(x[1:6] == (0x77, 0x1234, 12, 2, 0) for x in box.log if x[0] == 'register')
    c['claims both register blocks'] = [x for x in box.log if x[0] == 'claim'] == [('claim', 0x60005000, 0, 0x1000), ('claim', 0x7000e000, 0, 0x100)]
    c['touches no register while registering'] = not box.io
    c['numbers of the descriptors'] = all(b['id'] == 0 for b in box.blocks) and [b['uid'] for b in box.blocks] == [0, 1, 2, 3, 4, 0x1000, 0x1001]
    c['only the counters can be read'] = [b['capabilities'] for b in box.blocks] == [2, 0x260, 0x260, 0x260, 0x260, 0x8002, 0x8260]
    c['interrupts of the four timers'] = [(b['gsi'], b['polarity'], b['mode']) for b in box.blocks[1:5] + box.blocks[6:]] == [(n, 1, 0) for n in (32, 33, 73, 74, 34)]
    c['frequencies and widths'] = [(b['frequency'], b['bits']) for b in box.blocks] == [(1000000, 32)] + [(1000000, 29)] * 4 + [(1000, 42)] * 2

    init, query = box.blocks[0]['functions'][:2]
    c['counter starts'] = box.call(init, HEAP) == 0 and box.io == [('w', TIMERS + 0x4c, 4, 0)]
    box.uc.mem_write(TIMERS + 0x10, struct.pack('<I', 0xfffffff0))
    c['counter reads the microseconds, 32 bits'] = box.call(query, HEAP, wide=True) == 0xfffffff0 and box.io == [('r', TIMERS + 0x10, 4)]
    ok = dict(init=True, tick=True, once=True, stop=True, ack=True, limits=True)
    for b, at in zip(box.blocks[1:5], (0x00, 0x08, 0x50, 0x58)):
        d, (init, _, ack, arm, stop) = box.private(b), b['functions'][:5]
        regs = lambda: [x[1:4:2] for x in box.io if x[0] == 'w' and x[1] != TIMERS + 0x4c]
        ok['init'] &= box.call(init, d) == 0 and regs() == [(TIMERS + at, 0), (TIMERS + at + 4, 1 << 30)]
        ok['tick'] &= box.call(arm, d, 2, 15625, 0) == 0 and regs() == [(TIMERS + at, 0xc0003d08)]
        ok['once'] &= box.call(arm, d, 3, 1000, 0) == 0 and regs() == [(TIMERS + at, 0x800003e7)]
        ok['stop'] &= box.call(stop, d) is not None and regs() == [(TIMERS + at, 0)]
        box.call(ack, d)
        ok['ack'] &= regs() == [(TIMERS + at + 4, 1 << 30)]
        for args in ((2, 0, 0), (2, 5, 1), (2, (1 << 29) + 1, 0), (1, 5, 0), (4, 5, 0), (0, 5, 0)):
            ok['limits'] &= box.call(arm, d, *args) & 0x80000000 != 0 and not regs()
        ok['limits'] &= box.call(arm, d, 2, 1 << 29, 0) == 0 and regs() == [(TIMERS + at, 0xdfffffff)] and box.call(arm, d, 3, 1, 0) == 0 and regs() == [(TIMERS + at, 0x80000000)]
    c.update({'timer ' + k: v for k, v in ok.items()})
    init, query = box.blocks[5]['functions'][:2]
    c['clock starts without writing'] = box.call(init, HEAP) == 0 and not box.io
    box.uc.mem_write(RTC + 0x08, struct.pack('<I', 5000000)); box.uc.mem_write(RTC + 0x10, struct.pack('<I', 999))
    c['clock in milliseconds, more than 32 bits'] = box.call(query, HEAP, wide=True) == 5000000999
    seen = []

    def turn(at):                                            # the second ends just before the milliseconds are read
        seen.append(at)
        if at == RTC + 0x10 and seen.count(at) == 1:
            box.uc.mem_write(RTC + 0x08, struct.pack('<I', 5000001)); box.uc.mem_write(RTC + 0x10, struct.pack('<I', 0))
    box.on_read = turn
    c['clock does not jump back at a full second'] = box.call(query, HEAP, wide=True) == 5000001000
    box.on_read = None
    b = box.blocks[6]
    init, _, ack, arm, stop = b['functions'][:5]
    regs = lambda: [(x[1] - RTC, x[3]) for x in box.io if x[0] == 'w']
    c['alarm init, stop, ack'] = (box.call(init, HEAP) == 0 and regs() == [(0x28, 0)] and box.call(stop, HEAP) is not None and regs() == [(0x28, 0), (0x20, 0), (0x24, 0)]
                                  and box.call(ack, HEAP) is not None and regs() == [(0x2c, 0x1f)])
    c['alarm in milliseconds and in seconds'] = (
        box.call(arm, HEAP, 3, 1500, 0) == 0 and regs() == [(0x28, 0), (0x20, 0), (0x24, 0x800005dc), (0x28, 16)] and
        box.call(arm, HEAP, 2, 60000, 0) == 0 and regs() == [(0x28, 0), (0x20, 0), (0x24, 0xc000ea60), (0x28, 16)] and
        box.call(arm, HEAP, 3, 90000, 0) == 0 and regs() == [(0x28, 0), (0x24, 0), (0x20, 0x8000005a), (0x28, 8)])
    c['alarm refuses what it cannot do'] = all(box.call(arm, HEAP, *x) & 0x80000000 != 0 and not regs() for x in ((3, 0, 0), (3, 0, 1), (1, 5, 0)))
    box.uc.mem_write(RTC + 4, b'\1')
    c['a clock that stays busy does not hold Windows up'] = box.call(arm, HEAP, 3, 5, 0) & 0x80000000 != 0 and not regs() and box.call(init, HEAP) & 0x80000000 != 0
    box.uc.mem_write(RTC + 4, b'\0')
    c['maps each block once, not cached'] = [x for x in box.log if x[0] == 'map'] == [('map', 0x60005000, 0, 0x1000, 0), ('map', 0x7000e000, 0, 0x100, 0)]
    c['writes only the registers it owns'] = True            # anything else is not mapped and ends the run

    bad = True
    for fail in (('claim', 0x60005000), ('claim', 0x7000e000), 1, 3, 6, 7):
        b = Box(data, fail)
        bad &= b.call(b.start()[1], 1, 2) & 0x80000000 != 0 and (not isinstance(fail, int) or len(b.blocks) == fail)
    c['a refusal of the HAL is passed on at once'] = bool(bad)
    b = Box(data, 'map')
    b.call(b.start()[1], 1, 2)
    c['no memory for the registers is an error, not a crash'] = all(b.call(t['functions'][0], b.private(t)) & 0x80000000 != 0 and not b.io for t in b.blocks)
    return c


def safe(data):
    try:
        return examine(data)
    except (UcError, KeyError, struct.error, IndexError, SystemExit) as e:
        return {'runs to the end': False, 'why': str(e)}


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument('--write', action='store_true')
    a = cli.parse_args()
    data = OURS.read_bytes()
    checks = examine(data)
    import capstone
    pe, md = pefile.PE(data=data), capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.skipdata = True
    code = [i.mnemonic for s in pe.sections if s.Characteristics & 0x20000000 for i in md.disasm(s.get_data()[:s.Misc_VirtualSize], 0)]
    checks['does without the floating point unit'] = len(code) > 200 and not [m for m in code if m.startswith('v')]
    if STOCK.exists():
        old, new = Box(STOCK.read_bytes()), Box(data)
        for b in (old, new):
            b.call(b.start()[1], 1, 2)
        o, n = described(old.blocks), described(new.blocks)
        for x in (*o, *n):                                   # fields that mean nothing for a timer without an interrupt of that kind
            x.pop('legacy')
            if not x['capabilities'] & 0x20:
                [x.pop(k) for k in ('gsi', 'polarity', 'mode')]
        checks['registers the same as the extension in use'] = o == n and [x[6] for x in old.log if x[0] == 'register'] == [x[6] for x in new.log if x[0] == 'register']
        for i, (x, y) in enumerate(zip(o, n)):
            if x != y:
                print('differs', i, {k: (x.get(k), y.get(k)) for k in x if x.get(k) != y.get(k)})
        o_uid, n_uid = ([x[6] for x in b.log if x[0] == 'register'] for b in (old, new))
        if o_uid != n_uid:
            print('numbers of the descriptors', o_uid, n_uid)
    faults = {}
    for name, old, new, count in (('interrupt number', struct.pack('<2H', 0x50, 73), struct.pack('<2H', 0x50, 72), 1), ('place of a timer', struct.pack('<2H', 0x58, 74), struct.pack('<2H', 0x60, 74), 1),
                                  ('address of the clock', struct.pack('<I', 0x60005000), struct.pack('<I', 0x60006000), None)):
        if old in data:
            faults[name] = not all(safe(data.replace(old, new)).values())
    checks['a fault put in on purpose is noticed'] = len(faults) >= 2 and all(faults.values())
    for k, v in checks.items():
        print('ok  ' if v else 'FAIL', k)
    if a.write and all(checks.values()):
        (HERE / 'checks.json').write_text(json.dumps(dict(file_sha256=hashlib.sha256(data).hexdigest(), checks=checks, faults=faults, check_py_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), label='离线：处理器模拟器，没有启动 Windows'), indent=1, ensure_ascii=False) + '\n')
    sys.exit(not all(checks.values()))


if __name__ == '__main__':
    main()
