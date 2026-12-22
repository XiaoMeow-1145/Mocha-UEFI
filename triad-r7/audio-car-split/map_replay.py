#!/usr/bin/python3 -B
"""Replay linked ARMNT board resource acquisition and failure cleanup, without MMIO."""
from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                               UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP)

TRI = Path(__file__).resolve().parents[1]
contract = runpy.run_path(str(TRI / 'audio-contract/replay.py'))
DriverImage, require = contract['DriverImage'], contract['require']
cm_abi = runpy.run_path(str(TRI / 'audio-car-ownership/resources.py'))
mem, irq, cm = (cm_abi[k] for k in ('mem', 'irq', 'cm'))

# Frozen AUD0 identities and sizes, independent of the candidate's parser and table.
CAR, LOW, HIGH, END, EXT = 0x60006000, 0x280, 0x298, 0x500, 0x560
OTHER = (
    ('PmcOut', 0x7000e5a8, 4), ('PinDap', 0x70003338, 0x18), ('PinBus', 0x700031a0, 8),
    ('GpioN', 0x6000d384, 4), ('GpioW', 0x6000d588, 4), ('GpioC', 0x6000d088, 4),
    ('Bus', 0x7000c000, 0x90), ('DmaGlobal', 0x60020000, 0x30), ('DmaChannel', 0x60021000, 0x28),
    ('Apbif', 0x70300000, 0x20), ('I2sRoute', 0x70300810, 4), ('I2s', 0x70301000, 0x68),
)
SLOTS = ['low', *(name for name, _, _ in OTHER)]
OLD_SYS = '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35'
OLD_MAP = '5103ce7b3b469a5eeafdfc35513fe3265b5c5a3a4e5a64cf6f8e23ba5adc29f6'
OLD_LAYOUT = '0f63ea7d2b1f7f6275c5625a49a649d89081e7134881efa913d1b2574d6ba1f8'
CONFIG, NOMEM = 0xc0000182, 0xc000009a
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
TAG = int.from_bytes(b'MCuA', 'little')  # C multi-character constant 'AuCM'.
PAGE = 4096
BOARD_PAGE, RAW_PAGE, TRANS_PAGE, OUT, STACK, IAT = range(0x1200000, 0x12c0000, 0x20000)
FDO = 0x1f00000  # Opaque identity; not a mapped DEVICE_OBJECT.
KERNEL = {'ExAllocatePoolWithTag', 'ExFreePoolWithTag', 'KeInitializeMutex', 'KeInitializeEvent',
          'KeInitializeDpc', 'MmMapIoSpace', 'MmUnmapIoSpace', 'RtlInitUnicodeString',
          'IoCreateSynchronizationEvent'}


def digest(data):
    return sha256(data).hexdigest()


def symbol(text, image, name, owner):
    pat = (r'^ *([\da-fA-F]{4}):([\da-fA-F]{8}) +' + re.escape(name) +
           r' +([\da-fA-F]{8})(?: +f)? +' + re.escape(owner) + r' *$')
    rows = re.findall(pat, text, re.M)
    require(len(rows) == 1, f'expected one {owner} symbol {name}')
    section, off, address = (int(s, 16) for s in rows[0])
    require(1 <= section <= len(image.pe.sections) and
            address == image.base + image.pe.sections[section - 1].VirtualAddress + off,
            f'MAP/PE mismatch for {name}')
    return address


@dataclass(frozen=True)
class Case:
    raw: bytes | None
    translated: bytes | None
    # Expected calls in guest order: (slot, translated start, selected length).
    grants: tuple
    status: int = 0  # MapResources, not BoardOpen
    logical_end: int = END
    fail: int | None = None  # zero-based MmMapIoSpace call to return NULL
    detail: bool = False


def fixture(split=True, *, reverse=False, identity=False, raw_end=END, trans_end=END,
            selected_end=END, detail=True):
    low_pa, high_pa = (CAR, CAR + HIGH) if identity else (0x243000000, 0x143000298)
    table = [('low' if split else 'Car', CAR, low_pa, LOW if split else raw_end, LOW if split else trans_end,
              LOW if split else selected_end)]
    if split:
        table.append(('high', CAR + HIGH, high_pa, raw_end - HIGH, trans_end - HIGH, selected_end - HIGH))
    for i, (slot, base, size) in enumerate(OTHER):
        table.append((slot, base, base if identity else 0x32100000 + PAGE * (i + 1), size, size, size))
    rr = [mem(r, n) for _, r, _, n, _, _ in table] + [irq(136, level=136)]
    tt = [mem(t, n) for _, _, t, _, n, _ in table] + [irq(0x6a)]
    grants = tuple((slot, t, n) for slot, _, t, _, _, n in table)
    order = slice(None, None, -1 if reverse else 1)
    return Case(cm(rr[order]), cm(tt[order]), grants, logical_end=selected_end, detail=detail), rr, tt


def cases(split):
    ordinary, _, _ = fixture(False)
    base, rr, tt = fixture()
    rev, _, _ = fixture(reverse=True)
    if not split:
        # The old one-pass parser can retain non-CAR slots if it encounters the short low last.
        return {'ordinary_500': ordinary,
                'ordinary_560': fixture(False, raw_end=EXT, trans_end=EXT, selected_end=EXT)[0],
                'split_low_first': replace(base, status=CONFIG, grants=()),
                'split_reversed': replace(rev, status=CONFIG, grants=rev.grants[:1:-1]),
                'map_failure_second': replace(ordinary, status=NOMEM, fail=1)}
    result = {'split_noncontiguous_above_4GiB': base, 'split_reversed': rev,
              'split_identity_translation': fixture(identity=True)[0],
              'optional_both_through_560': fixture(raw_end=EXT, trans_end=EXT, selected_end=EXT)[0],
              'ordinary_500': replace(ordinary, status=CONFIG, grants=(), detail=False)}

    def bad(key, r=rr, t=tt, *, rfull=1, tfull=1):
        result[key] = Case(None if r is None else cm(r, rfull), None if t is None else cm(t, tfull), (), CONFIG)

    def change(rows, i, descriptor):
        changed = rows.copy()
        changed[i] = descriptor
        return changed

    bad('null_raw', None); bad('null_translated', t=None)
    bad('two_raw_lists', rfull=2); bad('two_translated_lists', tfull=2)
    bad('partial_count_mismatch', rr, tt[:-1]); bad('no_partial_descriptors', [], [])
    for i, name in ((0, 'low'), (1, 'high'), (-2, 'noncar'), (-1, 'irq')):
        j = i % len(rr)
        bad('missing_' + name, rr[:j] + rr[j+1:], tt[:j] + tt[j+1:])
        bad('late_duplicate_' + name, rr + [rr[j]], tt + [tt[j]])
    low_pa, high_pa, other_pa = (row[1] for row in base.grants[:3])
    hlen = END - HIGH
    for key, pa in (('translated_same_low32_different_PA', low_pa - (1 << 32)),
                    ('translated_halves_adjacent', low_pa + LOW),
                    ('translated_high_crosses_4GiB', (1 << 32) - 16)):
        result[key] = replace(base, translated=cm(change(tt, 1, mem(pa, hlen))),
                              grants=(base.grants[0], ('high', pa, hlen), *base.grants[2:]))
    bad('optional_only_raw', change(rr, 1, mem(CAR + HIGH, EXT - HIGH)))
    bad('optional_only_translated', t=change(tt, 1, mem(high_pa, EXT - HIGH)))
    for key, n in (('partial_extension', hlen+4), ('past_spare_end', EXT-HIGH+4)):
        bad(key, change(rr, 1, mem(CAR+HIGH, n)), change(tt, 1, mem(high_pa, n)))
    for key, i, start, n in (
        ('low_short', 0, CAR, LOW - 1), ('low_spans_hole', 0, CAR, LOW + 4),
        ('high_short', 1, CAR + HIGH, hlen - 1), ('high_starts_in_gap', 1, CAR + HIGH - 4, hlen),
        ('high_starts_late', 1, CAR + HIGH + 4, hlen), ('raw_high_word_nonzero', 1, (1 << 32) + CAR + HIGH, hlen),
        ('noncar_raw_short', 2, OTHER[0][1], 3),
    ):
        bad(key, change(rr, i, mem(start, n)))
    for key, i, start, n in (
        ('translated_low_short', 0, low_pa, LOW - 1), ('translated_high_short', 1, high_pa, hlen - 1),
        ('translated_noncar_short', 2, other_pa, 3), ('translated_low_zero', 0, 0, LOW),
        ('translated_high_zero', 1, 0, hlen), ('translated_high_unaligned', 1, high_pa + 1, hlen),
        ('translated_high_wrap', 1, (1 << 64) - 4, hlen),
        ('translated_alias_halves', 1, low_pa, hlen), ('translated_overlap_4_bytes', 1, low_pa + LOW - 4, hlen),
        ('translated_alias_noncar_to_high', 2, high_pa + 4, 4),
    ):
        bad(key, t=change(tt, i, mem(start, n)))
    bad('translated_not_memory', t=change(tt, 1, irq(106)))
    bad('translated_low_oversize', t=change(tt, 0, mem(low_pa, LOW + 4)))
    def flags(desc, n):
        return desc[:2] + struct.pack('<H', n) + desc[4:]
    bad('raw_car_read_only', change(rr, 0, flags(rr[0], 1)))
    bad('translated_car_write_only', t=change(tt, 1, flags(tt[1], 2)))
    bad('memory_large_flags', t=change(tt, 2, flags(tt[2], 0x200)))
    bad('unknown_translated_alias_to_high', rr + [mem(0x71002000, 4)], tt + [mem(high_pa + 4, 4)])
    bad('unknown_raw_alias_to_noncar', rr + [mem(OTHER[0][1] - 4, 8)], tt + [mem(0x3b000000, 8)])
    bad('irq_wrong_gsi', change(rr, -1, irq(135, level=135)))
    bad('irq_translated_not_interrupt', t=change(tt, -1, tt[2]))
    bad('irq_latched', t=change(tt, -1, irq(106, flags=1)))
    bad('irq_msi', t=change(tt, -1, irq(106, flags=2)))
    for key, start, n in (('gap_word', CAR + LOW, 4), ('within_high', CAR + HIGH + 4, 4),
                          ('straddles_car_start', CAR - 4, 8), ('entire_gpu_hole', CAR + LOW, HIGH - LOW)):
        bad('unknown_' + key, rr + [mem(start, n)], tt + [mem(0x3b000000, n)])
    # The excess bytes below are not requested in MmMapIoSpace; they still matter to alias checks.
    more_raw = change(rr, 2, mem(OTHER[0][1], 0x10))
    more_trans = change(tt, 2, mem(other_pa, 0x10))
    result['noncar_clamped_with_disjoint_extra'] = replace(base,
        raw=cm(more_raw + [mem(0x71002000, 0x40)]), translated=cm(more_trans + [mem(0x3b000000, 0x40)]))
    bad('known_translated_tail_alias', more_raw, change(more_trans, 2, mem(high_pa - 4, 0x10)))
    for i in range(len(base.grants)):
        result[f'map_failure_{i+1:02}'] = replace(base, status=NOMEM, fail=i, detail=i in (2, len(base.grants)-1))
    ext = result['optional_both_through_560']
    result['optional_map_failure_last'] = replace(ext, status=NOMEM, fail=len(ext.grants)-1)
    return result


class BoardRun:
    """One fresh PE machine; only the listed external kernel entries can return a value."""

    def __init__(self, image, symbols, imports, layout, case, split):
        self.image, self.syms, self.layout, self.case, self.split = image, symbols, layout, case, split
        self.u = u = image.machine()
        self.size = layout['sizeof']
        require(0 < self.size <= PAGE and self.size % 8 == 0, 'invalid board size')
        self.board = BOARD_PAGE + PAGE - self.size  # A one-byte overrun reaches an unmapped page.
        self.maps, self.unmaps, self.live, self.api_counts = [], [], {}, Counter()
        self.status = self.car_end = self.high_bytes = self.first_map_saw_all = None
        self.in_parser = self.allocated = self.in_close = self.closed = False
        self.seen = [set(), set()]
        self.desc_buffers = []
        self.thunks = {}
        for page, data in [(RAW_PAGE, case.raw), (TRANS_PAGE, case.translated)]:
            if data is None:
                self.desc_buffers.append((0, 0))
                continue
            require(20 <= len(data) <= PAGE, 'invalid synthetic list size')
            addr = page + PAGE - len(data)
            u.mem_map(page, PAGE, UC_PROT_READ)
            u.mem_write(addr, data)
            u.hook_add(UC_HOOK_MEM_READ, self.list_read, len(self.desc_buffers), addr, page + PAGE - 1)
            self.desc_buffers.append((addr, len(data)))
        u.mem_map(STACK, 2*PAGE, UC_PROT_READ | UC_PROT_WRITE)
        u.mem_map(OUT, PAGE, UC_PROT_READ | UC_PROT_WRITE)
        self.w(OUT, 0xaaaaaaaa)
        u.mem_map(IAT, PAGE, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_write(IAT, b'\x00\xde' * (PAGE // 2))  # UDF; modeled imports return before executing this.
        for i, (address, name) in enumerate(imports.items()):
            if name is None:
                self.w(address, 0)  # Any non-modeled import faults; PortCls and HAL are not emulated.
            else:
                thunk = IAT + 4*i
                self.thunks[thunk] = name
                self.w(address, thunk | 1)
        u.hook_add(UC_HOOK_CODE, self.at_import, None, IAT, IAT + PAGE - 1)
        for name, callback in [('MapResources', self.enter_parser), ('MochaBoardClose', self.enter_close)]:
            u.hook_add(UC_HOOK_CODE, callback, None, symbols[name], symbols[name])

    def w(self, addr, n):
        self.u.mem_write(addr, struct.pack('<I', n))

    def r(self, addr):
        return struct.unpack('<I', self.u.mem_read(addr, 4))[0]

    def list_read(self, cpu, access, addr, size, value, which):
        if self.maps or not self.in_parser:
            return
        base, count = self.desc_buffers[which]
        # The first full list's partial descriptor array starts 20 bytes into CM_RESOURCE_LIST.
        first, end = max(addr, base + 20), min(addr + size, base + count)
        if first < end:
            self.seen[which].update(range((first-base-20)//16, (end-1-base-20)//16 + 1))

    def enter_parser(self, cpu, addr, size, _):
        require(self.allocated and not self.in_parser and self.status is None and
                [cpu.reg_read(r) for r in REGS[:3]] == [self.board, *(p for p, n in self.desc_buffers)],
                'BoardOpen did not pass the board and paired lists to MapResources')
        self.in_parser = True
        continuation = cpu.reg_read(UC_ARM_REG_LR) & ~1
        self.image.checked_rva(continuation, 2, executable=True)
        cpu.hook_add(UC_HOOK_CODE, self.leave_parser, None, continuation, continuation)

    def leave_parser(self, cpu, addr, size, _):
        require(self.in_parser and self.status is None, 'unexpected MapResources return')
        self.status = cpu.reg_read(REGS[0])
        expect_n = self.case.fail + 1 if self.case.fail is not None else len(self.case.grants)
        require((self.status, len(self.maps)) == (self.case.status, expect_n),
                f'parser returned {self.status:#x} after {len(self.maps)} maps; expected {self.case.status:#x}/{expect_n}')
        self.in_parser = False
        kept = {slot: va for slot, pa, n, va in self.maps}
        for i, slot in enumerate(SLOTS if self.split else ['Car', *SLOTS[1:]]):
            require(self.r(self.board + self.layout['regs'] + 4*i) == kept.get(slot, 0),
                    f'wrong retained VA in board slot {slot}')
        self.car_end = self.r(self.board + self.layout['carBytes'])
        if self.split:
            require(self.r(self.board + self.layout['carHigh']) == kept.get('high', 0), 'wrong retained high VA')
            self.high_bytes = self.r(self.board + self.layout['carHighBytes'])
        if self.status == 0:
            require(self.car_end == self.case.logical_end and
                    (not self.split or self.high_bytes == self.car_end - HIGH), 'incorrect logical or high extent length')

    def enter_close(self, cpu, addr, size, _):
        require(not self.in_close and not self.closed and self.allocated and self.status is not None and
                cpu.reg_read(REGS[0]) == self.board, 'unbalanced or premature BoardClose')
        self.in_close = True
        continuation = cpu.reg_read(UC_ARM_REG_LR) & ~1
        self.image.checked_rva(continuation, 2, executable=True)
        cpu.hook_add(UC_HOOK_CODE, self.leave_close, None, continuation, continuation)

    def leave_close(self, cpu, addr, size, _):
        require(self.in_close and not self.closed and not self.live and not self.allocated,
                'BoardClose returned before releasing all mappings and its board allocation')
        self.in_close, self.closed = False, True

    def map(self, pa, n, cache):
        index = len(self.maps)
        require(self.in_parser and cache == 0 and index < len(self.case.grants) and
                (self.case.fail is None or index <= self.case.fail), f'unexpected map {pa:#x}+{n:#x}')
        if not index:
            self.first_map_saw_all = all(seen == set(range((length-20)//16))
                                         for seen, (addr, length) in zip(self.seen, self.desc_buffers))
            require(not self.split or self.first_map_saw_all, 'candidate mapped before reading every descriptor pair')
        slot, want_pa, want_n = self.case.grants[index]
        require((pa, n) == (want_pa, want_n),
                f'map #{index+1} {pa:#x}+{n:#x}; expected {slot} {want_pa:#x}+{want_n:#x}')
        # Intentionally no host/guest mapping for these tokens, including the bytes in their shared pages.
        va = 0 if index == self.case.fail else 0x51000000 + index * 0x20000 + pa % PAGE
        if va:
            require(va not in self.live, 'modeled VA collision')
            self.live[va] = n
        self.maps.append((slot, pa, n, va))
        return va

    def at_import(self, cpu, addr, size, _):
        name = self.thunks.get(addr)
        require(name in KERNEL, f'jump outside a modeled kernel import: {addr:#x}')
        a, b, c, d = (cpu.reg_read(r) for r in REGS)
        self.api_counts[name] += 1
        ret = 0
        if name == 'ExAllocatePoolWithTag':
            require(not self.allocated and (a, b, c) == (0x200, self.size, TAG), 'unexpected board pool allocation')
            cpu.mem_map(BOARD_PAGE, PAGE, UC_PROT_READ | UC_PROT_WRITE)
            cpu.mem_write(self.board, b'\xad' * self.size)
            self.allocated = True
            ret = self.board
        elif name in ('KeInitializeMutex', 'KeInitializeEvent', 'KeInitializeDpc'):
            require(self.allocated and self.status is None and self.board <= a < self.board + self.size,
                    f'{name} on wrong object')
            if name == 'KeInitializeDpc':
                require((b, c) == (self.syms['PeriodDpc'] | 1, self.board), 'wrong DPC initialization')
        elif name == 'MmMapIoSpace':
            ret = self.map(a | (b << 32), c, d)
        elif name == 'MmUnmapIoSpace':
            require(self.in_close and a in self.live and self.live[a] == b,
                    f'unknown, duplicate or wrong-length unmap {a:#x}+{b:#x}')
            del self.live[a]
            self.unmaps.append((a, b))
        elif name == 'ExFreePoolWithTag':
            require(self.in_close and self.allocated and not self.live and (a,b) == (self.board,TAG),
                    'board free before releasing every acquired extent')
            self.allocated = False
            cpu.mem_unmap(BOARD_PAGE, PAGE)
        elif name == 'RtlInitUnicodeString':
            name_bytes = r'\BaseNamedObjects\MochaI2C1BusV1'.encode('utf-16-le')
            require(self.status == 0 and STACK <= a <= STACK + 2*PAGE - 8 and
                    bytes(cpu.mem_read(b, len(name_bytes)+2)) == name_bytes + b'\0\0', 'unexpected post-parse lock name')
            cpu.mem_write(a, struct.pack('<HHI', len(name_bytes), len(name_bytes)+2, b))
        elif name == 'IoCreateSynchronizationEvent':
            # NULL after a successful parse exercises actual BoardOpen fail -> BoardClose without starting devices.
            require(self.status == 0 and self.board <= b <= self.board + self.size - 4 and self.r(b) == 0,
                    'incorrect post-map event setup')
        else:
            raise ValueError('unhandled kernel import ' + name)
        cpu.reg_write(REGS[0], ret)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def run(self):
        u, case = self.u, self.case
        for reg, value in zip(REGS, (FDO, *(p for p, n in self.desc_buffers), OUT)):
            u.reg_write(reg, value)
        top = STACK + 2*PAGE
        u.reg_write(UC_ARM_REG_SP, top)
        u.reg_write(UC_ARM_REG_LR, self.image.base | 1)
        u.emu_start(self.syms['MochaBoardOpen'] | 1, self.image.base, count=200000)
        final = u.reg_read(REGS[0])
        require((u.reg_read(UC_ARM_REG_PC), u.reg_read(UC_ARM_REG_SP), final, self.r(OUT)) ==
                (self.image.base, top, case.status or NOMEM, 0), f'unbalanced BoardOpen or wrong final status {final:#x}')
        require(self.status is not None and self.closed and not self.in_close and not self.live and not self.allocated and
                self.api_counts['ExAllocatePoolWithTag'] == self.api_counts['ExFreePoolWithTag'] == 1 and
                self.api_counts['IoCreateSynchronizationEvent'] == int(case.status == 0), 'incomplete board unwind')
        report = dict(parser_status=f'0x{self.status:08x}', board_open_status=f'0x{final:08x}',
                      attempted_maps=len(self.maps), successful_maps=sum(bool(m[-1]) for m in self.maps),
                      exact_unmaps=len(self.unmaps), first_map_saw_all_descriptors=self.first_map_saw_all,
                      cm_sha256=[digest(data) if data is not None else None for data in (case.raw, case.translated)])
        if case.fail is not None:
            report['failed_map_1based'] = case.fail + 1
        if case.detail:
            report.update(car_bytes_at_parser_return=self.car_end, car_high_bytes_at_parser_return=self.high_bytes,
                          maps=[dict(slot=k, translated=hex(pa), bytes=n, returned_va=hex(va)) for k,pa,n,va in self.maps],
                          unmaps=[dict(va=hex(va), bytes=n) for va,n in self.unmaps])
        return report


def arm(folder, split):
    blob, map_bytes, layout_bytes = (folder.joinpath(n).read_bytes()
                                    for n in ('unsigned/MochaAud.sys', 'MochaAud.map', 'arm-layout.json'))
    manifest = json.loads((folder / 'build.json').read_bytes())
    sys_hash, map_hash, layout_hash = map(digest, (blob, map_bytes, layout_bytes))
    require(manifest['target'] == 'ARMNT 15035' and manifest['endpoint_only'] is False and
            (manifest['sys_sha256'], manifest['map_sha256']) == (sys_hash, map_hash), 'build identity mismatch')
    if not split:
        require((sys_hash, map_hash, layout_hash) == (OLD_SYS, OLD_MAP, OLD_LAYOUT), 'wrong latch reference')
    else:
        require(sys_hash != OLD_SYS and map_hash != OLD_MAP, 'expected separate split link')
    layout = json.loads(layout_bytes)
    require((layout['sizeof'], layout['regs'], layout['carBytes']) == (368 if split else 360, 0, 224) and
            (not split or (layout['carHigh'], layout['carHighBytes']) == (360, 364)), 'wrong board ABI')
    text = map_bytes.decode('ascii').replace('\r\n', '\n')
    image = DriverImage(blob)
    try:
        signature = image.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        require((signature.VirtualAddress, signature.Size) == (0, 0) and image.pe.verify_checksum() and
                not image.pe.OPTIONAL_HEADER.DATA_DIRECTORY[13].Size, 'expected valid unsigned private link')
        entries = {name: symbol(text, image, name, 'board.obj') for name in
                   ('MochaBoardOpen', 'MapResources', 'MochaBoardClose', 'PeriodDpc')}
        for address in entries.values():
            image.checked_rva(address, 2, executable=True)
        table_va = symbol(text, image, 'resources', 'board.obj')
        minimums = [('low' if split else 'Car', CAR, LOW if split else END), *OTHER]
        if split:
            minimums.append(('high', CAR + HIGH, END - HIGH))
        words = image.words(table_va, 2*len(minimums))
        require(list(zip(words[::2], words[1::2])) == [(base, n) for slot,base,n in minimums],
                'linked resource table differs from frozen raw identities/minimum lengths')
        imports = {}
        for lib in image.pe.DIRECTORY_ENTRY_IMPORT:
            for imp in lib.imports:
                name = imp.name.decode('ascii') if imp.name else None
                allowed = lib.dll.lower() == b'ntoskrnl.exe' and name in KERNEL
                if allowed:
                    require(imp.address == symbol(text, image, '__imp_' + name, 'ntoskrnl:ntoskrnl.exe'),
                            'MAP disagrees with kernel import ' + name)
                imports[imp.address] = name if allowed else None
        require(Counter(n for n in imports.values() if n) == Counter({k:1 for k in KERNEL}),
                'missing or duplicated modeled kernel import')
        results = {}
        for label, case in cases(split).items():
            try:
                results[label] = BoardRun(image, entries, imports, layout, case, split).run()
            except Exception as e:
                raise ValueError(f'{folder.name}/{label}: {e}') from e
        return dict(directory=folder.name, sys_sha256=sys_hash, map_sha256=map_hash, layout_sha256=layout_hash,
                    function_rvas={n:hex(addr-image.base) for n,addr in entries.items()},
                    raw_table_rva=hex(table_va-image.base),
                    raw_table=[dict(slot=slot, start=hex(pa), minimum_bytes=n) for slot,pa,n in minimums],
                    modeled_ntoskrnl_iat_rvas={n:hex(addr-image.base) for addr,n in imports.items() if n},
                    case_count=len(results),
                    parser_status_counts=dict(Counter(row['parser_status'] for row in results.values())), cases=results)
    finally:
        image.pe.close()


def replay(old_dir: Path, new_dir: Path) -> dict:
    """Return deterministic JSON data, or raise if a linked driver violates any expectation."""
    return dict(schema='mocha-audio-split-map-replay-v1', old=arm(Path(old_dir), False), new=arm(Path(new_dir), True),
                raw_car_base=hex(CAR), candidate_excluded_raw_half_open=[hex(CAR + LOW), hex(CAR + HIGH)],
                model='ARMNT BoardOpen calls MapResources and BoardClose in each actual private PE. '
                      'Synthetic raw/translated 32-bit CM lists; 64-bit physical addresses. Kernel imports only. '
                      'On parser success the modeled IoCreateSynchronizationEvent returns NULL to exercise cleanup; '
                      'board-open failure then is intentional, not parser rejection. MmMapIoSpace returns distinct '
                      'unmapped VA tokens; MmUnmapIoSpace is checked against the exact successful extents. '
                      'No board start, physical register access, Windows PnP assignment, thread, IRQ or DMA.')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('old_dir', type=Path)
    parser.add_argument('new_dir', type=Path)
    args = parser.parse_args()
    print(json.dumps(replay(args.old_dir, args.new_dir), sort_keys=True, indent=2))
