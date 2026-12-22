#!/usr/bin/python3
"""Execute the held, normal 15035 ARM32 IKsFormatSupport decision. No guest or driver load."""
import argparse
from collections import Counter
import json
import struct
from uuid import UUID

import pefile
import unicorn
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0 as R0, UC_ARM_REG_R1 as R1, UC_ARM_REG_R2 as R2,
                               UC_ARM_REG_R3 as R3, UC_ARM_REG_SP as SP)

from inputs import (DATA, STACK, TOP, STOP, PIN, PCM, SUCCESS, NO_MATCH, NOT_SUPPORTED, OVERFLOW, SHA,
                    digest, dll, eq, put, words, machine, execute, linked_range, builder_header, translate)

PART, KS, FMT, OUT, HEAP = [DATA + off for off in (0x100, 0x300, 0x800, 0x1000, 0x1800)]
HANDLE, GUARD = 0x1234, 0xa55a6996
IMPORTS = (b'EnterCriticalSection', b'LeaveCriticalSection', b'DeviceIoControl', b'GetLastError',
           b'CoTaskMemAlloc', b'CoTaskMemFree')
P, RSIZE, RDATA, X = 'propose.set', 'ranges.size', 'ranges.data', 'intersection.size'


def complete(header, rate):
    # Ordinary 2ch/16-bit WAVEFORMATEXTENSIBLE; it is not an Endpoint Builder probe.
    wfx = struct.pack('<HHIIHHHHI', 0xfffe, 2, rate, rate*4, 4, 16, 22, 16, 3) + PCM
    return struct.pack('<4I', 104, 0, 4, 0) + header[16:64] + wfx


class Replay:
    def __init__(self, mm, crt, dos, fmt, proposal, ranges):
        self.mm, self.dos, self.fmt, self.proposal = mm, dos, fmt, proposal
        self.ranges = None
        if ranges is not None:
            payload = b''.join(ranges)
            self.ranges = struct.pack('<II', 8 + len(payload), len(ranges)) + payload
        self.cpu = u = machine(mm, crt)
        self.pending_error, self.allocation, self.locked = None, 0, False
        self.io, self.events, self.io_hr, self.range_results, self.proposal_hr = [], [], [], [], []
        self.pcs, self.compares = Counter(), 0
        self.memcmp = crt.exports[b'memcmp']
        eq(self.memcmp - crt.base, 0xcd31, 'held msvcrt memcmp export')
        put(u, mm.imports[b'memcmp'], self.memcmp)
        self.stubs = {}
        for i, name in enumerate(IMPORTS, start=1):
            addr = STOP + 8*i
            u.mem_write(addr, b'\x70\x47')  # Thumb BX LR after this import's narrow host callback
            put(u, mm.imports[name], addr | 1)
            self.stubs[addr] = name
        put(u, PART + 4, 0)  # pin ID, KS object, interface vtable; no COM activation
        put(u, PART + 0x10, KS, mm.base + 0x1690)
        put(u, KS + 0x6c, HANDLE)
        u.mem_write(FMT, fmt)
        put(u, OUT - 4, GUARD, 0xffffffff, GUARD)
        u.hook_add(UC_HOOK_CODE, self.trace)

    def trace(self, u, addr, size, unused):
        if addr in self.stubs:
            self.callback(self.stubs[addr])
        elif addr == (self.memcmp & ~1):
            eq(u.reg_read(R2), 16, 'length passed to real memcmp')
            self.compares += 1
        elif self.mm.base <= addr < self.mm.base + self.mm.size:
            rva = addr - self.mm.base
            self.pcs[rva] += 1
            if rva == 0x1fdfe:  # result of the real synchronous I/O wrapper
                self.io_hr.append(u.reg_read(R0))
            elif rva == 0x22890:
                self.proposal_hr.append(u.reg_read(R0))
            elif rva == 0x228b4:
                self.range_results.append((u.reg_read(R0), words(u, OUT)[0]))

    def callback(self, name):
        u, arg = self.cpu, self.cpu.reg_read(R0)
        if name in (b'EnterCriticalSection', b'LeaveCriticalSection'):
            enter = name == b'EnterCriticalSection'
            eq((arg, self.locked), (KS + 0x7c, not enter), 'single-thread lock pairing')
            self.locked = enter
        elif name == b'DeviceIoControl':
            self.device_io()
        elif name == b'GetLastError':
            if self.pending_error is None:
                raise AssertionError('GetLastError without failed synchronous I/O')
            u.reg_write(R0, self.pending_error)
            self.pending_error = None
        elif name == b'CoTaskMemAlloc':
            eq((self.allocation, arg), (0, len(self.ranges)), 'range allocation')
            self.allocation = arg
            u.mem_write(HEAP, b'\xa5'*arg)
            u.reg_write(R0, HEAP)
        elif name == b'CoTaskMemFree':
            eq((arg, self.allocation), (HEAP, len(self.ranges)), 'range free')
            self.allocation = 0
        else:
            raise AssertionError(f'unexpected import {name!r}')

    def device_io(self):
        u = self.cpu
        eq((u.reg_read(R0), u.reg_read(R1), self.locked, self.pending_error),
           (HANDLE, 0x2f0003, True, None), 'IOCTL_KS_PROPERTY')
        req, n = u.reg_read(R2), u.reg_read(R3)
        eq(bytes(u.mem_read(req, 16)), PIN, 'KSPROPSETID_Pin')
        prop, verb, pin, reserved = words(u, req + 16, 4)
        buf, cap, returned, overlapped = words(u, u.reg_read(SP), 4)
        eq((pin, reserved, overlapped), (0, 0, 0), 'host pin, reserved, synchronous')
        eq(STACK <= returned <= TOP - 4, True, 'stack byte-count pointer')
        size = 0
        if prop == 14:
            eq((verb, n, buf, cap), (2, 32, FMT, len(self.fmt)), 'PROPOSEDATAFORMAT SET')
            eq(bytes(u.mem_read(buf, cap)), self.fmt, 'submitted bytes')
            op, status = P, self.proposal
        elif prop == 3:
            eq((verb, n), (1, 32), 'DATARANGES GET')
            size = len(self.ranges) if self.ranges is not None else 0
            if not buf:
                eq(cap, 0, 'range size request')
                op, status = RSIZE, OVERFLOW if self.ranges is not None else NOT_SUPPORTED
            else:
                eq((buf, cap, self.allocation), (HEAP, size, size), 'range data request')
                u.mem_write(buf, self.ranges)
                op, status = RDATA, SUCCESS
        elif prop == 4:
            eq((verb, n, buf, cap), (1, 128, 0, 0), 'DATAINTERSECTION GET size')
            eq(words(u, req + 32, 3), (96, 1, 88), 'intersection list header and first range size')
            eq(bytes(u.mem_read(req + 56, 48)), self.fmt[16:64], 'intersection major/sub/specifier')
            op, status = X, NO_MATCH   # independent negative response, NOT a range-matcher result
        else:
            raise AssertionError(f'unexpected pin property {prop}')
        put(u, returned, size)
        self.io.append(op)
        self.events.append(dict(op=op, ntstatus=f'0x{status:08x}', win32=self.dos[status],
                                property_bytes=n, data_capacity=cap, bytes_returned=size))
        if status != SUCCESS:
            self.pending_error = self.dos[status]  # computed by the executed held ntdll
        u.reg_write(R0, int(status == SUCCESS))

    def run(self):
        u = self.cpu
        table, = words(u, PART + 0x14)
        entry, = words(u, table + 12)
        eq(entry - self.mm.base, 0x22861, 'vtable method')
        for reg, value in ((R0, PART + 0x14), (R1, FMT), (R2, len(self.fmt)), (R3, OUT)):
            u.reg_write(reg, value)
        execute(u, entry)
        low, flag, high = words(u, OUT - 4, 3)
        eq((low, high, u.reg_read(SP)), (GUARD, GUARD, TOP), 'ABI / BOOL guards')
        eq((self.locked, self.allocation, self.pending_error), (False, 0, None), 'fixture cleanup')
        eq(bytes(u.mem_read(FMT, len(self.fmt))), self.fmt, 'unchanged format')
        return u.reg_read(R0), flag


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--json', action='store_true', help='emit deterministic evidence as JSON')
    args = ap.parse_args()
    mm, crt = dll('MMDevAPI.dll'), dll('msvcrt.dll')
    header = builder_header(dll('AudioEndpointBuilder.dll'))
    dos = translate(dll('ntdll.dll'))
    host = linked_range('candidate')
    eq(host, linked_range('control'), 'both independently linked ranges must be byte-identical')
    other = bytearray(host)
    other[32:48] = UUID('00000003-0000-0010-8000-00aa00389b71').bytes_le  # IEEE float, not wildcard
    struct.pack_into('<II', other, 68, 32, 32)
    wrong = bytes(other)
    stereo48, stereo44 = complete(header, 48000), complete(header, 44100)
    # Inputs / oracle: format, proposal response, returned ranges / final BOOL, decisive executed RVA.
    cases = [
        ('original', header, NO_MATCH, [host], 0, 0x22936),
        ('candidate', header, NOT_SUPPORTED, [host], 1, 0x22af8),
        ('range GET unavailable', header, NOT_SUPPORTED, None, 0, 0x228ea),
        ('empty list', header, NOT_SUPPORTED, [], 0, 0x228ea),
        ('wrong subtype', header, NOT_SUPPORTED, [wrong], 0, 0x228ea),
        ('wrong then exact', header, NOT_SUPPORTED, [wrong, host], 1, 0x22af8),
        ('complete accepted', stereo48, SUCCESS, [host], 1, 0x22928),
        ('complete range match', stereo48, NOT_SUPPORTED, [host], 1, 0x22b34),
        ('complete wrong rate', stereo44, NOT_SUPPORTED, [host], 0, 0x228ea),
    ]
    rows = []
    for name, fmt, nt, ranges, want, decisive in cases:
        h = Replay(mm, crt, dos, fmt, nt, ranges)
        hr, supported = h.run()
        eq((hr, supported), (0, want), name + ' final HRESULT/BOOL')
        phr = (0x80070000 | dos[nt]) if nt else 0
        eq(h.proposal_hr, [phr], name + ' held proposal HRESULT')
        look = nt == NOT_SUPPORTED
        expected_ops = [P] + ([RSIZE] if look else []) + ([RDATA] if look and ranges is not None else [])
        if look and not want:
            expected_ops.append(X)
        eq(h.io, expected_ops, name + ' property sequence')
        range_hr = 0x80070032 if ranges is None else 0
        io_results = {P: phr, RSIZE: range_hr, RDATA: 0, X: 0x80070491}
        eq(h.io_hr, [io_results[o] for o in expected_ops], name + ' per-call held I/O HRESULT')
        eq(h.range_results, [(range_hr, want)] if look else [], name + ' matcher result before intersection')
        eq(h.pcs[decisive] > 0, True, name + ' observed path marker')
        eq(h.pcs[0x229f8], int(look), name + ' actual range matcher entry')
        eq(h.pcs[0x22b34], int(look and len(fmt) == 104), name + ' detailed format check')
        count = len(ranges) if look and ranges is not None else 0
        eq(h.pcs[0x22a3c], count, name + ' number of range entries examined')
        if count:
            eq(h.compares >= count, True, name + ' actual CRT memcmp calls')
        for event, measured_hr in zip(h.events, h.io_hr, strict=True):
            event['io_hresult'] = f'0x{measured_hr:08x}'
        rows.append(dict(case=name, bytes=len(fmt), format_sha256=digest(fmt), proposal_ntstatus=f'0x{nt:08x}',
                         proposal_win32=dos[nt], proposal_hresult=f'0x{h.proposal_hr[0]:08x}',
                         range_fixture=None if ranges is None else ['linked' if r == host else 'float' for r in ranges],
                         io=h.events, range_count_examined=h.pcs[0x22a3c],
                         matcher_hresult=f'0x{h.range_results[0][0]:08x}' if look else None,
                         matcher_bool=h.range_results[0][1] if look else None, path_marker_rva=hex(decisive),
                         memcmp_calls=h.compares, hresult=f'0x{hr:08x}', supported=supported))
    if args.json:
        print(json.dumps(dict(sha256=SHA, header_sha256=digest(header), host_range_sha256=digest(host),
                              linked_range_hex=host.hex(), control_float_range_hex=wrong.hex(),
                              unicorn=unicorn.__version__, pefile=pefile.__version__, cases=rows), indent=2))
    else:
        for r in rows:
            sequence = ', '.join(e['op'] for e in r['io'])
            print(f"{r['case']:21} {r['bytes']:3} B  {r['proposal_hresult']}  {sequence:59} S_OK/{'TRUE' if r['supported'] else 'FALSE'}")
        print(f'PASS: {len(rows)} held Thumb method returns, exact property traces and matcher controls. No device or guest.')


if __name__ == '__main__':
    main()
