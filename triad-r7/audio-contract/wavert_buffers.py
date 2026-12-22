#!/usr/bin/python3 -B
"""Exercise linked WaveRT buffer allocation and replacement without opening a device."""
import argparse
import hashlib
from pathlib import Path

from unicorn import UC_PROT_READ, UC_PROT_WRITE

from formats import ks_format
from registration import DATA, HW, NO_MEM, Run
from replay import Frozen, SYS_SHA, require
from route_linked import OLD_MAP, OLD_MAP_SHA
from compare import verified_artifact

# ARM32 WDK MDL.ByteCount/ByteOffset, DMA_ADAPTER.DmaOperations, and the
# board's adapter, irq and control mutex. The linked code must use these actual
# locations to reach the checked HAL entries / return a usable MDL.
AD, OPS, IRQ, MDL, FMT, OUT = (DATA + i * 0x100 for i in range(0x30, 0x36))
COMMON, DMA_ADDR = 0x1801000, 0x20000000
INVALID, BAD_SIZE = 0xc000000d, 0xc0000206


class BufferRun(Run):
    def __init__(self, img, symbols):
        super().__init__(img, symbols, 'ok')
        self.w(HW + 0x88, AD)
        self.w(HW + 0x3c, IRQ)
        self.w(AD + 4, OPS)
        self.w(OPS + 8, self.stub('AllocCommon'))
        self.w(OPS + 12, self.stub('FreeCommon'))
        self.u.mem_map(COMMON - 4096, 0x100000 + 8192, UC_PROT_READ | UC_PROT_WRITE)
        self.common = self.mdl_live = self.mdl_built = None
        self.locks, self.trace = [], []
        self.inject = ''
        self.check()
        self.wave = self.ports['Wave']['mini']
        self.u.mem_write(FMT, ks_format())
        self.open_stream()

    def open_stream(self):
        self.w(OUT, 0)
        require(self.method(self.wave, 6, OUT, 0, 0, 0, FMT) == 0, 'NewStream failed')
        self.stream = self.r(OUT)
        require(self.stream in self.allocs, 'not a live stream')

    def api(self, name, a, b, c, d, e, f):
        if name in ('KeWaitForSingleObject', 'KeAcquireSpinLockRaiseToDpc', 'KeAcquireInterruptSpinLock'):
            require(a == HW+0x60 or a == IRQ or any(p <= a < p+n for p,n in self.allocs.items()), 'unknown lock')
            require(a not in self.locks, 'recursive lock')
            self.locks.append(a)
            return 0
        if name in ('KeReleaseMutex', 'KeReleaseSpinLock', 'KeReleaseInterruptSpinLock'):
            require(self.locks and self.locks.pop() == a, 'out-of-order unlock')
            return 0
        if name == 'AllocCommon':
            require(a == AD and d == 0 and self.common is None and b == self.want_pages and HW+0x60 in self.locks,
                    'incorrect HAL common buffer request')
            self.trace.append(name)
            if self.inject == 'no-memory': return 0
            va = COMMON + int(self.inject == 'unaligned-va')
            bus = {'unaligned-bus': DMA_ADDR+4, 'above-4g': 1 << 32,
                   'cross-4g': 0xfffffff0}.get(self.inject, DMA_ADDR)
            self.common = (b, va, bus)
            self.u.mem_write(c, bus.to_bytes(8, 'little'))
            self.u.mem_write(COMMON-16, b'\xa5' * (b+32))
            return va
        if name == 'FreeCommon':
            require(a == AD and self.common == (b, e, (d << 32) | c) and not f and
                    self.mdl_live is None and HW+0x60 in self.locks, 'incorrect HAL return or MDL still live')
            self.trace.append(name)
            self.common = None
            return 0
        if name == 'IoAllocateMdl':
            require(self.common == (self.want_pages, a, DMA_ADDR) and b == self.want_bytes and not (c or d or e) and
                    self.mdl_live is None, 'incorrect MDL request')
            require(bytes(self.u.mem_read(a-16, self.want_pages+32)) == b'\xa5'*16 + bytes(self.want_pages) + b'\xa5'*16,
                    'page allocation not fully cleared, or neighboring bytes touched')
            self.trace.append(name)
            if self.inject == 'no-mdl': return 0
            self.u.mem_write(MDL, bytes(48))
            self.w(MDL+16, a)  # StartVa
            self.w(MDL+20, b)  # ByteCount
            self.mdl_live = MDL
            return MDL
        if name == 'MmBuildMdlForNonPagedPool':
            require(self.mdl_live == a == MDL and self.mdl_built is None, 'incorrect MDL initialization')
            self.trace.append(name)
            self.mdl_built = a
            return 0
        if name == 'IoFreeMdl':
            require(self.mdl_live == self.mdl_built == a == MDL and self.common, 'wrong MDL release order')
            self.trace.append(name)
            self.mdl_live = self.mdl_built = None
            return 0
        return super().api(name, a, b, c, d, e, f)

    def allocate(self, requested, periods, expected, result, *, inject=''):
        self.want_bytes, self.want_pages = expected, (expected + 4095) & ~4095
        self.trace.clear()
        self.inject = inject
        self.u.mem_write(OUT-4, b'\xac'*24)
        outs = [OUT+i*4 for i in range(4)]
        rc = (self.method(self.stream, 6, requested, *outs) if periods is None else
              self.method(self.stream, 11, periods, requested, *outs))
        require(rc == result, f'alloc({requested}, {periods}, {inject}): {rc:#x} != {result:#x}')
        require(self.r(OUT-4) == self.r(OUT+16) == 0xacacacac and not self.locks, 'output guard or lock leak')
        if rc:
            # Only test outputs on success: WDK does not promise usable values after failure.
            return
        require([self.r(p) for p in outs] == [MDL, expected, 0, 0] and self.mdl_built == MDL and
                self.r(HW+0x80) == MDL and self.r(HW+0x9c) == expected, 'returned size/offset/cache or ownership mismatch')
        require(self.trace == ['AllocCommon', 'IoAllocateMdl', 'MmBuildMdlForNonPagedPool'], 'incomplete acquisition')

    def free(self, periods, size, mdl=MDL):
        self.trace.clear()
        self.method(self.stream, 7 if periods is None else 12, mdl, size)
        require(not self.locks, 'lock leak during Free')

    def empty(self):
        require(self.common is None and self.mdl_live is None and self.mdl_built is None and
                not self.r(HW+0x80) and not self.r(HW+0x84) and not self.r(HW+0x9c), 'retained DMA ownership')


def suite(img, symbols):
    # Hand-calculated independent ring geometries, not calls to ring.h.
    h = BufferRun(img, symbols)
    shapes = [(1920, None, 1920, 1920, 1), (1920, 2, 1920, 960, 1), (1936, 3, 1920, 640, 1),
              (4100, 2, 4096, 2048, 1), (65567, None, 65536, 32768, 2), (384, 2, 384, 192, 1)]
    for request, periods, count, bank, stride in shapes:
        h.allocate(request, periods, count, 0)
        require((h.r(HW+0xa0), h.r(HW+0xb0)) == (bank, stride), 'wrong hardware period or notification stride')
        h.allocate(request, periods, count, INVALID)
        require(not h.trace and h.mdl_live == MDL, 'duplicate allocation reached HAL')
        h.free(periods, count, MDL+0x40)
        require(not h.trace and h.mdl_live == MDL, 'foreign MDL released live allocation')
        h.free(periods, count)
        require(h.trace == ['IoFreeMdl', 'FreeCommon'], 'wrong free order')
        h.free(periods, count)
        require(not h.trace, 'duplicate release reached HAL')
        h.empty()
    invalid = [(0, None, INVALID), (191, None, BAD_SIZE), (192, 0, INVALID), (383, 2, BAD_SIZE),
               (1920, 481, INVALID), (1048577, None, BAD_SIZE)]
    for n, periods, rc in invalid:
        h.allocate(n, periods, 0, rc)
        require(not h.trace, 'invalid geometry reached HAL')
        h.empty()
    failures = {'no-memory':['AllocCommon'], 'unaligned-va':['AllocCommon','FreeCommon'],
                'unaligned-bus':['AllocCommon','FreeCommon'], 'above-4g':['AllocCommon','FreeCommon'],
                'cross-4g':['AllocCommon','FreeCommon'], 'no-mdl':['AllocCommon','IoAllocateMdl','FreeCommon']}
    for fault, expected in failures.items():
        h.allocate(1920, 2, 1920, NO_MEM, inject=fault)
        require(h.trace == expected, f'{fault}: {h.trace}')
        h.empty()
        h.allocate(1920, 2, 1920, 0)  # same stream, no stop/reopen
        h.free(2, 1920)
        h.empty()
    h.allocate(1936, 3, 1920, 0)
    h.trace.clear()
    require(h.method(h.stream, 2) == 0 and h.trace == ['IoFreeMdl','FreeCommon'], 'stream destructor did not release buffer')
    h.empty()
    h.open_stream()
    h.allocate(1920, None, 1920, 0)
    h.free(None, 1920)
    require(h.method(h.stream, 2) == 0 and len(h.allocs) == 3 and not h.locks, 'stream reopen/close leaked objects')
    h.empty()
    return len(shapes), len(invalid), len(failures)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('build', type=Path)
    b = p.parse_args().build
    img, symbols, digest = verified_artifact(b/'unsigned/MochaAud.sys', b/'MochaAud.map', b/'build.json')
    raw = OLD_MAP.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == OLD_MAP_SHA, 'wrong map for signed release')
    for name, d, txt, sha in [('signed', Frozen(), raw.decode('ascii').replace('\r\n','\n'), SYS_SHA),
                               ('private', img, symbols, digest)]:
        a, n, f = suite(d, txt)
        print(f'{name} {sha}: {a} geometries, {n} invalid requests, {f} HAL/MDL failures with same-stream retry; release/reopen OK.')
    print('Actual linked WaveRT stream, adapter and board allocator/free; modeled Windows/HAL. No stream RUN, endpoint or audio output.')


if __name__ == '__main__':
    main()
