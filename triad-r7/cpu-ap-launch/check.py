#!/usr/bin/python3 -B
"""Host replay of the Mocha R7 CPU1-3 launch chain. Nothing here touches a device.

Boot CPU: mal_launch() (ap-launch.c), mwg_qualify() and winacpi_fill_witnessed()
(../cpu-witness-gate) run natively; SMC, PMC, cache clean, clock and GIC are
recording callbacks.

AP: when the PMC model sees a CPU1-3 partition come on and an entry has been
registered, it starts that CPU in Unicorn in the state the stock TLK monitor
leaves it (../cpu-stock-monitor): NS SVC, A/I/F masked, MMU and caches off,
ACTLR 0 with NSACR.NS_SMP set, GIC CPU interface as the monitor left it, and
every general register filled with junk. The CPU runs the linked ap-entry.S
image from CPU0's page and then the pinned resident (resident.bin) from its
own page, both copied there by mal_launch().

Also: two junk patterns must give identical traces, mutated copies of
ap-launch.c and ap-entry.S must each fail, and ap-launch.c is cross-compiled
for ARMv7-A and scanned. Prints a JSON receipt; --verify compares it with
receipt.json, --write creates receipt.json once.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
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
ROOT = HERE.parents[1]
_spec = importlib.util.spec_from_file_location('witness_check', TRIAD / 'cpu-witness-gate/check.py')
wc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wc)          # also puts the board helpers on sys.path
from build_sd_diagnostic import require  # noqa: E402
import host_gates as hg  # noqa: E402

ENTRY_S, ENTRY_LD, LAUNCH = HERE / 'ap-entry.S', HERE / 'ap-entry.ld', HERE / 'ap-launch.c'
RECEIPT = HERE / 'receipt.json'
PINS = {
    TRIAD / 'cpu-witness-gate/witness-gate.c':
        '80d3c47eb80be2833e8f384e09de5b711f6c596077d04eb31f0684170b9a44f6',
    TRIAD / 'cpu-witness-gate/witness-fill.c':
        'ee539faac55b51274f2a5a5149028a4a46c98d55b83e6c10eb77ac626671f819',
    **wc.PINS,
}
GATE_C, FILL_C = list(PINS)[:2]

CPU0_PA = 0x8ff00000
PAGES = {n: CPU0_PA + 0x1000 * n for n in range(4)}   # contiguous, as winprobe allocates
BOOT_IF, IFACE, SGI = 0, {1: 1, 2: 2, 3: 3}, 6
WAKE = BOOT_IF << 10 | SGI
ARM1, RDY1 = 0x314d5241, 0x31594452
TOGGLE, STATUS, START = 0x30, 0x38, 0x100
GICD, GICC = 0x50041000, 0x50042000

ENTRY_OK_WRITES = [('actlr', 0x40), ('gicd', 0x180, 0xffff0000), ('gicd', 0x100, 0xffff),
                   ('gicc', 4, 0xf0), ('gicc', 0, 1)]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def rel(path):
    return str(Path(path).relative_to(ROOT))


def tool(name):
    return str(ROOT / '.deps/sysroot/usr/bin' / ('arm-linux-gnueabihf-' + name))


TOOL_ENV = dict(os.environ, LC_ALL='C', LD_LIBRARY_PATH='{0}/lib/x86_64-linux-gnu:{0}/lib'.format(
    ROOT / '.deps/sysroot/usr'))


def run(*cmd):
    return subprocess.run([str(c) for c in cmd], env=TOOL_ENV, check=True, capture_output=True,
                          text=True, timeout=60).stdout


def build_entry(work, text, tag):
    src, obj, elf, raw = (work / f'entry-{tag}{s}' for s in ('.S', '.o', '.elf', '.bin'))
    src.write_text(text)
    run(tool('as'), '-mcpu=cortex-a15', '-o', obj, src)
    run(tool('ld.bfd'), '--fatal-warnings', '--no-undefined', '-T', ENTRY_LD, '-o', elf, obj)
    require('There are no relocations' in run(tool('readelf'), '-rW', elf), 'entry has relocations')
    sym = {n: int(a, 16) for a, _, n in (line.split() for line in run(tool('nm'), '-n', elf).splitlines())}
    run(tool('objcopy'), '-O', 'binary', '-j', '.entry', elf, raw)
    data = raw.read_bytes()
    require(len(data) == sym['mocha_ap_entry_end'], 'entry image extent')
    return data, sym


HOST_LAUNCH = r'''
u32 host_launch(const struct mwg_core *cores, const struct mwg_resident *r,
                const struct mal_entry *e, const struct mal_platform *p, u8 *result)
{
    return mal_launch(cores, r, e, p, result);
}
u32 host_mal_abi(void) { return sizeof(struct mal_entry) | sizeof(struct mal_platform) << 8; }
'''


class MalEntry(ctypes.Structure):
    _fields_ = [('code', ctypes.c_void_p), ('code_len', ctypes.c_uint32), ('pages_offset', ctypes.c_uint32)]


CLEAN = wc.INV
NS = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p)
SMC = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32)
PRD = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32)
PWR = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)


class MalPlatform(ctypes.Structure):
    _fields_ = [('now_ms', wc.NOW), ('clean', CLEAN), ('barrier', wc.BAR), ('non_secure', NS),
                ('smc', SMC), ('pmc_read', PRD), ('pmc_write', PWR), ('ctx', ctypes.c_void_p)]


def build(work, tag, gate, fill, launch):
    shim = 'static uintptr_t origin;\n#define nomap_to_sysmem(p) (0x84000000u + (u32)((uintptr_t)(p)-origin))'
    source = '\n'.join([hg.ENV, *wc.production(shim), gate, fill, launch, wc.HOST_API, HOST_LAUNCH])
    lib = ctypes.CDLL(str(hg.native(work, 'launch-' + tag, source, flags=('-shared', '-fPIC'))))
    P = ctypes.POINTER
    lib.host_launch.argtypes = [P(wc.Core), P(wc.Resident), P(MalEntry), P(MalPlatform), P(ctypes.c_uint8)]
    lib.host_launch.restype = ctypes.c_uint32
    lib.host_qualify.argtypes = [P(wc.Core), P(wc.Resident), P(wc.Platform), P(ctypes.c_uint8)]
    lib.host_qualify.restype = ctypes.c_uint32
    lib.host_fill.argtypes = [P(ctypes.c_uint8), ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                              P(wc.Core), ctypes.c_uint32]
    lib.host_fill.restype = ctypes.c_int
    lib.host_abi.restype = lib.host_mal_abi.restype = ctypes.c_uint32
    abi, mal = lib.host_abi(), lib.host_mal_abi()
    require((abi & 0xff, abi >> 8 & 0xff, abi >> 16, mal & 0xff, mal >> 8) ==
            (ctypes.sizeof(wc.Core), ctypes.sizeof(wc.Resident), ctypes.sizeof(wc.Platform),
             ctypes.sizeof(MalEntry), ctypes.sizeof(MalPlatform)), 'ctypes ABI')
    return lib


class AP:
    """One CPU leaving the TLK monitor for the registered NS entry."""

    def __init__(self, world, n, fx, junk):
        self.w, self.n, self.fx = world, n, fx
        self.page = world.page_pa[n]
        self.writes, self.term = [], None
        m = self.m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        for pa, data in world.mem.items():
            m.mem_map(pa, 4096)
            m.mem_write(pa, bytes(data))
        for base, dev in ((0x70000000, 'hid'), (0x60007000, 'flow'), (GICD, 'gicd'), (GICC, 'gicc')):
            m.mmio_map(base, 0x1000, self.mmio_read, dev, self.mmio_write, dev)
        self.gicc = {0: fx.get('gicc_ctlr', 0x21), 4: fx.get('pmr', 0xfe), 0xc: 1023, 0x18: 1023}
        self.cp = {(0, 0, 0, 0): 0x412fc0f1, (0, 0, 0, 5): fx.get('mpidr', 0x80000000 | n),
                   (0, 1, 0, 0): fx.get('sctlr', 0x00c50078)}
        self.actlr, self.ns_smp = 0, fx.get('ns_smp', True)
        self.entry = (world.entry_pa, world.entry_pa + len(world.entry_raw))
        self.own = (self.page + 0x800, self.page + 0x800 + len(world.raw)) if n else (0, 0)
        m.hook_add(uc.UC_HOOK_CODE, self.code)
        m.hook_add(uc.UC_HOOK_MEM_WRITE, self.store, begin=min(world.mem), end=max(world.mem) + 0xfff)
        for i in range(13):
            m.reg_write(getattr(arm, f'UC_ARM_REG_R{i}'), (junk * 0x9e3779b1 + i * 0x1010101) & 0xffffffff)
        m.reg_write(arm.UC_ARM_REG_SP, junk * 0x10001 & 0xffffffff)
        m.reg_write(arm.UC_ARM_REG_LR, ~junk & 0xffffffff)
        m.reg_write(arm.UC_ARM_REG_CPSR, fx.get('cpsr', 0x1d3))

    def where(self):
        pc = self.m.reg_read(arm.UC_ARM_REG_PC)
        return 'entry' if self.entry[0] <= pc < self.entry[1] else 'resident'

    def code(self, m, pc, size, _):
        if not (self.entry[0] <= pc < self.entry[1] or self.own[0] <= pc < self.own[1]):
            self.term = 'escaped to 0x%08x' % pc
            m.emu_stop()
            return
        op = struct.unpack('<I', m.mem_read(pc, 4))[0]
        if op == 0xe320f003:                                  # stop before WFI
            self.term = 'wait' if pc == self.page + self.w.wait else 'hold in ' + self.where()
            m.emu_stop()
            return
        if op & 0x0f000f10 == 0x0e000f10 and op >> 28 == 0xe:  # MRC/MCR p15
            key, rt = (op >> 21 & 7, op >> 16 & 15, op & 15, op >> 5 & 7), op >> 12 & 15
            reg = getattr(arm, f'UC_ARM_REG_R{rt}')
            if op & 0x00100000:
                require(key in self.cp or key == (0, 1, 0, 1), f'unexpected CP15 read {key}')
                m.reg_write(reg, self.actlr if key == (0, 1, 0, 1) else self.cp[key])
            else:
                require(key == (0, 1, 0, 1), f'unexpected CP15 write {key}')
                value = m.reg_read(reg)
                self.writes.append(('actlr', value))
                if self.ns_smp:                               # NS writes reach SMP only
                    self.actlr = self.actlr & ~0x40 | value & 0x40
            m.reg_write(arm.UC_ARM_REG_PC, pc + 4)

    def store(self, m, access, address, size, value, _):
        ok = size == 4 and (self.page + 0xf20 <= address < self.page + 0xf38 or
                            address in (self.page + 8, self.page + 12))
        if not ok:
            self.term = 'stray store to 0x%08x' % address
            m.emu_stop()
        self.writes.append(('mem', address - self.page, value))

    def mmio_read(self, m, off, size, dev):
        if dev == 'hid' and off == 0x804:
            return 0x4011
        if dev == 'flow' and off == 0x2c:
            return self.fx.get('cluster_ctl', 0)
        if dev == 'gicd' and off == 0:
            return 1
        if dev == 'gicd' and 0x800 <= off < 0x804:
            return (1 << IFACE.get(self.n, 0)) * (0x01010101 if size == 4 else 1)
        if dev == 'gicc' and off in self.gicc:
            return self.gicc[off]
        self.term = f'unexpected read {dev}+0x{off:x}'
        m.emu_stop()
        return 0

    def mmio_write(self, m, off, size, value, dev):
        self.writes.append((dev, off, value))
        if (dev, off) not in (('gicd', 0x180), ('gicd', 0x100), ('gicc', 0), ('gicc', 4), ('gicc', 0x10)):
            self.term = f'unexpected write {dev}+0x{off:x}'
            m.emu_stop()
        elif dev == 'gicc' and off in (0, 4):
            self.gicc[off] = value

    def run(self, start):
        self.term = None
        self.m.emu_start(start, 0, count=1500)
        if self.term is None:
            self.term = 'instruction bound'
        return self.term

    def wake(self, hppir, iar):
        require(self.term == 'wait', 'no waiting AP to wake')
        self.gicc[0x18], self.gicc[0xc] = hppir, iar
        return self.run(self.page + self.w.wait + 4)


class World:
    def __init__(self, lib, entry_raw, entry_sym, raw, sym, case, junk=0):
        self.lib, self.case, self.fx = lib, case, case.get('fx', {})
        self.entry_raw, self.raw, self.wait = entry_raw, raw, sym['resident_wait']
        self.events, self.errors, self.aps, self.t_l, self.t_g = [], [], {}, 0, 0
        self.junk, self.entry_pa = junk, None
        config = case.get('config', {})
        self.page_pa = {n: config.get(n, {}).get('page_pa', PAGES[n]) for n in range(4)}
        installer = b'\xff' * 4 + bytes(4092)          # winprobe_install_acpi: zero + invalid ID
        self.bufs = {n: (ctypes.c_char * 4096).from_buffer_copy(installer) for n in range(4)}
        self.mem = {self.page_pa[n]: bytearray(installer) for n in range(4)}
        self.status = 1 << 14 | sum(1 << (n + 8) for n in self.fx.get('already_on', ()))
        self.busy = self.fx.get('busy_reads', 0)
        self.cores = (wc.Core * 4)()
        for n in range(4):
            values = dict(page=ctypes.addressof(self.bufs[n]), page_pa=self.page_pa[n],
                          iface=BOOT_IF if n == 0 else IFACE[n], generation=0 if n == 0 else 0x5a000000 | n,
                          wake=0 if n == 0 else WAKE, sctlr_z=0)
            values.update(config.get(n, {}))
            for key, value in values.items():
                setattr(self.cores[n], key, value)
        self.code = (ctypes.c_char * len(raw)).from_buffer_copy(raw)
        self.resident = wc.Resident(ctypes.addressof(self.code), len(raw), self.wait)
        self.ecode = (ctypes.c_char * len(entry_raw)).from_buffer_copy(entry_raw)
        self.entry = MalEntry(ctypes.addressof(self.ecode), len(entry_raw), entry_sym['mocha_ap_pages'])
        g = self.guard
        self.keep = [wc.NOW(g(self.l_now, 0)), CLEAN(g(self.clean)), wc.BAR(g(self.l_barrier)),
                     NS(g(self.non_secure, False)), SMC(g(self.smc, 1)), PRD(g(self.pmc_read, 0)),
                     PWR(g(self.pmc_write)),
                     wc.NOW(g(self.g_now, 0)), wc.INV(g(self.invalidate)), wc.BAR(g(self.g_barrier)),
                     wc.RD(g(self.itargets, 0)), wc.WR(g(self.sgir))]
        self.lplat = MalPlatform(*self.keep[:7], None)
        self.gplat = wc.Platform(*self.keep[7:], None)

    def guard(self, fn, default=None):
        def wrapped(*args):
            try:
                return fn(*args)
            except Exception as exc:
                self.errors.append(f'{fn.__name__}: {exc}')
                return default
        return wrapped

    def page_of(self, address):
        n = next((k for k, b in self.bufs.items() if 0 <= address - ctypes.addressof(b) < 4096), None)
        require(n is not None, 'access outside the parking pages')
        return n, address - ctypes.addressof(self.bufs[n])

    # ---- boot CPU, launch -------------------------------------------------
    def l_now(self, _):
        value, self.t_l = self.t_l, self.t_l + 1
        return value

    def clean(self, _, address, length):
        n, off = self.page_of(address)
        require(off + length <= 4096, 'clean past the page')
        data = bytes(self.bufs[n].raw[off:off + length])
        self.mem[self.page_pa[n]][off:off + length] = data
        for ap in self.aps.values():
            ap.m.mem_write(self.page_pa[n] + off, data)
        self.events.append(('clean', n, off, length))

    def l_barrier(self, _):
        self.events.append(('barrier',))

    def non_secure(self, _):
        self.events.append(('ns?',))
        return self.fx.get('non_secure', True)

    def smc(self, _, fn, a1, a2):
        self.events.append(('smc', fn, a1, a2))
        ret = self.fx.get('smc_ret', 0)
        if fn == 0x82000001 and ret == 0:
            self.entry_pa = a1
        for hook in self.case.get('after_smc', ()):
            hook(self)
        return ret

    def pmc_read(self, _, off):
        require(off in (TOGGLE, STATUS), f'PMC read +0x{off:x}')
        if off == STATUS:
            value = self.status
        else:
            value, self.busy = (START if self.busy else 0), max(self.busy - 1, 0)
        self.events.append(('pmc_r', off, value))
        return value

    def pmc_write(self, _, off, value):
        self.events.append(('pmc_w', off, value))
        require(off == TOGGLE and value & START and not value & ~0x11f, f'PMC write +0x{off:x}={value:#x}')
        pid = value & 0x1f
        if pid in self.fx.get('never_on', ()):
            return
        self.status ^= 1 << pid
        if 9 <= pid <= 11 and self.status >> pid & 1:
            self.power_on(pid - 8)

    def power_on(self, n):
        if self.entry_pa is None:                      # monitor spins on a null entry
            self.events.append(('ap', n, 'monitor spin: no entry'))
            return
        ap = self.aps[n] = AP(self, n, self.case.get('ap', {}).get(n, {}), self.junk + n)
        self.events.append(('ap', n, ap.run(self.entry_pa)))

    # ---- boot CPU, gate ---------------------------------------------------
    def g_now(self, _):
        value, self.t_g = self.t_g, self.t_g + 10
        return value

    def invalidate(self, _, address, length):
        n, off = self.page_of(address)
        require(n and (off, length) in wc.GIC_PAGES, 'unexpected invalidate')
        require(bytes(self.bufs[n].raw) == self.shadow[n], 'gate wrote to a parking page')
        src = self.aps[n].m.mem_read(self.page_pa[n] + off, length) if n in self.aps \
            else self.mem[self.page_pa[n]][off:off + length]
        ctypes.memmove(ctypes.addressof(self.bufs[n]) + off, bytes(src), length)
        self.shadow[n] = bytes(self.bufs[n].raw)

    def g_barrier(self, _):
        self.events.append(('g_barrier',))

    def itargets(self, _):
        return (1 << BOOT_IF) * 0x01010101

    def sgir(self, _, value):
        self.events.append(('sgir', value))
        require(self.events[-2] == ('g_barrier',), 'SGI without a barrier')
        n = next(k for k in (1, 2, 3) if 1 << (16 + IFACE[k]) == value & 0x00ff0000)
        require(struct.unpack_from('<I', self.bufs[n], 0xf20)[0] == ARM1, 'SGI before ARM1')
        if n in self.aps and self.aps[n].term == 'wait' and n not in self.case.get('drop_sgi', ()):
            self.events.append(('ap', n, self.aps[n].wake(value & 15, BOOT_IF << 10 | value & 15)))

    def go(self, launch_names, gate_names):
        lres, gres = (ctypes.c_uint8 * 4)(), (ctypes.c_uint8 * 4)()
        launched = self.lib.host_launch(self.cores, ctypes.byref(self.resident), ctypes.byref(self.entry),
                                        ctypes.byref(self.lplat), lres)
        for n in self.case.get('extra_entrants', ()):     # e.g. CPU0 through the same entry
            ap = AP(self, n, dict(mpidr=0x80000000 | n), self.junk + 7)
            self.events.append(('entrant', n, ap.run(self.entry_pa), tuple(ap.writes)))
        self.shadow = {n: bytes(b.raw) for n, b in self.bufs.items()}
        mask = self.lib.host_qualify(self.cores, ctypes.byref(self.resident), ctypes.byref(self.gplat), gres)
        require(not self.errors, f"{self.case['name']}: {self.errors[0] if self.errors else ''}")
        return launched, [launch_names[x] for x in lres][1:], mask, [gate_names[x] for x in gres][1:]


def tamper_table(slot, page):
    def hook(world):
        off = 0x800 + world.entry.pages_offset + 4 * slot
        world.mem[CPU0_PA][off:off + 4] = struct.pack('<I', page)
    return hook


CASES = []


def case(name, launch, gate, toggles, smc=True, **kw):
    CASES.append(dict(name=name, launch=launch, gate=gate, toggles=toggles, smc=smc, **kw))


P, NA = 'POWERED', 'NO_ARM'
case('all three CPUs', [P, P, P], ['OK', 'OK', 'OK'], [1, 2, 3])
case('CPU2 partition already powered', [P, 'ALREADY_ON', P], ['OK', NA, 'OK'], [1, 3],
     fx=dict(already_on=(2,)))
case('boot CPU in secure state', ['SECURE_STATE'] * 3, [NA] * 3, [], smc=False, fx=dict(non_secure=False))
case('monitor refuses the entry', ['SMC_REFUSED'] * 3, [NA] * 3, [], fx=dict(smc_ret=0xffffffff))
case('PMC busy before CPU1', ['PMC_BUSY', P, P], [NA, 'OK', 'OK'], [2, 3], fx=dict(busy_reads=2))
case('CPU3 partition never comes on', [P, P, 'POWER_TIMEOUT'], ['OK', 'OK', NA], [1, 2, 3],
     fx=dict(never_on=(11,)))
case('CPU3 page below the resident window', [P, P, 'BAD_CONFIG'], ['OK', 'OK', NA], [1, 2],
     config={3: dict(page_pa=0x7ff03000)})
case('CPU2 reports cluster 1', [P, P, P], ['OK', NA, 'OK'], [1, 2, 3],
     ap={2: dict(mpidr=0x80000102)}, entry_holds={2: []})
case('CPU1 leaves the monitor with the D-cache on', [P, P, P], [NA, 'OK', 'OK'], [1, 2, 3],
     ap={1: dict(sctlr=0x00c5007c)}, entry_holds={1: []})
case('CPU3 leaves the monitor in IRQ mode', [P, P, P], ['OK', 'OK', NA], [1, 2, 3],
     ap={3: dict(cpsr=0x1d2)}, entry_holds={3: []})
case('CPU2 ACTLR write ignored (no NS_SMP)', [P, P, P], ['OK', NA, 'OK'], [1, 2, 3],
     ap={2: dict(ns_smp=False)}, entry_holds={2: [('actlr', 0x40)]})
case('CPU1 table slot changed to CPU2 page after clean', [P, P, P], [NA, 'OK', 'OK'], [1, 2, 3],
     after_smc=[tamper_table(0, PAGES[2])], entry_holds={1: []})
case('SGI to CPU3 lost', [P, P, P], ['OK', 'OK', 'NO_READY'], [1, 2, 3], drop_sgi=(3,))
case('CPU0 also arrives at the entry', [P, P, P], ['OK', 'OK', 'OK'], [1, 2, 3], extra_entrants=(0,))


def check_bsp(c, w, launched):
    label, ev = c['name'], w.events
    smcs = [e for e in ev if e[0] == 'smc']
    require(smcs == ([('smc', 0x82000001, CPU0_PA + 0x800, 0)] if c['smc'] else []), f'{label}: SMC {smcs}')
    writes = [e[2] for e in ev if e[0] == 'pmc_w']
    require(writes == [START | (n + 8) for n in c['toggles']], f'{label}: toggles {writes}')
    first_issue = next((i for i, e in enumerate(ev) if e[0] in ('ns?', 'smc', 'pmc_r', 'pmc_w')), len(ev))
    cleans = {e[1:] for e in ev[:first_issue] if e[0] == 'clean'}
    usable = [n for n in (1, 2, 3) if c['launch'][n - 1] != 'BAD_CONFIG']
    want = {(0, 0x800, 0x800)} | {(n, 0, 16) for n in usable} | {(n, 0x800, 0x800) for n in usable}
    require(cleans == want and ev[first_issue - 1] == ('barrier',), f'{label}: cleans {sorted(cleans)}')
    require(not [e for e in ev[first_issue:] if e[0] == 'clean'], f'{label}: clean after issue')
    for i, e in enumerate(ev):
        if e[0] == 'pmc_w':
            pid = e[2] & 0x1f
            reads = [x for x in ev[:i] if x[0] == 'pmc_r']
            require(ev[i - 1] == ('barrier',) and reads[-1] == ('pmc_r', TOGGLE, 0) and
                    any(x[1] == STATUS and not x[2] >> pid & 1 for x in reads), f'{label}: toggle order')
    for n in range(4):
        require(bytes(w.bufs[n].raw[16:0x800]) == bytes(0x7f0), f'{label}: OS half of page {n} changed')
    require(launched == sum(1 << (i + 1) for i, r in enumerate(c['launch']) if r == P), f'{label}: launched')


def check_aps(c, w, mask):
    label, out = c['name'], {}
    for n in (1, 2, 3):
        if n not in w.aps:
            continue
        ap = w.aps[n]
        entry_writes = [x for x in ap.writes if x[0] != 'mem' and x[:2] != ('gicc', 0x10)]  # not the resident's
        if n in c.get('entry_holds', {}):
            require(ap.term == 'hold in entry' and entry_writes == c['entry_holds'][n],
                    f'{label}: CPU{n} entry hold {ap.term} {entry_writes}')
        else:
            require(entry_writes == ENTRY_OK_WRITES, f'{label}: CPU{n} entry writes {entry_writes}')
            require(ap.term == 'wait', f'{label}: CPU{n} ended {ap.term}')
        state = bytes(ap.m.mem_read(ap.page + 0xf20, 4))
        require(not mask >> n & 1 or struct.unpack('<I', state)[0] == RDY1, f'{label}: CPU{n} not RDY1')
        out[f'CPU{n}'] = dict(end=ap.term, entry_writes=[list(x) for x in entry_writes],
                              receipt_state=state.decode() if state.isalnum() else '0x' + state[::-1].hex())
    for e in w.events:
        if e[0] == 'entrant':
            require(e[2] == 'hold in entry' and not e[3], f'{label}: CPU{e[1]} entrant {e[2]} {e[3]}')
            out[f'CPU{e[1]} (entrant)'] = dict(end=e[2], entry_writes=[])
    return out


def run_cases(lib, entry_raw, entry_sym, raw, sym, names):
    out, traces = [], {}
    for c in CASES:
        w = World(lib, entry_raw, entry_sym, raw, sym, c)
        launched, lres, mask, gres = w.go(*names)
        label = c['name']
        require(lres == c['launch'], f'{label}: launch {lres}')
        require(gres == c['gate'], f'{label}: gate {gres}')
        require(mask == sum(1 << (i + 1) for i, r in enumerate(gres) if r == 'OK'), f'{label}: mask')
        check_bsp(c, w, launched)
        aps = check_aps(c, w, mask)
        rows = wc.madt_rows(wc.split_tables(lib, w.cores, mask)['APIC'])
        require(rows == wc.expected_rows(w.cores, mask), f'{label}: MADT {rows}')
        traces[label] = (w.events, {n: ap.writes for n, ap in w.aps.items()})
        out.append(dict(case=label, launch=lres, launched='0x%x' % launched, gate=gres, mask='0x%x' % mask,
                        smc=['0x%08x r1=0x%08x r2=%d' % e[1:] for e in w.events if e[0] == 'smc'],
                        pmc_writes=['PWRGATE_TOGGLE=0x%03x' % e[2] for e in w.events if e[0] == 'pmc_w'],
                        aps=aps, madt_gicc=[dict(uid=u, gic_if=i, parked='0x%x' % p) for u, i, p, _, _ in rows]))
    first = CASES[0]
    again = World(lib, entry_raw, entry_sym, raw, sym, first, junk=0x13579bdf)
    again.go(*names)
    require((again.events, {n: ap.writes for n, ap in again.aps.items()}) == traces[first['name']],
            'entry depends on register contents left by the monitor')
    return out


def enum(text, name, prefix):
    return re.findall(r'^\s*' + prefix + r'(\w+),', re.search(r'enum ' + name + r' \{(.*?)\};', text, re.S)[1], re.M)


def suite(work, tag, gate, fill, launch, entry_text, raw, sym):
    entry_raw, entry_sym = build_entry(work, entry_text, tag)
    lib = build(work, tag, gate, fill, launch)
    names = (enum(launch, 'mal_result', 'MAL_'), enum(gate, 'mwg_result', 'MWG_'))
    return entry_raw, entry_sym, run_cases(lib, entry_raw, entry_sym, raw, sym, names)


MUTATIONS = [
    ('toggle without reading the status bit', 'launch',
     '\t\tif (p->pmc_read(p->ctx, MAL_PMC_PWRGATE_STATUS) & BIT(id)) {',
     '\t\tif (0 & p->pmc_read(p->ctx, MAL_PMC_PWRGATE_STATUS) & BIT(id)) {'),
    ('no barrier before the toggle', 'launch',
     '\t\tp->barrier(p->ctx);\n\t\tp->pmc_write(', '\t\tp->pmc_write('),
    ('ignore the SMC return value', 'launch', '\tif (p->smc(p->ctx,', '\tif (0 & p->smc(p->ctx,'),
    ('register the page base, not the entry', 'launch',
     '\t\t   cores[0].page_pa + MAL_ENTRY_OFFSET, 0)) {', '\t\t   cores[0].page_pa, 0)) {'),
    ('partition number n+7', 'launch', '((n) + 8)', '((n) + 7)'),
    ('skip cleaning the AP firmware half', 'launch',
     '\tp->clean(p->ctx, c->page + MWG_CODE_OFFSET, EFI_PAGE_SIZE - MWG_CODE_OFFSET);\n', ''),
    ('do not wait for TOGGLE.START', 'launch',
     '\t\tif (busy) {\n\t\t\tresult[n] = MAL_PMC_BUSY;\n\t\t\tcontinue;\n\t\t}\n', ''),
    ('launch in secure state', 'launch', '\tif (!p->non_secure(p->ctx)) {', '\tif (0 & !p->non_secure(p->ctx)) {'),
    ('skip the resident window check', 'launch',
     'if (mwg_core_ok(cores, n) && cores[n].page_pa >= MAL_PAGE_LOW &&\n\t\t    cores[n].page_pa < MAL_PAGE_HIGH)',
     'if (mwg_core_ok(cores, n))'),
    ('entry: no mode check', 'entry', '    cmp r4, r5\n    bne .Lhold\n    mrc p15, 0, r4, c0, c0, 0',
     '    mrc p15, 0, r4, c0, c0, 0'),
    ('entry: no SCTLR check', 'entry', '    movw r5, #0x1005\n    tst r4, r5\n    bne .Lhold\n',
     '    movw r5, #0x1005\n'),
    ('entry: table indexed by Aff0', 'entry', '    ldr r0, [r6, r3, lsl #2]', '    ldr r0, [r6, r8, lsl #2]'),
    ('entry: no descriptor affinity check', 'entry',
     "    cmpeq r4, r8                    @ never enter another core's page\n", ''),
    ('entry: no ACTLR readback', 'entry',
     '    tst r5, #0x40                   @ an ignored write cannot qualify the core\n    beq .Lhold\n', ''),
    ('entry: keep PPIs enabled', 'entry',
     '    str r4, [r7, #0x180]            @ ICENABLER0: no PPI can wake the resident\n', ''),
]


def mutations(work, texts, raw, sym):
    out = []
    for i, (label, which, old, new) in enumerate(MUTATIONS):
        changed = dict(texts)
        require(changed[which].count(old) == 1, f'mutation anchor missing: {label}')
        changed[which] = changed[which].replace(old, new)
        try:
            suite(work, f'mut{i}', changed['gate'], changed['fill'], changed['launch'], changed['entry'], raw, sym)
        except ValueError as exc:
            out.append(dict(mutation=label, rejected_by=str(exc)))
            continue
        raise SystemExit(f'FAIL: mutation survived: {label}')
    return out


def arm_check(work, gate, launch):
    src, obj = work / 'arm-launch.c', work / 'arm-launch.o'
    src.write_text(wc.ARM_ENV + gate + launch +
                   'u32 launch_entry(const struct mwg_core *c, const struct mwg_resident *r,\n'
                   '                 const struct mal_entry *e, const struct mal_platform *p, u8 *res)\n'
                   '{ return mal_launch(c, r, e, p, res) | mwg_qualify(c, r, (const void *)p, res); }\n')
    flags = ['-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-march=armv7-a', '-marm',
             '-mfloat-abi=soft', '-ffreestanding', '-fno-strict-aliasing', '-g0']
    run(tool('gcc'), *flags, '-c', src, '-o', obj)
    undefined = sorted(run(tool('nm'), '-u', obj).split()[1::2])
    require(set(undefined) <= {'memcmp', 'memcpy', 'memset'}, f'launcher imports {undefined}')
    dis = run(tool('objdump'), '-d', obj)
    ops = {line.split('\t')[2].split()[0] for line in dis.splitlines()
           if re.match(r'^\s+[0-9a-f]+:\t', line) and len(line.split('\t')) > 2}
    banned = {'smc', 'hvc', 'svc', 'mcr', 'mrc', 'mcrr', 'mrrc', 'msr', 'mrs', 'cpsid', 'cpsie',
              'wfi', 'wfe', 'sev', 'dsb', 'dmb', 'isb'}
    require(not banned & ops, f'launcher uses {sorted(banned & ops)}')
    text = work / 'arm-launch.text'
    run(tool('objcopy'), '-O', 'binary', '-j', '.text', obj, text)
    words = struct.unpack(f'<{text.stat().st_size // 4}I', text.read_bytes())
    hits = []
    for w in words:
        lo, hi = (w, w + 1)                                     # literal word
        if w & 0x0ff00000 == 0x03400000:                        # MOVT: any value with this top half
            lo = ((w >> 4) & 0xf000 | w & 0xfff) << 16
            hi = lo + 0x10000
        hits += [(hex(w), name) for a, b, name in APERTURES if lo < b and a < hi]
    require(not hits, f'launcher can form a peripheral address: {hits}')
    return dict(flags=flags, undefined=undefined, text_bytes=text.stat().st_size,
                apertures_not_formed={name: '0x%08x-0x%08x' % (a, b - 1) for a, b, name in APERTURES},
                banned_instructions_absent=sorted(banned))


APERTURES = [(0x40000000, 0x40040000, 'IRAM'), (0x50040000, 0x50050000, 'GIC'),
             (0x60000000, 0x60010000, 'CAR, flow controller, EVP, SB'),
             (0x70000000, 0x70001000, 'APB misc'), (0x7000e400, 0x7000e800, 'PMC')]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--verify', action='store_true')
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    for path, digest in PINS.items():
        require(sha(path) == digest, f'pinned input changed: {rel(path)}')
    raw = wc.RESIDENT.read_bytes()
    sym = {n: int(a, 16) for a, _, n in (line.split() for line in wc.RESIDENT_NM.read_text().splitlines())}
    texts = dict(gate=GATE_C.read_text(), fill=FILL_C.read_text(), launch=LAUNCH.read_text(),
                 entry=ENTRY_S.read_text())
    with tempfile.TemporaryDirectory(prefix='mocha-ap-launch-', dir='/var/tmp') as tmp:
        work = Path(tmp)
        entry_raw, entry_sym, cases = suite(work, 'prod', *texts.values(), raw, sym)
        receipt = dict(
            schema='mocha-cpu-ap-launch/1',
            status='Host-only replay. Not linked into any board build; no device, VM or Windows was used.',
            sources={f.name: sha(f) for f in (ENTRY_S, ENTRY_LD, LAUNCH)},
            pinned_inputs={rel(k): v for k, v in PINS.items()},
            entry_image=dict(bytes=len(entry_raw), sha256=hashlib.sha256(entry_raw).hexdigest(),
                             pages_offset='0x%x' % entry_sym['mocha_ap_pages'], relocations=0),
            fixture=dict(pages={f'CPU{n}': '0x%08x' % pa for n, pa in PAGES.items()},
                         entry_pa='0x%08x' % (CPU0_PA + 0x800), boot_gic_interface=BOOT_IF,
                         ap_gic_interfaces={f'CPU{n}': i for n, i in IFACE.items()}, sgi=SGI,
                         monitor_exit=dict(cpsr='0x1d3', sctlr='0x00c50078', actlr=0, nsacr_ns_smp=1,
                                           gicc_ctlr_ns_view='0x21', gicc_pmr_ns_view='0xfe',
                                           gicd_ctlr_ns_view=1, general_registers='junk, two patterns'),
                         pmc='STATUS starts with CPU0 (bit 14); a toggle of 9..11 flips the bit and '
                             'starts that CPU at the registered entry',
                         clocks='launch 1 ms per now_ms(); gate 10 ms per now_ms()',
                         unicorn=uc.__version__),
            cases=cases,
            register_independence='all-three case repeated with different junk in r0-r12/sp/lr: '
                                  'identical boot-CPU events and AP writes',
            mutations=mutations(work, texts, raw, sym),
            arm=arm_check(work, texts['gate'], texts['launch']),
            limits=[
                'The monitor is not executed: its NS exit state is the fixture above, taken from the '
                'static reading in ../cpu-stock-monitor (ACTLR=0 at 0x48000544, NSACR |= 0x60c00 at '
                '0x480006b4, GIC helpers 0x48002984 and 0x480020fc).',
                'PMC, power, reset, cache coherency, SGI delivery and timing are models. A real ACTLR '
                'write without NSACR.NS_SMP would trap; the model ignores it instead.',
                'U-Boot prints "CPU is in NS mode" (its MC_SECURITY_CFG0 bit 0 test, '
                '../cpu-mp-field/ns-mode.json), not a CP15 reading. Read on the board on December 12 '
                '(../2026-12-12-board-facts-1-field.json), on CPU0 just before the Windows dispatch: CPU1-3 '
                'partitions off, ITARGETSR0 0x01010101, NSACR 0x00060c00 (NS_SMP set), ACTLR 0, G cluster. '
                'That the same holds at winprobe_install_acpi is inferred from the call order.',
                'Not integrated: the board publisher still refuses CONFIG_MOCHA_AP_OWNER, and '
                'winprobe_uninstall would free pages a launched AP still executes from.',
            ])
    text = json.dumps(receipt, indent=2) + '\n'
    if args.verify:
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        print('OK: %d launch cases, %d mutations rejected; entry %d bytes %s' % (
            len(cases), len(receipt['mutations']), len(entry_raw), receipt['entry_image']['sha256'][:16]))
    elif args.write:
        require(not RECEIPT.exists(), 'receipt.json exists')
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
