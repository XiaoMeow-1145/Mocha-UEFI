"""Unicorn replay of the linked CPU1-3 publisher (imported by build.py).

CPU0 runs the linked firmware from build.py's link (board.Replay, as
../cpu-handoff/board_replay.py does): first mach_cpu_init (ap-early.c, called
from board_init_f), then winprobe_install_acpi and winprobe_remove_acpi with
everything they call as linked, the DT walk, the board guard, memcpy/memcmp,
the gate, the launch, the fill and the mab_* glue, except these models:
  - EFI page allocation, configuration table, events; printf/puts (captured);
    get_timer (1 ms per call); flush_dcache_range (cache model below);
  - registers: HIDREV, MC_SECURITY_CFG0, PMC PWRGATE_TOGGLE/STATUS, GICD
    ITARGETSR0/SGIR, with the values read on the board on 2026-12-12 as the
    default fixture; any other register access fails the case;
  - the SMC instruction in mab_smc (the TLK call: 0x82000001 records r1 as the
    NS entry, returns 0 in r0, other registers kept);
  - the MRC/MCR instructions: in mach_cpu_init SCTLR, NSACR and ACTLR reads
    and the ACTLR write; in mab_boot_smp one ACTLR read; anything else fails
    the case. SCTLR at board_init_f is a fixture (M and C clear: assumed, not
    read there on the board). A non-secure ACTLR write without NSACR.NS_SMP is
    an undefined-instruction trap (fails the case); with it only the SMP bit
    changes. An ACTLR write with SCTLR.M or C set fails the case (not
    modelled). Erratum 799270 model: an ACTLR write with no device read in
    the 16 instructions before it is ignored (the effect on hardware is not
    known; this only checks the read).
CPU1-3 are ../cpu-ap-launch's AP model (separate Unicorn CPUs running the
real entry and resident code), powered by the PMC model and woken by SGIR.

Cache model for the parking pages: CPU0's Unicorn memory is CPU0's view; DRAM
is separate. CPU0 stores mark 64-byte lines dirty. flush_dcache_range writes
dirty lines to DRAM, then reloads every line of the range from DRAM (clean and
invalidate). APs see only DRAM; their stores reach DRAM at once (caches off).
A misaligned range is still maintained but prints U-Boot's warning, which
fails the case.
"""
import re
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (ROOT / 'windows-desktop/touch-board', ROOT / 'windows-desktop'):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
from handoff_check import ACPI_GUID, R, board  # noqa: E402


class Failure(Exception):
    pass


def need(cond, message):
    if not cond:
        raise Failure(message)


FIELD = dict(hidrev=0x00014017, mc_sec0=0xffffffff, pmc_status=0x01fec15f, pmc_toggle=0x00000012,
             itargetsr0=0x01010101, nsacr=0x00060c00, actlr=0x00000000,
             sctlr_f=0x10c51078)   # 0x10c5107d read late on 2026-12-12, M and C cleared: assumed
SCTLR_LATE = 0x10c5107d
ARENA, ARENA_PAGES, LINE = 0xdc800000, 64, 64   # near the mailbox dc8c0000 seen on 2026-12-12
ACPI_STRUCT, TIMER, EVENT = R + 0x4400, R + 0x4700, R + 0x4800
FDT = 0x21000000
OUT_OF_RESOURCES = 0x80000009
SMC_OP = 0xe1600070                  # smc #0
REGS = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]
MMIO = {0x70000000: 'apb', 0x7000e000: 'pmc', 0x70019000: 'mc', 0x50041000: 'gicd'}
# Which linked functions may read (r) or write (w) each register; anything else fails the case.
ACCESSORS = {('apb', 0x804, 'r'): {'tegra_get_chip'}, ('mc', 0x70, 'r'): {'tegra_cpu_is_non_secure'},
             ('pmc', 0x430, 'r'): {'mab_pmc_read'}, ('pmc', 0x430, 'w'): {'mab_pmc_write'},
             ('pmc', 0x438, 'r'): {'mab_pmc_read', 'mach_cpu_init'},
             ('gicd', 0x800, 'r'): {'mab_itargetsr0'}, ('gicd', 0xf00, 'w'): {'mab_sgir'}}
SCTLR, ACTLR, NSACR = (0, 1, 0, 0), (0, 1, 0, 1), (0, 1, 1, 2)   # opc1, CRn, CRm, opc2
CP15 = {'mach_cpu_init': ({SCTLR, ACTLR, NSACR}, {ACTLR}), 'mab_boot_smp': ({ACTLR}, set())}


class World:
    """One install's parking pages, as ../cpu-ap-launch's AP model expects."""

    def __init__(self, session, base, k):
        self.k, self.base = k, base
        self.page_pa = {n: base + 4096 * n for n in range(4)}
        self.mem = {pa: session.dram[pa] for pa in self.page_pa.values()}
        self.entry_pa = None
        self.entry_raw, self.raw, self.wait = session.L.img['entry'], session.L.img['resident'], \
            session.L.img['wait']
        self.aps = {}


class Session:
    def __init__(self, L, fx):
        self.L, self.fx = L, dict(FIELD, **fx)
        vm = self.vm = board.Replay(L.low, L.syms)
        m, s = self.m, self.s = vm.uc, vm.s
        start, end = s['_start'], s['_end']
        need_size = (end - start + 4095) & ~4095
        if need_size > vm.image_size:
            m.mem_map(start + vm.image_size, need_size - vm.image_size)
        m.mem_write(s['diagnostic_media_end'], L.high)
        m.mem_write(s['__bss_start'], bytes(s['__bss_end'] - s['__bss_start']))
        # Board guard inputs, as ../cpu-handoff/board_replay.py supplies them.
        vm.put(s['boot'], 17)
        m.mem_write(s['mocha_touch_hw'] + 20, bytes((0x4a, 0)))
        m.mem_map(FDT, (len(L.dtb) + 4095) & ~4095)
        m.mem_write(FDT, L.dtb)
        vm.put(board.GD + 8, FDT)
        vm.put(s['systab'] + 60, s['efi_boot_services'])
        m.mem_map(ARENA, ARENA_PAGES * 4096)
        m.mem_write(ARENA, b'\xa5' * (ARENA_PAGES * 4096))
        self.used, self.blocks, self.labels = [None] * ARENA_PAGES, {}, {}
        self.dram, self.dirty, self.worlds, self.world = {}, set(), [], None
        self.table, self.k, self.text, self.events, self.errors = None, 0, [], [], []
        self.clock, self.acpi = 0, {}
        self.pmc_status, self.actlr = self.fx['pmc_status'], self.fx['actlr']
        self.icount, self.l2_used = 0, None
        for base, dev in MMIO.items():
            m.mmio_map(base, 0x1000, self.mmio_read, dev, self.mmio_write, dev)
            m.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.mmio_access, dev,
                       begin=base, end=base + 0xfff)
        m.hook_add(uc.UC_HOOK_MEM_WRITE, self.cpu0_store, begin=ARENA, end=ARENA + ARENA_PAGES * 4096 - 1)
        lo, size = L.one['mab_smc']
        smc = [a for a in range(lo, lo + size, 4) if vm.get(a) == SMC_OP]
        need(len(smc) == 1, 'one SMC in mab_smc')
        m.hook_add(uc.UC_HOOK_CODE, self.smc, begin=smc[0], end=smc[0])
        for name in CP15:
            lo, size = L.one[name]
            m.hook_add(uc.UC_HOOK_CODE, self.cp15, name, begin=lo, end=lo + size - 1)
        for name, fn in [('printf', self.printf), ('puts', self.puts), ('get_timer', self.get_timer),
                         ('flush_dcache_range', self.flush), ('efi_allocate_pages', self.allocate),
                         ('efi_free_pages', self.free_pages), ('efi_get_configuration_table', self.get_table),
                         ('efi_install_configuration_table', self.install_table),
                         ('efi_create_event', self.create_event), ('efi_close_event', self.close_event),
                         ('__efi_entry_check', lambda *_: 0), ('__efi_exit_check', lambda *_: 0)]:
            vm.intercept(name, self.guard(name, fn))

    def guard(self, name, fn):
        def wrapped(*args):
            try:
                return fn(*args)
            except Exception as exc:                         # recorded; the case fails after the run
                self.errors.append(f'{name}: {exc}')
                self.m.emu_stop()
                return 0
        return wrapped

    # ---- console and clock --------------------------------------------------
    def cstr(self, address, limit=512):
        data = bytes(self.m.mem_read(address, limit))
        need(b'\0' in data, 'unterminated string')
        return data[:data.index(b'\0')].decode('latin-1')

    def word(self, i):
        if i < 4:
            return self.m.reg_read(REGS[i])
        return self.vm.get(self.m.reg_read(arm.UC_ARM_REG_SP) + 4 * (i - 4))

    def printf(self, *_):
        fmt, i, out = self.cstr(self.word(0)), 1, []
        pos = 0
        for mt in re.finditer(r'%([-0 #+]*)(\d*)(?:\.(\d+))?(hh|h|ll|l|z)?([diuxXcsp%])', fmt):
            out.append(fmt[pos:mt.start()])
            pos = mt.end()
            flags, width, prec, length, conv = mt.groups()
            if conv == '%':
                out.append('%')
                continue
            if length == 'll':
                i += i & 1
                value = self.word(i) | self.word(i + 1) << 32
                i += 2
            else:
                value = self.word(i)
                i += 1
            spec = '%' + flags + width + ('.' + prec if prec else '')
            if conv == 's':
                out.append((spec + 's') % self.cstr(value))
            elif conv == 'c':
                out.append((spec + 'c') % chr(value & 0xff))
            elif conv in 'di':
                bits = 64 if length == 'll' else 32
                out.append((spec + 'd') % (value - (1 << bits) if value >> (bits - 1) else value))
            elif conv == 'p':
                out.append('%08x' % value)
            else:
                out.append((spec + {'u': 'd'}.get(conv, conv)) % value)
        out.append(fmt[pos:])
        self.text.append(''.join(out))
        return 0

    def puts(self, address, *_):
        self.text.append(self.cstr(address))
        return 0

    def lines(self):
        return [x for x in ''.join(self.text).split('\n') if x]

    def get_timer(self, base, *_):
        self.clock += 1
        return self.clock - base

    # ---- EFI services -------------------------------------------------------
    def allocate(self, kind, mtype, pages, out):
        label = {(9, 1): 'tables', (0, 4): 'parking'}.get((mtype, pages))
        need(kind == 0 and label, f'unexpected allocation {kind}/{mtype} x{pages}')
        if label in self.fx.get('fail', ()):
            return OUT_OF_RESOURCES
        start = next(s for s in range(ARENA_PAGES - pages, -1, -1) if not any(self.used[s:s + pages]))
        address = ARENA + 4096 * start
        label = f'{label}#{self.k}'
        self.used[start:start + pages] = [label] * pages
        self.blocks[address], self.labels[address] = (start, pages), label
        self.events.append(('alloc', label))
        if label.startswith('parking'):
            for n in range(4):
                pa = address + 4096 * n
                self.dram[pa] = bytearray(self.m.mem_read(pa, 4096))
                self.dirty -= {pa + i for i in range(0, 4096, LINE)}
            self.world = World(self, address, self.k)
            self.worlds.append(self.world)
        self.m.mem_write(out, struct.pack('<Q', address))
        return 0

    def free_pages(self, lo, hi, pages, *_):
        address = lo | hi << 32
        need(self.blocks.get(address, (0, 0))[1] == pages, f'free of {pages} pages at 0x{address:x}')
        start, _ = self.blocks.pop(address)
        self.used[start:start + pages] = [None] * pages
        self.events.append(('free', self.labels[address]))
        return 0

    def get_table(self, guid, *_):
        need(bytes(self.m.mem_read(guid, 16)) == ACPI_GUID, 'configuration table GUID')
        return self.table or 0

    def install_table(self, guid, table, *_):
        need(bytes(self.m.mem_read(guid, 16)) == ACPI_GUID, 'configuration table GUID')
        if not table:
            need(self.table is not None, 'table removed twice')
            self.table = None
            return 0
        if 'install' in self.fx.get('fail', ()):
            return OUT_OF_RESOURCES
        self.table = table
        return 0

    def create_event(self, kind, tpl, fn, ctx):
        need(fn == self.s['winprobe_timer_before_ebs'], 'event callback')
        out = self.vm.get(self.m.reg_read(arm.UC_ARM_REG_SP) + 4)
        self.vm.put(out, EVENT)
        self.events.append(('event', kind, tpl))
        return 0

    def close_event(self, event, *_):
        need(event == EVENT, 'closed an unknown event')
        self.events.append(('close_event',))
        return 0

    # ---- cache model --------------------------------------------------------
    def cpu0_store(self, m, access, address, size, value, _):
        for a in {address & ~(LINE - 1), (address + size - 1) & ~(LINE - 1)}:
            if (a & ~0xfff) in self.dram:
                self.dirty.add(a)

    def to_dram(self, pa, data):
        page, off = pa & ~0xfff, pa & 0xfff
        self.dram[page][off:off + len(data)] = data
        for w in self.worlds:
            for ap in w.aps.values():
                if page in w.mem:
                    ap.m.mem_write(pa, bytes(data))

    def flush(self, lo, hi, *_):
        if lo % LINE or hi % LINE:
            self.text.append('CACHE: Misaligned operation at range [%08x, %08x]\n' % (lo, hi))
        block = next(((a, n) for a, (s, n) in self.blocks.items() if a <= lo < a + 4096 * n), None)
        where = f'{self.labels[block[0]]} page {(lo - block[0]) >> 12}' if block else f'0x{lo:x}'
        self.events.append(('flush', where, lo & 0xfff, hi - lo))
        for line in range(lo & ~(LINE - 1), hi, LINE):
            if (line & ~0xfff) not in self.dram:
                continue
            if line in self.dirty:
                self.to_dram(line, bytes(self.m.mem_read(line, LINE)))
                self.dirty.discard(line)
            page, off = line & ~0xfff, line & 0xfff
            self.m.mem_write(line, bytes(self.dram[page][off:off + LINE]))
        return 0

    # ---- registers ----------------------------------------------------------
    def function_at(self, pc):
        return self.L.function_at(pc)

    def mmio_access(self, m, access, address, size, value, dev):
        pc = m.reg_read(arm.UC_ARM_REG_PC)
        off = address & 0xfff
        fn = self.function_at(pc)
        kind = 'w' if access == uc.UC_MEM_WRITE else 'r'
        self.events.append(('mmio', dev, off, kind, fn))
        if fn not in ACCESSORS.get((dev, off, kind), ()):
            self.errors.append(f'{dev}+0x{off:x} {kind} from {fn}')
            m.emu_stop()
        if kind == 'r' and fn == 'mach_cpu_init':
            self.l2_used = self.icount

    def mmio_read(self, m, off, size, dev):
        if (dev, off) == ('apb', 0x804):
            return self.fx['hidrev']
        if (dev, off) == ('mc', 0x70):
            return self.fx['mc_sec0']
        if (dev, off) == ('pmc', 0x438):
            return self.pmc_status
        if (dev, off) == ('pmc', 0x430):
            return self.fx['pmc_toggle']
        if (dev, off) == ('gicd', 0x800):
            return self.fx['itargetsr0']
        return 0

    def mmio_write(self, m, off, size, value, dev):
        if (dev, off) == ('pmc', 0x430):
            self.events.append(('pmc_w', value))
            if not (value & 0x100 and not value & ~0x11f):
                self.errors.append(f'PMC toggle write 0x{value:x}')
                return
            pid = value & 0x1f
            self.pmc_status ^= 1 << pid
            if 9 <= pid <= 11 and self.pmc_status >> pid & 1:
                self.power_on(pid - 8)
        elif (dev, off) == ('gicd', 0xf00):
            self.events.append(('sgir', value))
            self.sgi(value)

    def ap_run(self, n, fn):
        w = self.world
        try:
            term = fn()
        except uc.UcError as exc:
            term = f'fault: {exc}'
        ap = w.aps[n]
        self.to_dram(w.page_pa[n], bytes(ap.m.mem_read(w.page_pa[n], 4096)))
        self.events.append(('ap', n, term))
        return term

    def power_on(self, n):
        w = self.world
        if w.entry_pa is None:
            self.events.append(('ap', n, 'monitor spin: no entry'))
            return
        ap = w.aps[n] = self.L.lc.AP(w, n, self.fx.get('ap', {}).get(n, {}), n)
        self.ap_run(n, lambda: ap.run(w.entry_pa))

    def sgi(self, value):
        w = self.world
        targets = [n for n in (1, 2, 3) if value >> (16 + self.L.lc.IFACE[n]) & 1]
        if value & ~0x00ff800f or len(targets) != 1:
            self.errors.append(f'SGIR 0x{value:x}')
            return
        n = targets[0]
        ap = w.aps.get(n)
        if ap and ap.term == 'wait' and n not in self.fx.get('drop_sgi', ()):
            iar = self.L.lc.BOOT_IF << 10 | value & 15
            self.ap_run(n, lambda: ap.wake(value & 15, iar))

    # ---- SMC and CP15 ---------------------------------------------------------
    def smc(self, m, pc, size, _):
        fn, a1, a2 = (m.reg_read(REGS[i]) for i in range(3))
        self.events.append(('smc', fn, a1, a2))
        ret = self.fx.get('smc_ret', 0) if fn == 0x82000001 else 0xffffffff
        if fn == 0x82000001 and ret == 0:
            self.world.entry_pa = a1
        m.reg_write(arm.UC_ARM_REG_R0, ret)
        m.reg_write(arm.UC_ARM_REG_PC, pc + 4)

    def cp15(self, m, pc, size, fn):
        if pc == self.L.one[fn][0]:
            self.icount, self.l2_used = 0, None
        self.icount += 1
        op = self.vm.get(pc)
        if op & 0x0f000f10 != 0x0e000f10:
            return
        if op >> 28 != 0xe:
            self.errors.append(f'conditional MRC/MCR 0x{op:08x} in {fn}')
            m.emu_stop()
            return
        key, rt = (op >> 21 & 7, op >> 16 & 15, op & 15, op >> 5 & 7), REGS[op >> 12 & 15]
        reads, writes = CP15[fn]
        ns = self.fx['mc_sec0'] & 1
        if op & 0x00100000:
            if key not in reads:
                self.errors.append(f'CP15 read {key} in {fn}')
                m.emu_stop()
                return
            m.reg_write(rt, {SCTLR: self.fx['sctlr_f'], ACTLR: self.actlr, NSACR: self.fx['nsacr']}[key])
        else:
            if key not in writes:
                self.errors.append(f'CP15 write {key} in {fn}')
                m.emu_stop()
                return
            value = m.reg_read(rt)
            self.events.append(('actlr_w', value))
            if ns and not self.fx['nsacr'] >> 18 & 1:
                self.errors.append('ACTLR write without NSACR.NS_SMP: undefined instruction')
                m.emu_stop()
                return
            if self.fx['sctlr_f'] & 5:
                self.errors.append(f'ACTLR write with SCTLR 0x{self.fx["sctlr_f"]:08x} (MMU or D-cache on)')
                m.emu_stop()
                return
            if self.l2_used is None or self.icount - self.l2_used > 16 or self.fx.get('smp_write_ignored'):
                self.events.append(('actlr_ignored',))
            elif ns:
                self.actlr = self.actlr & ~0x40 | value & 0x40
            else:
                self.actlr = value
        m.reg_write(arm.UC_ARM_REG_PC, pc + 4)

    # ---- steps ----------------------------------------------------------------
    def run(self, symbol, args):
        self.errors = []
        try:
            status = self.vm.run(self.s[symbol], args, count=60_000_000)
        except Exception as exc:
            need(not self.errors, f'{symbol}: {self.errors[0] if self.errors else ""}')
            raise Failure(f'{symbol}: {exc}') from None
        need(not self.errors, f'{symbol}: {self.errors[0] if self.errors else ""}')
        return status

    def early(self):
        """mach_cpu_init as board_init_f calls it: no arguments, must return 0.

        Its only memory stores must go to mocha_ap_early[0..2], which must then
        hold the SCTLR, ACTLR and NSACR it read."""
        rec, stores = self.s['mocha_ap_early'], []

        def store(m, access, address, size, value, _):
            stores.append((address, size))
        need(self.vm.get(rec) == self.vm.get(rec + 4) == self.vm.get(rec + 8) == 0xffffffff, 'record not ~0 before')
        first, actlr_before = len(self.events), self.actlr
        h = self.m.hook_add(uc.UC_HOOK_MEM_WRITE, store)
        try:
            status = self.run('mach_cpu_init', ())
        finally:
            self.m.hook_del(h)
        ev = self.events[first:]
        need(sorted(stores) == [(rec, 4), (rec + 4, 4), (rec + 8, 4)], f'mach_cpu_init stores {stores}')
        recorded = [self.vm.get(rec + 4 * i) for i in range(3)]
        return dict(status=hex(status), actlr_writes=[hex(e[1]) for e in ev if e[0] == 'actlr_w'],
                    actlr_ignored=sum(e[0] == 'actlr_ignored' for e in ev), actlr=hex(self.actlr),
                    recorded=['%08x' % v for v in recorded],
                    recorded_as_read=recorded == [self.fx['sctlr_f'], actlr_before, self.fx['nsacr']],
                    register_accessors=sorted({f'{e[1]}+0x{e[2]:x} {e[3]} {e[4]}' for e in ev if e[0] == 'mmio'}))

    def install(self):
        self.k += 1
        acpi = self.acpi[self.k] = ACPI_STRUCT + 0x100 * (self.k - 1)
        self.m.mem_write(acpi, bytes(0x100))
        first, text = len(self.events), len(self.lines())
        status = self.run('winprobe_install_acpi', (acpi, TIMER, 0))
        ev, log = self.events[first:], self.lines()[text:]
        cpu = [re.fullmatch(r'WINPROBE CPU(\d) launch=(\d+) gate=(\d+)', x) for x in log]
        cpu = [c for c in cpu if c]
        names = self.L.names
        w = self.world if self.world and self.world.k == self.k else None
        out = dict(status=hex(status), smc=[[hex(x) for x in e[1:]] for e in ev if e[0] == 'smc'],
                   pmc_writes=[hex(e[1]) for e in ev if e[0] == 'pmc_w'],
                   sgir=[hex(e[1]) for e in ev if e[0] == 'sgir'],
                   actlr=hex(self.actlr),
                   launch=[names[0][int(c[2])] for c in cpu], gate=[names[1][int(c[3])] if int(c[3]) != 255
                                                                   else '-' for c in cpu],
                   cpus=self.published() if status == 0 else None,
                   aps={f'CPU{n}': ap.term for n, ap in sorted(w.aps.items())} if w else {},
                   flushes=[list(e[1:]) for e in ev if e[0] == 'flush'],
                   freed=[e[1] for e in ev if e[0] == 'free'],
                   register_accessors=sorted({f'{e[1]}+0x{e[2]:x} {e[3]} {e[4]}' for e in ev if e[0] == 'mmio'}),
                   log=log)
        need(not any(x.startswith('CACHE:') for x in log), f'cache warning: {[x for x in log if "CACHE" in x]}')
        return out

    def remove(self, k):
        first = len(self.events)
        status = self.run('winprobe_remove_acpi', (self.acpi[k],))
        return dict(status=hex(status), freed=[e[1] for e in self.events[first:] if e[0] == 'free'])

    def published(self):
        need(self.table is not None, 'no table installed')
        rsdp = bytes(self.m.mem_read(self.table, 36))
        need(rsdp[:8] == b'RSD PTR ' and not sum(rsdp[:20]) & 255 and not sum(rsdp) & 255, 'RSDP')
        xsdt = self.sdt(struct.unpack_from('<Q', rsdp, 24)[0])
        tables = {t[:4]: t for t in (self.sdt(pa) for pa in
                                     struct.unpack_from(f'<{(len(xsdt) - 36) // 8}Q', xsdt, 36))}
        rows = self.L.wc.madt_rows(tables[b'APIC'])
        cpus = [uid for uid, *_ in rows]
        parking = self.world.base
        need(rows == [(n, n, parking + 4096 * n, n, 176) for n in cpus], f'MADT rows {rows}')
        return cpus

    def sdt(self, pa):
        length = self.vm.get(pa + 4)
        need(36 <= length <= 4096, 'SDT length')
        table = bytes(self.m.mem_read(pa, length))
        need(not sum(table) & 255, 'SDT checksum')
        return table

    def kept_snapshot(self, w):
        return b''.join(bytes(self.dram[w.page_pa[n]]) for n in range(4))

    def spurious_wake(self):
        """WFI may return at any time: every waiting AP must go back to waiting."""
        out = {}
        for w in self.worlds:
            for n, ap in sorted(w.aps.items()):
                before, pc = ap.term, ap.m.reg_read(arm.UC_ARM_REG_PC)
                if before != 'wait':
                    continue
                ap.gicc[0x18] = ap.gicc[0xc] = 1023
                try:
                    after = ap.run(pc + 4)
                except uc.UcError as exc:
                    after = f'fault: {exc}'
                out[f'install {w.k} CPU{n}'] = after
                need(after == 'wait', f'CPU{n} woke into {after!r}')
        return out


P3, OK3 = ['POWERED'] * 3, ['OK'] * 3
SET = dict(status='0x0', actlr_writes=['0x40'], actlr_ignored=0, actlr='0x40', recorded_as_read=True)
UNTOUCHED = dict(status='0x0', actlr_writes=[], actlr_ignored=0, actlr='0x0', recorded_as_read=True)
FOUR = dict(status='0x0', smc=[['0x82000001', 'ENTRY', '0x0']], pmc_writes=['0x109', '0x10a', '0x10b'],
            sgir=['0x20006', '0x40006', '0x80006'], actlr='0x40',
            launch=P3, gate=OK3, cpus=[0, 1, 2, 3], aps=dict(CPU1='wait', CPU2='wait', CPU3='wait'))
ONLY0 = dict(status='0x0', smc=[], pmc_writes=[], sgir=[], actlr='0x0', launch=[], gate=[], cpus=[0], aps={})
SCENARIOS = [
    dict(name='board values of 2026-12-12; remove; second install in the same session',
         fx={}, steps=[('early', SET), ('install', FOUR), ('remove', ['tables#1']),
                       ('install', dict(ONLY0, actlr='0x40')), ('remove', ['parking#2', 'tables#2'])],
         kept='parking#1'),
    dict(name='MMU and D-cache already on at board_init_f (SCTLR 0x10c5107d)', fx=dict(sctlr_f=SCTLR_LATE),
         steps=[('early', UNTOUCHED), ('install', ONLY0), ('remove', ['parking#1', 'tables#1'])], kept=None),
    dict(name='NSACR.NS_SMP clear (0x00020c00)', fx=dict(nsacr=0x00020c00),
         steps=[('early', UNTOUCHED), ('install', ONLY0), ('remove', ['parking#1', 'tables#1'])], kept=None),
    dict(name='ACTLR.SMP write does not take effect', fx=dict(smp_write_ignored=True),
         steps=[('early', dict(SET, actlr_ignored=1, actlr='0x0')), ('install', ONLY0),
                ('remove', ['parking#1', 'tables#1'])], kept=None),
    dict(name='ACTLR.SMP already set', fx=dict(actlr=0x40),
         steps=[('early', dict(UNTOUCHED, actlr='0x40')), ('install', FOUR), ('remove', ['tables#1'])],
         kept='parking#1'),
    dict(name='MC_SECURITY_CFG0 reads 0 (secure)', fx=dict(mc_sec0=0),
         steps=[('early', SET), ('install', dict(ONLY0, actlr='0x40', launch=['SECURE_STATE'] * 3, gate=['-'] * 3)),
                ('remove', ['parking#1', 'tables#1'])], kept=None),
    dict(name='ITARGETSR0 reads 0x02020202', fx=dict(itargetsr0=0x02020202),
         steps=[('early', SET), ('install', dict(ONLY0, actlr='0x40')), ('remove', ['parking#1', 'tables#1'])],
         kept=None),
    dict(name='monitor refuses the entry', fx=dict(smc_ret=0xffffffff),
         steps=[('early', SET), ('install', dict(FOUR, pmc_writes=[], sgir=[], launch=['SMC_REFUSED'] * 3,
                                                 gate=['-'] * 3, cpus=[0], aps={})),
                ('remove', ['tables#1'])], kept='parking#1'),
    dict(name='CPU2 partition already on', fx=dict(pmc_status=FIELD['pmc_status'] | 1 << 10),
         steps=[('early', SET), ('install', dict(FOUR, pmc_writes=['0x109', '0x10b'], sgir=['0x20006', '0x80006'],
                                                 launch=['POWERED', 'ALREADY_ON', 'POWERED'],
                                                 gate=['OK', 'BAD_CONFIG', 'OK'], cpus=[0, 1, 3],
                                                 aps=dict(CPU1='wait', CPU3='wait'))),
                ('remove', ['tables#1'])], kept='parking#1'),
    dict(name='SGI to CPU3 lost', fx=dict(drop_sgi=(3,)),
         steps=[('early', SET), ('install', dict(FOUR, gate=['OK', 'OK', 'NO_READY'], cpus=[0, 1, 2])),
                ('remove', ['tables#1'])], kept='parking#1'),
]
COMPARED = ('status', 'smc', 'pmc_writes', 'sgir', 'actlr', 'launch', 'gate', 'cpus', 'aps')
EARLY_COMPARED = ('status', 'actlr_writes', 'actlr_ignored', 'actlr', 'recorded_as_read')


class Linked:
    def __init__(self, firmware_bin, nm_text, dtb, img, one, lc, wc, names):
        self.syms = {n: (int(a, 16), t, 0) for a, t, n in
                     (line.split() for line in nm_text.splitlines() if len(line.split()) == 3)}
        s = {k: v[0] for k, v in self.syms.items()}
        start, low, high, end = s['_start'], s['diagnostic_media'], s['diagnostic_media_end'], s['_end']
        with open(firmware_bin, 'rb') as f:
            self.low = f.read(low - start)
            f.seek(high - start)
            self.high = f.read()
        need(len(self.high) == end - high, 'linked image extent')
        self.text = sorted((a, n) for n, (a, t, _) in self.syms.items() if t in 'tTW')
        self.dtb, self.img, self.one, self.lc, self.wc, self.names = dtb, img, one, lc, wc, names

    def function_at(self, pc):
        lo, hi, best = 0, len(self.text), None
        while lo < hi:
            mid = (lo + hi) // 2
            if self.text[mid][0] <= pc:
                best, lo = self.text[mid][1], mid + 1
            else:
                hi = mid
        return best

    def case(self, sc):
        s = Session(self, sc['fx'])
        steps, kept = [], None
        for kind, want in sc['steps']:
            if kind == 'early':
                need(not steps, 'mach_cpu_init runs first')
                got = s.early()
                s.early_record = got['recorded']
                for key in EARLY_COMPARED:
                    need(got[key] == want[key], f"{sc['name']}: mach_cpu_init {key} = {got[key]!r}, want {want[key]!r}")
            elif kind == 'install':
                got = s.install()
                clear = 'WINPROBE boot CPU ACTLR.SMP is clear, CPU0 only'
                if clear in got['log']:
                    at = got['log'].index(clear)
                    rec = s.early_record
                    need(at and got['log'][at - 1] == 'WINPROBE board_init_f SCTLR=%s ACTLR=%s NSACR=%s' % tuple(rec),
                         f"{sc['name']}: line before the CPU0-only reason {got['log'][at - 1:at]}, record {rec}")
                if want['smc'] == FOUR['smc']:                  # page 0 + MAL_ENTRY_OFFSET
                    want = dict(want, smc=[['0x82000001', '0x%x' % (s.world.base + 0x800), '0x0']])
                for key in COMPARED:
                    need(got[key] == want[key], f"{sc['name']}: install {s.k} {key} = {got[key]!r}, want {want[key]!r}")
                if s.k == 1 and sc['kept']:
                    kept = (s.worlds[0], s.kept_snapshot(s.worlds[0]))
            else:
                got = s.remove(s.k)
                need(got == dict(status='0x0', freed=want), f"{sc['name']}: remove {s.k} {got}, want freed {want}")
            steps.append(dict(step=kind, **got))
        live = sorted(s.labels[a] for a in s.blocks)
        need(live == ([sc['kept']] if sc['kept'] else []), f"{sc['name']}: reserved at end {live}")
        wake = s.spurious_wake()
        if kept:
            need(s.kept_snapshot(kept[0]) == kept[1], f"{sc['name']}: kept pages changed")
        return dict(scenario=sc['name'], fixture={k: (hex(v) if isinstance(v, int) else v)
                                                  for k, v in sorted(s.fx.items())},
                    steps=steps, reserved_at_end=live, spurious_wake=wake,
                    kept_pages_unchanged=bool(kept))

    def run_all(self):
        return [self.case(sc) for sc in SCENARIOS]
