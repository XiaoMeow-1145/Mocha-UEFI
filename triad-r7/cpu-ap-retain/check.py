#!/usr/bin/python3 -B
"""Host replay of parking-page lifetime around the Mocha R7 CPU1-3 launch.

ap-retain.c (winprobe_install_acpi/winprobe_remove_acpi with launch, gate and
witnessed tables) is compiled natively with the pinned launch, gate and fill
fragments and the production ACPI code. The U-Boot EFI services it calls are
recording models: a page allocator that hands out the highest free range of
a 64-page arena (so freed pages come back first), the configuration table,
the before-ExitBootServices event and data-cache cleaning.

APs are the Unicorn model of ../cpu-ap-launch: started by the PMC model at
the entry the SMC registered, running the linked ap-entry.S image and the
pinned resident from arena pages that only cache cleaning updates.

Each scenario is one U-Boot session: installs, removes, then a "reuse" step
that allocates every free page and fills it with 0xde as a later RAM disk
would, then a spurious wake of every started AP. Every AP must come back to
the same WFI inside its own pages, the kept pages must be byte-identical,
and the allocator ledger must match. Mutated copies of ap-retain.c must each
fail, and the fragment is cross-compiled for ARMv7-A and scanned.

Prints a JSON receipt; --verify compares it with receipt.json, --write
creates receipt.json once. Nothing here touches a device.
"""
import argparse
import ctypes
import difflib
import hashlib
import importlib.util
import json
import re
import struct
import sys
import tempfile
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = HERE.parents[1]
_spec = importlib.util.spec_from_file_location('ap_launch_check', TRIAD / 'cpu-ap-launch/check.py')
lc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lc)          # brings the witness check and board helpers with it
wc, hg, require = lc.wc, lc.hg, lc.require

RETAIN = HERE / 'ap-retain.c'
RECEIPT = HERE / 'receipt.json'
PINS = {
    **lc.PINS,
    lc.ENTRY_S: '24fba6fc8f4e8f89231145e4fc286bf9d54d7d258c700c11f239c9556864762e',
    lc.ENTRY_LD: 'c6d7aabf471d86cd40735d17e122b40d3fcfa0e8496ecdaaeb19d31f2c4c2b09',
    lc.LAUNCH: '2def80f1a606029d78d7ea27b19244753a1df3942971dcffcf7333c05addab19',
    ROOT / 'mocha_winacpi.h': 'ecc42db5f3f45656ab58410e8613c0cf9a6ae65907e04c986cf54683ae38a4fa',
}
ARENA_PAGES, ARENA_PA = 64, 0x84000000
ERR = 1 << 63
STATUS = {0: 'SUCCESS', ERR | 3: 'UNSUPPORTED', ERR | 9: 'OUT_OF_RESOURCES', ERR | 14: 'NOT_FOUND',
          ERR | 20: 'ALREADY_STARTED'}
OUT_OF_RESOURCES, NOT_FOUND = ERR | 9, ERR | 14


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def rel(path):
    return str(Path(path).relative_to(ROOT))


def u_boot_parts():
    pp = (hg.SOURCE / 'arch/arm/include/asm/acpi_table.h').read_text()
    return [hg.match(pp, r'^#define ACPI_PP_CPU_ID_INVALID[ \t]+[^\n]+'), hg.record(pp, 'acpi_pp_page'),
            hg.record((ROOT / 'mocha_winacpi.h').read_text(), 'winprobe_acpi')]


HOST_PRE = r'''
#include <stdarg.h>
typedef unsigned long ulong;
typedef u64 efi_status_t;
typedef struct { u8 b[16]; } efi_guid_t;
struct efi_event;
#define EFIAPI
#define EFI_CALL(x) (x)
#define EFI_ERR(n) ((1ull << 63) | (n))
#define EFI_SUCCESS 0
#define EFI_UNSUPPORTED EFI_ERR(3)
#define EFI_ALREADY_STARTED EFI_ERR(20)
#define EFI_ALLOCATE_ANY_PAGES 0
#define EFI_RESERVED_MEMORY_TYPE 0
#define EFI_ACPI_RECLAIM_MEMORY 9
#define EVT_NOTIFY_SIGNAL 0x200
#define TPL_CALLBACK 8

struct host_efi {
    u64 (*allocate)(u32 type, u32 pages, u64 *address);
    u64 (*free_pages)(u64 address, u32 pages);
    u64 (*install)(const void *table);
    u32 (*present)(void);
    u64 (*create_event)(void);
    void (*flush)(u64 start, u64 stop);
    void (*say)(const char *text);
    u32 cpu_count;
};
static struct host_efi host_efi;
static u8 host_arena[64 * 4096] __attribute__((aligned(4096)));
static const efi_guid_t acpi_guid = {{1}}, before_ebs_guid = {{2}};
static struct winacpi_resources timer_probe_resources;

static void EFIAPI winprobe_timer_before_ebs(struct efi_event *event, void *context)
{ (void)event; (void)context; }
static void *efi_get_configuration_table(const efi_guid_t *guid)
{ (void)guid; return host_efi.present() ? host_arena : NULL; }
static efi_status_t efi_install_configuration_table(const efi_guid_t *guid, void *table)
{ (void)guid; return host_efi.install(table); }
static efi_status_t efi_allocate_pages(int how, int type, ulong pages, u64 *address)
{ (void)how; return host_efi.allocate((u32)type, (u32)pages, address); }
static efi_status_t efi_free_pages(u64 address, ulong pages)
{ return host_efi.free_pages(address, (u32)pages); }
static efi_status_t efi_create_event(u32 type, ulong tpl, void (EFIAPI *fn)(struct efi_event *, void *),
                                     void *ctx, const efi_guid_t *group, struct efi_event **event)
{
    efi_status_t s = host_efi.create_event();
    (void)type; (void)tpl; (void)fn; (void)ctx; (void)group;
    if (!s)
        *event = (struct efi_event *)host_arena;
    return s;
}
static efi_status_t efi_close_event(struct efi_event *event)
{ (void)event; host_efi.say("<close_event>"); return 0; }
static void flush_dcache_range(ulong start, ulong stop) { host_efi.flush(start, stop); }
static int host_printf(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    host_efi.say(line);
    return 0;
}
#define printf(...) host_printf(__VA_ARGS__)
#define puts(s) host_efi.say(s)

/* The FDT reader of the production file, reduced to its outputs. */
static bool winacpi_read_resources(struct winacpi_resources *res)
{
    static const u32 timers[4] = {29, 30, 27, 26};
    res->gicd = 0x50041000;
    res->gicc = 0x50042000;
    res->pmu_gsiv = 176;
    for (int i = 0; i < 4; ++i) {
        res->timer_gsiv[i] = timers[i];
        res->timer_flags[i] = 2;
        res->pmu_gsiv_all[i] = 176;
    }
    res->cpu_count = host_efi.cpu_count;
    return host_efi.cpu_count != 0;
}
'''

HOST_API = r'''
static struct mar_board host_board;
static const struct mar_board *mar_board(void) { return &host_board; }

uintptr_t host_reset(const struct host_efi *efi)
{
    host_efi = *efi;
    origin = (uintptr_t)host_arena;
    mocha_ap_kept = 0;
    memset(host_arena, 0x5a, sizeof(host_arena));
    return (uintptr_t)host_arena;
}
void host_setup(const struct mal_platform *l, const struct mwg_platform *g,
                const struct mwg_resident *r, const struct mal_entry *e, u32 cpu_count,
                bool (*boot_smp)(void))
{
    host_board.boot_smp = boot_smp;
    host_board.launch = l;
    host_board.gate = g;
    host_board.resident = *r;
    host_board.entry = *e;
    host_efi.cpu_count = cpu_count;
}
u64 host_install(struct winprobe_acpi *acpi, u32 with_timer)
{
    struct efi_event *event = NULL;
    return winprobe_install_acpi(acpi, with_timer ? &event : NULL, false);
}
u64 host_remove(const struct winprobe_acpi *acpi) { return winprobe_remove_acpi(acpi); }
u64 host_kept(void) { return mocha_ap_kept; }
u32 host_abi(void) { return sizeof(struct host_efi) | sizeof(struct winprobe_acpi) << 8; }
void host_legacy(struct winacpi_tables *t, const struct winacpi_resources *r) { winacpi_fill(t, r, 0); }
'''

ALLOC = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint64))
FREE = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32)
INSTALL = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p)
PRESENT = ctypes.CFUNCTYPE(ctypes.c_uint32)
CREATE = ctypes.CFUNCTYPE(ctypes.c_uint64)
FLUSH = ctypes.CFUNCTYPE(None, ctypes.c_uint64, ctypes.c_uint64)
SAY = ctypes.CFUNCTYPE(None, ctypes.c_char_p)
SMP = ctypes.CFUNCTYPE(ctypes.c_bool)


class HostEfi(ctypes.Structure):
    _fields_ = [('allocate', ALLOC), ('free_pages', FREE), ('install', INSTALL), ('present', PRESENT),
                ('create_event', CREATE), ('flush', FLUSH), ('say', SAY), ('cpu_count', ctypes.c_uint32)]


class WinprobeAcpi(ctypes.Structure):
    _fields_ = [('tables', ctypes.c_uint64), ('parking', ctypes.c_uint64)]


def build(work, tag, texts):
    shim = 'static uintptr_t origin;\n#define nomap_to_sysmem(p) (0x84000000u + (u32)((uintptr_t)(p)-origin))'
    source = '\n'.join([hg.ENV, *wc.production(shim), *u_boot_parts(), HOST_PRE, texts['gate'], texts['fill'],
                        texts['launch'], texts['retain'], HOST_API])
    lib = ctypes.CDLL(str(hg.native(work, 'retain-' + tag, source, flags=('-shared', '-fPIC'))))
    P = ctypes.POINTER
    lib.host_reset.argtypes, lib.host_reset.restype = [P(HostEfi)], ctypes.c_size_t
    lib.host_setup.argtypes = [P(lc.MalPlatform), P(wc.Platform), P(wc.Resident), P(lc.MalEntry),
                               ctypes.c_uint32, SMP]
    lib.host_install.argtypes, lib.host_install.restype = [P(WinprobeAcpi), ctypes.c_uint32], ctypes.c_uint64
    lib.host_remove.argtypes, lib.host_remove.restype = [P(WinprobeAcpi)], ctypes.c_uint64
    lib.host_kept.restype = ctypes.c_uint64
    lib.host_abi.restype = ctypes.c_uint32
    abi = lib.host_abi()
    require((abi & 0xff, abi >> 8) == (ctypes.sizeof(HostEfi), ctypes.sizeof(WinprobeAcpi)), 'ctypes ABI')
    return lib


class LaunchWorld(lc.World):
    """lc.World with its pages taken from the session arena when install allocates them."""

    def __init__(self, session, case):
        self.s, self.case, self.fx = session, case, case.get('fx', {})
        self.entry_raw, self.raw, self.wait = session.entry_raw, session.raw, session.wait
        self.events, self.errors, self.aps, self.t_l, self.t_g = session.events, session.errors, {}, 0, 0
        self.junk, self.entry_pa, self.shadow = 0, session.entry_pa, None
        self.page_pa, self.bufs, self.mem = {}, {}, session.mem
        self.status = session.status | sum(1 << (n + 8) for n in self.fx.get('already_on', ()))
        self.busy = self.fx.get('busy_reads', 0)
        self.code = (ctypes.c_char * len(self.raw)).from_buffer_copy(self.raw)
        self.resident = wc.Resident(ctypes.addressof(self.code), len(self.raw), self.wait)
        self.ecode = (ctypes.c_char * len(self.entry_raw)).from_buffer_copy(self.entry_raw)
        self.entry = lc.MalEntry(ctypes.addressof(self.ecode), len(self.entry_raw), session.pages_offset)
        g = self.guard
        self.keep = [wc.NOW(g(self.l_now, 0)), lc.CLEAN(g(self.clean)), wc.BAR(g(self.l_barrier)),
                     lc.NS(g(self.non_secure, False)), lc.SMC(g(self.smc, 1)), lc.PRD(g(self.pmc_read, 0)),
                     lc.PWR(g(self.pmc_write)),
                     wc.NOW(g(self.g_now, 0)), wc.INV(g(self.invalidate)), wc.BAR(g(self.g_barrier)),
                     wc.RD(g(self.itargets, 0)), wc.WR(g(self.sgir))]
        self.lplat = lc.MalPlatform(*self.keep[:7], None)
        self.gplat = wc.Platform(*self.keep[7:], None)
        self.smp_call = SMP(g(self.boot_smp, False))

    def boot_smp(self):
        self.events.append(('boot_smp',))
        return self.fx.get('boot_smp', True)

    def bind(self, address):
        for n in range(4):
            self.bufs[n] = (ctypes.c_char * 4096).from_address(address + 4096 * n)
            self.page_pa[n] = self.s.pa(address) + 4096 * n

    def clean(self, _, address, length):
        n, off = self.page_of(address)
        require(off + length <= 4096, 'clean past the page')
        self.events.append(('clean', n, off, length))
        self.s.dram(self.page_pa[n] + off, bytes(self.bufs[n].raw[off:off + length]))

    def itargets(self, _):
        self.events.append(('itargets',))
        return self.fx.get('itargets', 0x01010101)

    def invalidate(self, ctx, address, length):
        if self.shadow is None:
            self.shadow = {n: bytes(b.raw) for n, b in self.bufs.items()}
        super().invalidate(ctx, address, length)

    def pmc_write(self, ctx, off, value):
        pid = value & 0x1f
        if pid not in self.fx.get('status_stays_off', ()):
            return super().pmc_write(ctx, off, value)
        self.events.append(('pmc_w', off, value))      # the CPU starts, the status bit never shows it
        self.power_on(pid - 8)


class Session:
    """One U-Boot session: arena allocator, configuration table, monitor and PMC state."""

    def __init__(self, lib, images, scenario):
        self.lib, self.sc = lib, scenario
        self.entry_raw, self.raw, self.wait, self.pages_offset = images
        self.events, self.errors, self.log, self.worlds = [], [], [], []
        self.used, self.blocks, self.labels, self.k = [None] * ARENA_PAGES, {}, {}, 0
        self.table, self.fail, self.world, self.entry_pa = None, set(), None, None
        self.status, self.snapshots = 1 << 14, {}
        g = self.guard
        self.calls = [ALLOC(g(self.allocate, OUT_OF_RESOURCES)), FREE(g(self.free_pages, NOT_FOUND)),
                      INSTALL(g(self.install, OUT_OF_RESOURCES)), PRESENT(g(self.present, 1)),
                      CREATE(g(self.create_event, OUT_OF_RESOURCES)), FLUSH(g(self.flush)), SAY(g(self.say))]
        self.keep = HostEfi(*self.calls, 0)
        self.base = lib.host_reset(ctypes.byref(self.keep))
        self.mem = {ARENA_PA + 4096 * i: bytearray(ctypes.string_at(self.base + 4096 * i, 4096))
                    for i in range(ARENA_PAGES)}

    def guard(self, fn, default=None):
        def wrapped(*args):
            try:
                return fn(*args)
            except Exception as exc:
                self.errors.append(f'{fn.__name__}: {exc}')
                return default
        return wrapped

    def pa(self, address):
        require(0 <= address - self.base < ARENA_PAGES * 4096, 'address outside the arena')
        return ARENA_PA + address - self.base

    def aps(self):
        return [(k, n, ap) for k, w in enumerate(self.worlds, 1) for n, ap in sorted(w.aps.items())]

    def dram(self, pa, data):
        """Bytes reaching DRAM: every AP sees them from now on."""
        for i in range(0, len(data), 4096):
            page, off = (pa + i) & ~0xfff, (pa + i) & 0xfff
            chunk = data[i:i + 4096 - off]
            self.mem[page][off:off + len(chunk)] = chunk
        for _, _, ap in self.aps():
            ap.m.mem_write(pa, data)

    # ---- EFI services ------------------------------------------------------
    def allocate(self, mtype, pages, out):
        kind = {(9, 1): 'tables', (0, 4): 'parking'}.get((mtype, pages))
        require(kind, f'unexpected allocation type {mtype} x{pages}')
        if kind in self.fail:
            self.events.append(('alloc failed', kind))
            return OUT_OF_RESOURCES
        start = next(s for s in range(ARENA_PAGES - pages, -1, -1) if not any(self.used[s:s + pages]))
        label = f'{kind}#{self.k}'
        self.take(start, pages, label)
        out[0] = self.base + 4096 * start
        if kind == 'parking':
            self.world.bind(out[0])
        return 0

    def take(self, start, pages, label):
        address = self.base + 4096 * start
        self.used[start:start + pages] = [label] * pages
        self.blocks[address], self.labels[address] = (start, pages, label), label
        self.events.append(('alloc', label))

    def free_pages(self, address, pages):
        block = self.blocks.get(address)
        require(block and block[1] == pages, f'free of {pages} pages at an unallocated address')
        start, _, label = self.blocks.pop(address)
        self.used[start:start + pages] = [None] * pages
        self.events.append(('free', label))
        return 0

    def install(self, table):
        if table is None:
            require(self.table is not None, 'table removed twice')
            self.table = None
            return 0
        if 'install' in self.fail:
            return OUT_OF_RESOURCES
        self.table = table
        return 0

    def present(self):
        return int(self.table is not None)

    def create_event(self):
        return OUT_OF_RESOURCES if 'event' in self.fail else 0

    def flush(self, start, stop):
        self.events.append(('flush', self.labels.get(start, '?'), stop - start))
        self.dram(self.pa(start), ctypes.string_at(start, stop - start))

    def say(self, text):
        self.log.append(text.decode().rstrip('\n'))

    # ---- steps -------------------------------------------------------------
    def do_install(self, opts, names):
        self.k += 1
        self.world = LaunchWorld(self, opts)
        self.worlds.append(self.world)
        self.fail = set(opts.get('fail', ()))
        if opts.get('table_present'):
            self.table = self.base
        acpi = WinprobeAcpi()
        self.lib.host_setup(ctypes.byref(self.world.lplat), ctypes.byref(self.world.gplat),
                            ctypes.byref(self.world.resident), ctypes.byref(self.world.entry),
                            opts.get('cpu_count', 4), self.world.smp_call)
        first_event, first_log = len(self.events), len(self.log)
        status = STATUS[self.lib.host_install(ctypes.byref(acpi), 1)]
        require(not self.errors, self.errors[0] if self.errors else '')
        self.entry_pa, self.status = self.world.entry_pa, self.world.status
        ev, log = self.events[first_event:], self.log[first_log:]
        kinds = [e[0] for e in ev]
        require('smc' not in kinds or 'boot_smp' in kinds[:kinds.index('smc')],
                'SMC before the boot CPU SMP step')
        cpu = [re.fullmatch(r'WINPROBE CPU(\d) launch=(\d+) gate=(\d+)', line) for line in log]
        cpu = [m for m in cpu if m]
        kept = self.lib.host_kept()
        out = dict(status=status, smc=sum(e[0] == 'smc' for e in ev), boot_smp=kinds.count('boot_smp'),
                   toggles=[e[2] - 0x108 for e in ev if e[0] == 'pmc_w'],
                   launch=[names[0][int(m[2])] for m in cpu] or None,
                   gate=[names[1][int(m[3])] if int(m[3]) != 255 else '-' for m in cpu] or None,
                   sgis=sum(e[0] == 'sgir' for e in ev),
                   cpus=self.published() if status == 'SUCCESS' else None,
                   kept=self.labels[kept] if kept else None,
                   freed=[e[1] for e in ev if e[0] == 'free'],
                   aps={f'CPU{n}': ap.term for n, ap in sorted(self.world.aps.items())},
                   log=log)
        if kept and self.labels[kept] == f'parking#{self.k}':
            self.snapshots[kept] = b''.join(bytes(self.mem[self.pa(kept) + 4096 * i]) for i in range(4))
        return acpi, out

    def published(self):
        """MADT GICC rows reached from the installed RSDP, as CPU numbers."""
        rsdp = ctypes.string_at(self.table, 36)
        require(rsdp[:8] == b'RSD PTR ' and not sum(rsdp[:20]) & 255 and not sum(rsdp) & 255, 'RSDP')
        xsdt = self.read(struct.unpack_from('<Q', rsdp, 24)[0])
        tables = {t[:4].decode(): t for t in
                  (self.read(pa) for pa in struct.unpack_from(f'<{(len(xsdt) - 36) // 8}Q', xsdt, 36))}
        rows = wc.madt_rows(tables['APIC'])
        cpus = [uid for uid, *_ in rows]
        parking = self.world.page_pa[0]
        require(rows == [(n, n, parking + 4096 * n, n, 176) for n in cpus], f'MADT rows {rows}')
        return cpus

    def read(self, pa):
        address = self.base + pa - ARENA_PA
        length = struct.unpack('<I', ctypes.string_at(address + 4, 4))[0]
        table = ctypes.string_at(address, length)
        require(36 <= length <= 4096 and not sum(table) & 255, 'table checksum')
        return table

    def do_remove(self, acpi):
        first = len(self.events)
        status = STATUS[self.lib.host_remove(ctypes.byref(acpi))]
        require(not self.errors, self.errors[0] if self.errors else '')
        return dict(status=status, freed=[e[1] for e in self.events[first:] if e[0] == 'free'],
                    log=self.log[-1:] if self.log and 'keeping' in self.log[-1] else [])

    def do_reuse(self):
        """A later allocation takes every free page and writes it, as a RAM disk would."""
        pages = 0
        while None in self.used:
            end = max(i for i, u in enumerate(self.used) if u is None)
            start = end
            while start and self.used[start - 1] is None:
                start -= 1
            self.take(start, end - start + 1, 'reuse')
            address = self.base + 4096 * start
            ctypes.memset(address, 0xde, 4096 * (end - start + 1))
            self.dram(self.pa(address), ctypes.string_at(address, 4096 * (end - start + 1)))
            pages += end - start + 1
        return pages

    def do_wake(self, enforce=True):
        """Spurious wake of every started AP (WFI may return at any time)."""
        out = {}
        for k, n, ap in self.aps():
            before, pc = ap.term, ap.m.reg_read(arm.UC_ARM_REG_PC)
            ap.gicc[0x18] = ap.gicc[0xc] = 1023
            try:
                after = ap.run(pc + 4)
            except uc.UcError as exc:
                after = f'fault: {exc}'
            out[f'install {k} CPU{n}'] = [before, after]
            require(after == before or not enforce, f'CPU{n} of install {k} woke into {after!r}')
        return out


def install(expect, **opts):
    return ('install', opts, expect)


def remove(k, freed):
    return ('remove', k, dict(status='SUCCESS', freed=freed))


P, OK3 = 'POWERED', ['OK'] * 3
LAUNCHED = dict(status='SUCCESS', smc=1, toggles=[1, 2, 3], launch=[P] * 3, gate=OK3, sgis=3, cpus=[0, 1, 2, 3],
                kept='parking#1', freed=[], aps=dict(CPU1='wait', CPU2='wait', CPU3='wait'))
CPU0_ONLY = dict(status='SUCCESS', smc=0, toggles=[], launch=None, gate=None, sgis=0, cpus=[0], kept=None,
                 freed=[], aps={})


def expect(base, **change):
    return {**base, **change}


SCENARIOS = [
    dict(name='launch, image returns, second run in the same session',
         steps=[install(LAUNCHED), remove(1, ['tables#1']),
                install(expect(CPU0_ONLY, kept='parking#1')), remove(2, ['parking#2', 'tables#2'])],
         live=['parking#1']),
    dict(name='boot CPU in secure state',
         steps=[install(expect(CPU0_ONLY, launch=['SECURE_STATE'] * 3, gate=['-'] * 3), fx=dict(non_secure=False)),
                remove(1, ['parking#1', 'tables#1'])],
         live=[]),
    dict(name='DT reports one CPU, then a run with four',
         steps=[install(CPU0_ONLY, cpu_count=1), remove(1, ['parking#1', 'tables#1']),
                install(expect(LAUNCHED, kept='parking#2')), remove(2, ['tables#2'])],
         live=['parking#2']),
    dict(name='monitor refuses the entry',
         steps=[install(expect(CPU0_ONLY, smc=1, launch=['SMC_REFUSED'] * 3, gate=['-'] * 3, kept='parking#1'),
                        fx=dict(smc_ret=0xffffffff)),
                remove(1, ['tables#1'])],
         live=['parking#1']),
    dict(name='configuration table refused after the launch',
         steps=[install(expect(LAUNCHED, status='OUT_OF_RESOURCES', cpus=None, freed=['tables#1']),
                        fail=['install'])],
         live=['parking#1']),
    dict(name='before-ExitBootServices event refused',
         steps=[install(expect(CPU0_ONLY, status='OUT_OF_RESOURCES', cpus=None,
                               freed=['parking#1', 'tables#1']), fail=['event'])],
         live=[]),
    dict(name='parking allocation refused',
         steps=[install(expect(CPU0_ONLY, status='OUT_OF_RESOURCES', cpus=None, freed=['tables#1']),
                        fail=['parking'])],
         live=[]),
    dict(name='ACPI table already installed',
         steps=[install(expect(CPU0_ONLY, status='ALREADY_STARTED', cpus=None), table_present=True)],
         live=[]),
    dict(name='boot CPU reads ITARGETSR0 = 0x02020202',
         steps=[install(CPU0_ONLY, fx=dict(itargets=0x02020202)), remove(1, ['parking#1', 'tables#1'])],
         live=[]),
    dict(name='boot CPU ACTLR.SMP is clear',
         steps=[install(expect(CPU0_ONLY, boot_smp=1), fx=dict(boot_smp=False)),
                remove(1, ['parking#1', 'tables#1'])],
         live=[]),
    dict(name='CPU2 partition already powered',
         steps=[install(expect(LAUNCHED, toggles=[1, 3], launch=[P, 'ALREADY_ON', P], gate=['OK', 'BAD_CONFIG', 'OK'],
                               sgis=2, cpus=[0, 1, 3], aps=dict(CPU1='wait', CPU3='wait')),
                        fx=dict(already_on=(2,))),
                remove(1, ['tables#1'])],
         live=['parking#1']),
    dict(name='CPU3 runs but its status bit stays off',
         steps=[install(expect(LAUNCHED, launch=[P, P, 'POWER_TIMEOUT'], gate=['OK', 'OK', 'BAD_CONFIG'], sgis=2,
                               cpus=[0, 1, 2]), fx=dict(status_stays_off=(11,))),
                remove(1, ['tables#1'])],
         live=['parking#1']),
    dict(name='SGI to CPU3 lost',
         steps=[install(expect(LAUNCHED, gate=['OK', 'OK', 'NO_READY'], cpus=[0, 1, 2]), drop_sgi=(3,)),
                remove(1, ['tables#1'])],
         live=['parking#1']),
    dict(name='CPU2 reports cluster 1 and holds in the entry',
         steps=[install(expect(LAUNCHED, gate=['OK', 'NO_ARM', 'OK'], sgis=2, cpus=[0, 1, 3],
                               aps=dict(CPU1='wait', CPU2='hold in entry', CPU3='wait')),
                        ap={2: dict(mpidr=0x80000102)}),
                remove(1, ['tables#1'])],
         live=['parking#1']),
]


def run_scenario(lib, images, names, sc, enforce=True):
    s = Session(lib, images, sc)
    acpis, steps = {}, []
    for step in sc['steps']:
        if step[0] == 'install':
            acpi, got = s.do_install(step[1], names)
            acpis[s.k] = acpi
        else:
            got = s.do_remove(acpis[step[1]])
        want = step[2] if enforce else {}
        for key, value in want.items():
            require(got[key] == value, f"{sc['name']}: step {len(steps) + 1} {key} = {got[key]!r}, want {value!r}")
        steps.append(dict(step=step[0] if step[0] == 'install' else f'remove {step[1]}', **got))
    reused = s.do_reuse()
    wake = s.do_wake(enforce)
    live = sorted(label for _, _, label in s.blocks.values() if label != 'reuse')
    if not enforce:
        return dict(scenario=sc['name'], steps=steps, reused_pages=reused, spurious_wake=wake,
                    reserved_at_end=live)
    require(live == sc['live'], f"{sc['name']}: live blocks {live}")
    for address, image in s.snapshots.items():
        now = b''.join(bytes(s.mem[s.pa(address) + 4096 * i]) for i in range(4))
        require(now == image, f"{sc['name']}: kept pages changed")
    return dict(scenario=sc['name'], steps=steps, reused_pages=reused, spurious_wake=wake,
                reserved_at_end=live, kept_pages_unchanged=sorted(s.labels[a] for a in s.snapshots))


def suite(work, tag, texts, images):
    lib = build(work, tag, texts)
    names = (lc.enum(texts['launch'], 'mal_result', 'MAL_'), lc.enum(texts['gate'], 'mwg_result', 'MWG_'))
    return [run_scenario(lib, images, names, sc) for sc in SCENARIOS]


MUTATIONS = [
    ('remove returns the parking pages as before',
     '\tparking_status = mar_free_parking(acpi->parking);',
     '\tparking_status = efi_free_pages(acpi->parking, WINACPI_CPU_COUNT);'),
    ('install error path returns the parking pages',
     'free_parking:\n\tmar_free_parking(parking_address);',
     'free_parking:\n\tefi_free_pages(parking_address, WINACPI_CPU_COUNT);'),
    ('keep only when a partition was powered', '\tif (mar_smc_issued(launch))',
     '\tif (launched && mar_smc_issued(launch))'),
    ('keep even when no SMC was issued',
     'if (result[n] != MAL_BAD_CONFIG && result[n] != MAL_SECURE_STATE)', 'if (result[n] != 0xff)'),
    ('forget the kept pages once remove has kept them',
     '\t\treturn EFI_SUCCESS;\n\t}\n\treturn efi_free_pages(parking, WINACPI_CPU_COUNT);',
     '\t\tmocha_ap_kept = 0;\n\t\treturn EFI_SUCCESS;\n\t}\n\treturn efi_free_pages(parking, WINACPI_CPU_COUNT);'),
    ('launch again in a later install', '\tif (mocha_ap_kept) {', '\tif (0 && mocha_ap_kept) {'),
    ('skip the boot interface check',
     '\tif (b->gate->read_itargetsr0(b->gate->ctx) != MAR_BOOT_TARGETS) {',
     '\tif (0 && b->gate->read_itargetsr0(b->gate->ctx) != MAR_BOOT_TARGETS) {'),
    ('skip the boot CPU SMP check', '\tif (!b->boot_smp()) {', '\tif (0 && !b->boot_smp()) {'),
    ('check the boot CPU SMP bit after the launch',
     '\tif (!b->boot_smp()) {\n\t\tputs("WINPROBE boot CPU ACTLR.SMP is clear, CPU0 only\\n");\n\t\treturn 0;\n\t}\n'
     '\tlaunched = mal_launch(cores, &b->resident, &b->entry, b->launch, launch);\n',
     '\tlaunched = mal_launch(cores, &b->resident, &b->entry, b->launch, launch);\n'
     '\tif (!b->boot_smp()) {\n\t\tputs("WINPROBE boot CPU ACTLR.SMP is clear, CPU0 only\\n");\n\t\treturn 0;\n\t}\n'),
    ('gate also examines CPUs this call did not power',
     '\tfor (u32 n = 1; n < MWG_CORES; ++n)\n\t\tif (!(launched & BIT(n)))\n\t\t\tcores[n].generation = 0;\n', ''),
    ('page n uses interface n+1', '\t\tcores[n].iface = n;', '\t\tcores[n].iface = n ? n % 3 + 1 : 0;'),
]


def mutations(work, texts, images):
    out = []
    for i, (label, old, new) in enumerate(MUTATIONS):
        require(texts['retain'].count(old) == 1, f'mutation anchor missing: {label}')
        changed = dict(texts, retain=texts['retain'].replace(old, new))
        try:
            suite(work, f'mut{i}', changed, images)
        except ValueError as exc:
            out.append(dict(mutation=label, rejected_by=str(exc)))
            continue
        raise SystemExit(f'FAIL: mutation survived: {label}')
    return out


def control(work, texts, images):
    """The same launch with remove and the install error path freeing as passive-acpi-4cpu.c does."""
    retain = texts['retain']
    for _, old, new in MUTATIONS[:2]:
        retain = retain.replace(old, new)
    retain += 'static efi_status_t (*const unused_keep)(u64) __attribute__((unused)) = mar_free_parking;\n'
    lib = build(work, 'control', dict(texts, retain=retain))
    names = (lc.enum(texts['launch'], 'mal_result', 'MAL_'), lc.enum(texts['gate'], 'mwg_result', 'MWG_'))
    out = run_scenario(lib, images, names, SCENARIOS[0], enforce=False)
    require(any(a != b for b, a in out['spurious_wake'].values()), 'control: freeing the pages went unnoticed')
    out['steps'] = [dict(step=step['step'], status=step['status'], freed=step['freed'],
                         parking=[x for x in step['log'] if x.startswith('WINPROBE GICC0 parking')])
                    for step in out['steps']]
    return out


ARM_PRE = r'''
typedef unsigned long ulong;
typedef ulong efi_status_t;
typedef struct { u8 b[16]; } efi_guid_t;
struct efi_event;
#define EFIAPI
#define EFI_CALL(x) (x)
#define EFI_SUCCESS 0
#define EFI_UNSUPPORTED ((1ul << 31) | 3)
#define EFI_ALREADY_STARTED ((1ul << 31) | 20)
#define EFI_ALLOCATE_ANY_PAGES 0
#define EFI_RESERVED_MEMORY_TYPE 0
#define EFI_ACPI_RECLAIM_MEMORY 9
#define EVT_NOTIFY_SIGNAL 0x200
#define TPL_CALLBACK 8
extern const efi_guid_t acpi_guid, before_ebs_guid;
extern struct winacpi_resources timer_probe_resources;
void EFIAPI winprobe_timer_before_ebs(struct efi_event *event, void *context);
bool winacpi_read_resources(struct winacpi_resources *res);
void *efi_get_configuration_table(const efi_guid_t *guid);
efi_status_t efi_install_configuration_table(const efi_guid_t *guid, void *table);
efi_status_t efi_allocate_pages(int type, int memory_type, ulong pages, u64 *memory);
efi_status_t efi_free_pages(u64 memory, ulong pages);
efi_status_t efi_create_event(u32 type, ulong notify_tpl,
                              void (EFIAPI *notify_function)(struct efi_event *event, void *context),
                              void *notify_context, const efi_guid_t *group, struct efi_event **event);
efi_status_t efi_close_event(struct efi_event *event);
void flush_dcache_range(unsigned long start, unsigned long stop);
int printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
int puts(const char *s);
'''
ARM_IMPORTS = {'acpi_guid', 'before_ebs_guid', 'timer_probe_resources', 'winprobe_timer_before_ebs',
               'winacpi_read_resources', 'efi_get_configuration_table', 'efi_install_configuration_table',
               'efi_allocate_pages', 'efi_free_pages', 'efi_create_event', 'efi_close_event',
               'flush_dcache_range', 'printf', 'puts', 'memcpy', 'memset', 'memcmp', 'mocha_ap_board'}


def arm_check(work, texts):
    src, obj = work / 'arm-retain.c', work / 'arm-retain.o'
    src.write_text('\n'.join([wc.ARM_ENV, *wc.production('#define nomap_to_sysmem(p) ((u32)(uintptr_t)(p))'),
                              *u_boot_parts(), ARM_PRE, texts['gate'], texts['fill'], texts['launch'],
                              texts['retain'],
                              'void production_fill(struct winacpi_tables *t, const struct winacpi_resources *r)\n'
                              '{ winacpi_fill(t, r, 0x80800000); }\n'
                              'extern const struct mar_board mocha_ap_board;\n'
                              'static const struct mar_board *mar_board(void) { return &mocha_ap_board; }\n']))
    flags = ['-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-march=armv7-a', '-marm',
             '-mfloat-abi=soft', '-ffreestanding', '-fno-strict-aliasing', '-fno-pic', '-g0']
    lc.run(lc.tool('gcc'), *flags, '-c', src, '-o', obj)
    undefined = sorted(lc.run(lc.tool('nm'), '-u', obj).split()[1::2])
    require(set(undefined) <= ARM_IMPORTS, f'retain imports {sorted(set(undefined) - ARM_IMPORTS)}')
    defined = lc.run(lc.tool('nm'), '--defined-only', '-g', obj).split()[2::3]
    # table_compute_checksum comes from U-Boot lib/tables_csum.c, extracted with the production code.
    require(sorted(defined) == ['production_fill', 'table_compute_checksum', 'winprobe_install_acpi',
                                'winprobe_remove_acpi'],
            f'exports {defined}')
    dis = lc.run(lc.tool('objdump'), '-d', obj)
    ops = {line.split('\t')[2].split()[0] for line in dis.splitlines()
           if re.match(r'^\s+[0-9a-f]+:\t', line) and len(line.split('\t')) > 2}
    banned = {'smc', 'hvc', 'svc', 'mcr', 'mrc', 'mcrr', 'mrrc', 'msr', 'mrs', 'cpsid', 'cpsie',
              'wfi', 'wfe', 'sev', 'dsb', 'dmb', 'isb'}
    require(not banned & ops, f'retain uses {sorted(banned & ops)}')
    text = work / 'arm-retain.text'
    lc.run(lc.tool('objcopy'), '-O', 'binary', '-j', '.text', obj, text)
    words = struct.unpack(f'<{text.stat().st_size // 4}I', text.read_bytes())
    hits = []
    for w in words:
        lo, hi = w, w + 1
        if w & 0x0ff00000 == 0x03400000:
            lo = ((w >> 4) & 0xf000 | w & 0xfff) << 16
            hi = lo + 0x10000
        hits += [(hex(w), name) for a, b, name in lc.APERTURES if lo < b and a < hi]
    require(not hits, f'retain can form a peripheral address: {hits}')
    return dict(flags=flags, undefined=undefined, exports=sorted(defined), text_bytes=text.stat().st_size,
                apertures_not_formed=sorted(name for _, _, name in lc.APERTURES),
                banned_instructions_absent=sorted(banned))


def production_diff(retain):
    prod = wc.PUBLISHER.read_text()
    a = prod[prod.index('efi_status_t winprobe_install_acpi('):].splitlines()
    b = retain[retain.index('efi_status_t winprobe_install_acpi('):].splitlines()
    lines = list(difflib.unified_diff(a, b, 'passive-acpi-4cpu.c', 'ap-retain.c', n=0, lineterm=''))
    return dict(removed=sum(x[:1] == '-' and x[:3] != '---' for x in lines),
                added=sum(x[:1] == '+' and x[:3] != '+++' for x in lines), unified=lines)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--verify', action='store_true')
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    for path, digest in PINS.items():
        require(sha(path) == digest, f'pinned input changed: {rel(path)}')
    raw = wc.RESIDENT.read_bytes()
    sym = {n: int(a, 16) for a, _, n in (line.split() for line in wc.RESIDENT_NM.read_text().splitlines())}
    texts = dict(gate=lc.GATE_C.read_text(), fill=lc.FILL_C.read_text(), launch=lc.LAUNCH.read_text(),
                 retain=RETAIN.read_text())
    with tempfile.TemporaryDirectory(prefix='mocha-ap-retain-', dir='/var/tmp') as tmp:
        work = Path(tmp)
        entry_raw, entry_sym = lc.build_entry(work, lc.ENTRY_S.read_text(), 'prod')
        images = (entry_raw, raw, sym['resident_wait'], entry_sym['mocha_ap_pages'])
        scenarios = suite(work, 'prod', texts, images)
        receipt = dict(
            schema='mocha-cpu-ap-retain/1',
            status='Host-only replay. Not linked into any board build; no device, VM or Windows was used.',
            sources={RETAIN.name: sha(RETAIN)},
            pinned_inputs={rel(k): v for k, v in PINS.items()},
            production_diff=production_diff(texts['retain']),
            fixture=dict(arena=dict(pages=ARENA_PAGES, pa='0x%08x' % ARENA_PA,
                                    policy='highest free range first; freed pages are handed out again'),
                         reuse='after the scenario every free page is allocated and filled with 0xde',
                         spurious_wake='every started AP resumes after its WFI with HPPIR = IAR = 1023',
                         ap_model='../cpu-ap-launch/check.py (monitor exit state, PMC, SMC, GIC)',
                         unicorn=uc.__version__),
            scenarios=scenarios,
            control=control(work, texts, images),
            mutations=mutations(work, texts, images),
            arm=arm_check(work, texts),
            limits=[
                'EFI allocator, configuration table, events and cache maintenance are models; '
                'winacpi_read_resources() is replaced by its outputs.',
                'The AP side has the limits of ../cpu-ap-launch: the monitor exit state is a fixture '
                'and PMC, SGI delivery, coherency and timing are models.',
                'After a launch in a U-Boot session, booting anything other than the published '
                'Windows path (another OS, or a second winprobe that expects CPU1-3 off) is not '
                'covered: those CPUs stay in the kept pages until reset.',
                'boot_smp() is a model here. The board version (mab_boot_smp in ../cpu-ap-board/ap-board.c, '
                'a read; the bit is set by mach_cpu_init in ../cpu-ap-board/ap-early.c) is linked and '
                'replayed there; ../cpu-handoff/board-publisher.c still refuses CONFIG_MOCHA_AP_OWNER.',
            ])
    text = json.dumps(receipt, indent=2) + '\n'
    if args.verify:
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        print('OK: %d scenarios, %d mutations rejected; retain %s' % (
            len(scenarios), len(receipt['mutations']), receipt['sources'][RETAIN.name][:16]))
    elif args.write:
        require(not RECEIPT.exists(), 'receipt.json exists')
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
