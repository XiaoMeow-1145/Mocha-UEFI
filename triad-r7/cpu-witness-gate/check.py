#!/usr/bin/python3 -B
"""Host checks for the Mocha R7 witness gate and witnessed ACPI fill.

1. Builds a native shared object from witness-gate.c, witness-fill.c and the
   hash-pinned production definitions in ../cpu-mp-madt/passive-acpi-4cpu.c.
2. Drives mwg_qualify() against the hash-pinned isolated resident
   (build/windows-triad-r7/cpu-handoff/resident.bin) executing in Unicorn, one
   emulated A15 context per AP. The boot CPU's clock, cache invalidate,
   barrier and its two GIC distributor accesses are recording callbacks.
3. Compares winacpi_fill_witnessed() with the production winacpi_fill() and
   decompiles the DSDT of every mask with iasl.
4. Re-runs 2-3 on mutated copies of the two fragments; each must fail.
5. Cross-compiles both fragments for ARMv7-A and scans the gate object.

No board, firmware image, VM or Windows is involved. Prints a JSON receipt;
--verify compares it with receipt.json, --write creates receipt.json once.
"""
import argparse
import ctypes
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(TRIAD / 'board'), str(TRIAD / 'cpu-handoff'),
                str(ROOT / 'windows-desktop/touch-board'), str(ROOT / 'windows-desktop')]
from build_sd_diagnostic import require  # noqa: E402
import host_gates as hg  # noqa: E402
import resident_tests as rt  # noqa: E402

GATE, FILL, RECEIPT = HERE / 'witness-gate.c', HERE / 'witness-fill.c', HERE / 'receipt.json'
PINS = {
    TRIAD / 'cpu-mp-madt/passive-acpi-4cpu.c':
        'd63b28bd8deda95d9f2634a01084962ca4d4ba388a991d0a1ade24de8940429a',
    ROOT / 'build/windows-triad-r7/cpu-handoff/resident.bin':
        '5baedc5ef1cb9936978b4d3bd18ca07e52c12d1a34ec0325af8b3999fca42f95',
    ROOT / 'build/windows-triad-r7/cpu-handoff/resident.nm':
        'a64664cf53a3f35651391bee7fdea58c07e8d24d7815920ae39c1bc2dabdf266',
}
PUBLISHER, RESIDENT, RESIDENT_NM = PINS
IASL = ROOT / '.deps/acpica/usr/bin/iasl'
SYSROOT = ROOT / '.deps/sysroot/usr'

ARM1, RDY1, GONE = rt.ARMED, rt.READY, rt.GONE
BOOT_IF, SGI = rt.WAKE >> 10, rt.WAKE & 15     # resident fixture: owner interface 5, SGI 6
IFACE = {1: 3, 2: 1, 3: 2}                      # deliberately not the identity
CPU0_PA = 0x93002000                            # rt.AP pages: 0x93002000 + 0x11000 * Aff0
GIC_PAGES = ((0, 16), (0x800, 0x800))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def rel(path):
    return str(Path(path).relative_to(ROOT))


HOST_API = r'''
static struct winacpi_tables host_tables;

int host_fill(u8 *out, u32 cap, u32 legacy_count, u32 cpu_count,
              const struct mwg_core *cores, u32 mask)
{
    struct winacpi_resources r = { .cpu_count = cpu_count, .gicd = 0x50041000,
        .gicc = 0x50042000, .pmu_gsiv = 176, .pmu_gsiv_all = {176, 177, 178, 179},
        .timer_gsiv = {29, 30, 27, 26}, .timer_flags = {2, 2, 2, 2} };
    struct winacpi_tables *t = &host_tables;
    const struct acpi_table_header *order[7];
    u32 pos = 0;

    memset(t, 0, sizeof(*t));
    origin = (uintptr_t)t;
    if (legacy_count) {
        r.cpu_count = legacy_count;
        winacpi_fill(t, &r, 0x80800000);
    } else {
        winacpi_fill_witnessed(t, &r, cores, mask);
    }
    if (t->rsdp.length != 36 || table_compute_checksum(&t->rsdp, 20) ||
        table_compute_checksum(&t->rsdp, 36))
        return -2;
    order[0] = &t->dsdt.header; order[1] = &t->madt.header.header;
    order[2] = &t->gtdt.header; order[3] = (const void *)t->gpu_table;
    order[4] = &t->fadt.header; order[5] = &t->rsdt.header; order[6] = &t->xsdt.header;
    for (unsigned i = 0; i < 7; ++i) {
        u32 len = order[i]->length;
        if (len > EFI_PAGE_SIZE || pos + len > cap)
            return -1;
        memcpy(out + pos, order[i], len);
        pos += len;
    }
    return (int)pos;
}

u32 host_qualify(const struct mwg_core *cores, const struct mwg_resident *r,
                 const struct mwg_platform *p, u8 *result)
{
    return mwg_qualify(cores, r, p, result);
}

u32 host_scope(u8 *out, u32 mask) { return winacpi_cpu_scope(out, mask); }

u32 host_abi(void)
{
    return sizeof(struct mwg_core) | sizeof(struct mwg_resident) << 8 |
           sizeof(struct mwg_platform) << 16;
}
'''

ARM_ENV = r'''
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef u32 fdt_addr_t; typedef u32 phys_addr_t;
#define __packed __attribute__((packed))
#define __aligned(n) __attribute__((aligned(n)))
#define ACPI_NAME_LEN 4
#define EFI_PAGE_SIZE 4096
#define BIT(n) (1u << (n))
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
int memcmp(const void *, const void *, size_t);
'''


def production(shim):
    """Production definitions, extracted as host_gates.fill() does."""
    text = PUBLISHER.read_text()
    hdr = (hg.SOURCE / 'include/acpi/acpi_table.h').read_text()
    pp = (hg.SOURCE / 'arch/arm/include/asm/acpi_table.h').read_text()
    defs = ['RSDP_SIG', 'OEM_ID', 'ACPI_RSDP_REV_ACPI_2_0', 'ACPI_FADT_HW_REDUCED_ACPI',
            'ACPI_FADT_REV_ACPI_5_0', 'ACPI_MADT_REV_ACPI_5_0']
    parts = [*(hg.match(hdr, r'^#define ' + d + r'[ \t]+[^\n]+') for d in defs),
             hg.match(pp, r'^#define ACPI_PP_VERSION[ \t]+[^\n]+')]
    for name in ('acpi_rsdp', 'acpi_table_header', 'acpi_gen_regaddr', 'acpi_fadt', 'acpi_madt',
                 'acpi_madt_gicc', 'acpi_madt_gicd', 'acpi_gtdt'):
        parts.append(hg.record(hdr, name))
    for enum in ('acpi_pm_profile', 'acpi_apic_types'):
        parts.append(hg.match(hdr, r'^enum ' + enum + r' \{.*?^\};'))
    parts += [hg.match(hdr, r'^enum \{\n\s*ACPI_MADTF_ENABLED.*?^\};'),
              text[text.index('#define GICC_V51_SIZE'):text.index('#define GTDT_VIRTUAL_TIMER')]]
    for arr in ('cpu_aml', 'gpu_ssdt', 'cpu_extra_aml'):
        parts.append(hg.match(text, r'^static const u8 ' + arr + r'\[\] = \{.*?^\};'))
    parts += [hg.record(text, 'winacpi_tables'), hg.record(text, 'winacpi_resources'),
              hg.match((hg.SOURCE / 'lib/tables_csum.c').read_text(), r'^u8 table_compute_checksum\(.*?^\}'),
              shim, hg.function(text, 'winacpi_header'), hg.function(text, 'winacpi_fill')]
    return parts


class Core(ctypes.Structure):
    _fields_ = [('page', ctypes.c_void_p), ('page_pa', ctypes.c_uint32), ('iface', ctypes.c_uint32),
                ('generation', ctypes.c_uint32), ('wake', ctypes.c_uint32), ('sctlr_z', ctypes.c_uint32)]


class Resident(ctypes.Structure):
    _fields_ = [('code', ctypes.c_void_p), ('code_len', ctypes.c_uint32), ('wait_offset', ctypes.c_uint32)]


NOW = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
INV = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32)
BAR = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
RD = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
WR = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32)


class Platform(ctypes.Structure):
    _fields_ = [('now_ms', NOW), ('invalidate', INV), ('barrier', BAR),
                ('read_itargetsr0', RD), ('write_sgir', WR), ('ctx', ctypes.c_void_p)]


def build(work, tag, gate, fill):
    require(sys.byteorder == 'little', 'little-endian host required')
    shim = 'static uintptr_t origin;\n#define nomap_to_sysmem(p) (0x84000000u + (u32)((uintptr_t)(p)-origin))'
    source = '\n'.join([hg.ENV, *production(shim), gate, fill, HOST_API])
    lib = ctypes.CDLL(str(hg.native(work, 'witness-' + tag, source, flags=('-shared', '-fPIC'))))
    lib.host_fill.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32, ctypes.c_uint32,
                              ctypes.c_uint32, ctypes.POINTER(Core), ctypes.c_uint32]
    lib.host_fill.restype = ctypes.c_int
    lib.host_qualify.argtypes = [ctypes.POINTER(Core), ctypes.POINTER(Resident),
                                 ctypes.POINTER(Platform), ctypes.POINTER(ctypes.c_uint8)]
    lib.host_qualify.restype = ctypes.c_uint32
    lib.host_scope.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32]
    lib.host_scope.restype = ctypes.c_uint32
    lib.host_abi.restype = ctypes.c_uint32
    abi = lib.host_abi()
    require((abi & 0xff, abi >> 8 & 0xff, abi >> 16) ==
            (ctypes.sizeof(Core), ctypes.sizeof(Resident), ctypes.sizeof(Platform)), 'ctypes ABI')
    return lib


def poke(n, off, value=None, xor=None):
    def hook(bench, *_):
        ap = bench.aps[n]
        word = value if value is not None else ap.word(ap.page + off) ^ xor
        ap.m.mem_write(ap.page + off, struct.pack('<I', word))
    return hook


def wake_early(n, hppir, iar):
    def hook(bench):
        bench.term[n] = bench.aps[n].wake(hppir, iar)
    return hook


class Bench:
    """Boot-CPU view of three AP pages. Only invalidate() moves AP memory into it."""

    def __init__(self, lib, raw, sym, case):
        self.lib, self.case, self.events, self.errors, self.t = lib, case, [], [], 0
        self.aps = {n: rt.AP(raw, sym, n, IFACE[n], **case.get('ap', {}).get(n, {})) for n in (1, 2, 3)}
        self.bufs = {n: (ctypes.c_char * 4096).from_buffer_copy(b'\x5a' * 4096) for n in range(4)}
        self.shadow = {n: bytes(b.raw) for n, b in self.bufs.items()}
        self.itargets = case.get('itargets', 0x01010101 << BOOT_IF)
        self.arm_at = {n: case.get('arm_at', {}).get(n, 0) for n in case.get('started', (1, 2, 3))}
        self.term = {n: 'off' for n in (1, 2, 3)}
        self.cores = (Core * 4)()
        for n in range(4):
            values = dict(page=ctypes.addressof(self.bufs[n]),
                          page_pa=CPU0_PA if n == 0 else self.aps[n].page,
                          iface=BOOT_IF if n == 0 else IFACE[n],
                          generation=0 if n == 0 else self.aps[n].gen,
                          wake=0 if n == 0 else rt.WAKE, sctlr_z=0)
            values.update(case.get('config', {}).get(n, {}))
            for key, value in values.items():
                setattr(self.cores[n], key, value)
        self.code = (ctypes.c_char * len(raw)).from_buffer_copy(raw)
        res = {'code_len': len(raw), 'wait_offset': sym['resident_wait'], **case.get('resident', {})}
        self.resident = Resident(ctypes.addressof(self.code), res['code_len'], res['wait_offset'])
        self.callbacks = [NOW(self.guard(self.now_ms, 0)), INV(self.guard(self.invalidate)),
                          BAR(self.guard(self.barrier)), RD(self.guard(self.read_itargets, 0)),
                          WR(self.guard(self.write_sgir))]
        self.platform = Platform(*self.callbacks, None)

    def guard(self, fn, default=None):
        def wrapped(*args):
            try:
                return fn(*args)
            except Exception as exc:  # ctypes would only print it
                self.errors.append(f'{fn.__name__}: {exc}')
                return default
        return wrapped

    def start(self, n):
        self.term[n] = self.aps[n].run(self.aps[n].entry)

    def now_ms(self, _):
        value, self.t = self.t, self.t + 10
        for n, at in self.arm_at.items():
            if 0 < at <= value and self.term[n] == 'off':
                self.start(n)
        return value

    def invalidate(self, _, address, length):
        n = next((k for k, b in self.bufs.items() if 0 <= address - ctypes.addressof(b) < 4096), None)
        require(n in (1, 2, 3), 'invalidate outside an AP page')
        off = address - ctypes.addressof(self.bufs[n])
        require((off, length) in GIC_PAGES, f'unexpected invalidate {off:#x}+{length:#x}')
        require(bytes(self.bufs[n].raw) == self.shadow[n], 'gate wrote to a parking page')
        data = bytes(self.aps[n].m.mem_read(self.aps[n].page + off, length))
        ctypes.memmove(ctypes.addressof(self.bufs[n]) + off, data, length)
        self.shadow[n] = bytes(self.bufs[n].raw)
        self.events.append(('inv', n))

    def barrier(self, _):
        self.events.append(('barrier',))

    def read_itargets(self, _):
        self.events.append(('itargets',))
        return self.itargets

    def write_sgir(self, _, value):
        self.events.append(('sgir', value))
        require(self.events[-2] == ('barrier',), 'SGI not preceded by a barrier')
        require(not value & ~0x00ff000f, 'SGIR filter, NSATT or reserved bits set')
        target = value >> 16 & 0xff
        n = next((k for k in (1, 2, 3) if 1 << IFACE[k] == target), None)
        require(n is not None, 'SGI target is not exactly one AP interface')
        require(struct.unpack_from('<I', self.bufs[n], 0xf20)[0] == ARM1, 'SGI before the gate saw ARM1')
        low = self.itargets & 0xff
        source = low.bit_length() - 1 if low and not low & (low - 1) else 0
        mode = self.case.get('deliver', {}).get(n, 'sgi')
        if self.term[n] == 'wait' and mode != 'drop':
            hppir, iar = (value & 15, source << 10 | value & 15) if mode == 'sgi' else (6, 40)
            self.term[n] = self.aps[n].wake(hppir, iar)
        hook = self.case.get('after_sgi', {}).get(n)
        if hook:
            hook(self, n)

    def run(self, names):
        for n, at in self.arm_at.items():
            if at == 0:
                self.start(n)
        for hook in self.case.get('before', ()):
            hook(self)
        result = (ctypes.c_uint8 * 4)()
        mask = self.lib.host_qualify(self.cores, ctypes.byref(self.resident),
                                     ctypes.byref(self.platform), result)
        require(not self.errors, f"{self.case['name']}: {self.errors[0] if self.errors else ''}")
        return mask, [names[x] for x in result]


def R(c1, c2, c3):
    return ['OK', c1, c2, c3]


CASES = []


def case(name, mask, results, **kw):
    CASES.append(dict(name=name, mask=mask, results=results, **kw))


for subset in [(), (1,), (2,), (3,), (1, 2), (1, 3), (2, 3), (1, 2, 3)]:
    case(f'started {list(subset)}', sum(1 << n for n in subset),
         R(*('OK' if n in subset else 'NO_ARM' for n in (1, 2, 3))), started=subset)
case('CPU1 arms at 490 ms', 0xe, R('OK', 'OK', 'OK'), arm_at={1: 490})
case('CPU1 arms at 500 ms (deadline)', 0xc, R('NO_ARM', 'OK', 'OK'), arm_at={1: 500})
case('CPU2 rejects at entry (GIC interface readback)', 0xa, R('OK', 'NO_ARM', 'OK'),
     ap={2: dict(target=1 << 3)})
case('SGI to CPU3 lost', 0x6, R('OK', 'OK', 'NO_READY'), deliver={3: 'drop'})
case('CPU2 takes a non-SGI on our wake', 0xa, R('OK', 'BAD_STATE', 'OK'), deliver={2: 'irq'})
case('CPU1 already RDY1 before our SGI', 0xc, R('EARLY_READY', 'OK', 'OK'),
     before=[wake_early(1, SGI, rt.WAKE)])
case('CPU3 FAIL before the gate (unrelated IRQ)', 0x6, R('OK', 'OK', 'BAD_STATE'),
     before=[wake_early(3, 32, 32)])
case('CPU2 state word GONE', 0xa, R('OK', 'BAD_STATE', 'OK'), before=[poke(2, 0xf20, GONE)])
case('CPU2 resident code changed', 0xa, R('OK', 'CHANGED', 'OK'), before=[poke(2, 0xc00, xor=1)])
for i, field in enumerate(('generation', 'MPIDR', 'interface', 'page PA', 'WFI PC')):
    case(f'CPU1 receipt {field} changed', 0xc, R('CHANGED', 'OK', 'OK'),
         before=[poke(1, 0xf24 + 4 * i, xor=0x1000)])
case('CPU2 mailbox ID written before our SGI', 0xa, R('OK', 'CHANGED', 'OK'), before=[poke(2, 0, 1)])
case('CPU3 mailbox ID written after RDY1', 0x6, R('OK', 'OK', 'CHANGED'), after_sgi={3: poke(3, 0, 3)})
case('CPU1 descriptor wake token changed after RDY1', 0xc, R('CHANGED', 'OK', 'OK'),
     after_sgi={1: poke(1, 0xf1c, xor=1)})
case('CPU1 stale generation (gate expects a new launch)', 0xc, R('CHANGED', 'OK', 'OK'),
     config={1: dict(generation=0x20001)})
BB = 'BAD_BOOT_IFACE'
case('boot ITARGETSR0 reads 0', 0, R(BB, BB, BB), itargets=0)
case('boot ITARGETSR0 names two interfaces', 0, R(BB, BB, BB), itargets=0x30303030)
case('boot interface 4, expected 5', 0, R(BB, BB, BB), itargets=0x10101010)
case('boot ITARGETSR0 bytes differ', 0, R(BB, BB, BB), itargets=0x20201020)
BC = 'BAD_CONFIG'
case('CPU2 page is CPU0 page', 0xa, R('OK', BC, 'OK'), config={2: dict(page_pa=CPU0_PA)})
case('CPU1 page not 4 KiB aligned', 0xc, R(BC, 'OK', 'OK'), config={1: dict(page_pa=0x93013004)})
case('CPU2 and CPU3 share a GIC interface', 0x2, R('OK', BC, BC), config={3: dict(iface=1)})
case('CPU1 token source is not the boot CPU', 0xc, R(BC, 'OK', 'OK'), config={1: dict(wake=(4 << 10) | 6)})
case('CPU2 token has a reserved bit', 0xa, R('OK', BC, 'OK'), config={2: dict(wake=rt.WAKE | 0x10)})
case('CPU3 generation zero', 0x6, R('OK', 'OK', BC), config={3: dict(generation=0)})
case('CPU1 SCTLR.Z word not 0 or 0x800', 0xc, R(BC, 'OK', 'OK'), config={1: dict(sctlr_z=0x400)})
case('resident WFI PC outside the code', 0, R(BC, BC, BC), resident=dict(wait_offset=0x800 + 1472))


def split_tables(lib, cores, mask, cpu_count=4, legacy=0):
    out = (ctypes.c_uint8 * 32768)()
    n = lib.host_fill(out, len(out), legacy, cpu_count, cores, mask)
    require(n > 0, f'host_fill returned {n}')
    blob, tables = bytes(out[:n]), {}
    for sig in ('DSDT', 'APIC', 'GTDT', 'SSDT', 'FACP', 'RSDT', 'XSDT'):
        length = int.from_bytes(blob[4:8], 'little')
        require(blob[:4] == sig.encode() and 36 <= length <= len(blob) and not sum(blob[:length]) & 255,
                f'{sig} signature, length or checksum')
        tables[sig], blob = blob[:length], blob[length:]
    require(not blob, 'extra table bytes')
    return tables


def madt_rows(m):
    n = (len(m) - 44 - 24) // 76
    require(len(m) == 44 + 76 * n + 24 and m[44 + 76 * n:46 + 76 * n] == bytes([12, 24]),
            'GICD must follow the GICC rows')
    rows = []
    for i in range(n):
        pos = 44 + 76 * i
        cpu_if, uid, flags, proto, perf, parked, phys = struct.unpack_from('<5IQQ', m, pos + 4)
        mpidr, = struct.unpack_from('<Q', m, pos + 68)
        require(m[pos:pos + 2] == bytes([11, 76]) and flags == 1 and proto == 1 and phys == 0x50042000,
                'GICC fixed fields')
        rows.append((uid, cpu_if, parked, mpidr, perf))
    return rows


def expected_rows(cores, mask):
    return [(n, cores[n].iface, cores[n].page_pa, n, 176 + n)
            for n in range(4) if n == 0 or mask >> n & 1]


def run_cases(lib, raw, sym, names):
    out = []
    for c in CASES:
        bench = Bench(lib, raw, sym, c)
        mask, results = bench.run(names)
        sent = [(n, (1 << (16 + IFACE[n])) | SGI) for n in (1, 2, 3)
                if c['results'][n] in ('OK', 'NO_READY') or n in c.get('deliver', {})
                or n in c.get('after_sgi', {})]
        sgis = [v for e, *v in bench.events if e == 'sgir']
        label = c['name']
        require(mask == c['mask'], f'{label}: mask {mask:#x}')
        require(results == c['results'], f'{label}: results {results}')
        require(sgis == [[v] for _, v in sent], f'{label}: SGIs {sgis}')
        require(bench.events[0] == ('itargets',), f'{label}: boot interface not read first')
        for n in (1, 2, 3):
            state = bench.aps[n].word(bench.aps[n].page + 0xf20)
            require(not mask >> n & 1 or state == RDY1, f'{label}: published CPU{n} is not RDY1')
        rows = madt_rows(split_tables(lib, bench.cores, mask)['APIC'])
        require(rows == expected_rows(bench.cores, mask), f'{label}: MADT rows {rows}')
        out.append(dict(case=label, mask='0x%x' % mask, results=results[1:],
                        sgir=['0x%08x' % v for _, v in sent],
                        ap_end={f'CPU{n}': bench.term[n] for n in (1, 2, 3)},
                        madt_gicc=[dict(uid=u, gic_if=i, parked='0x%x' % p) for u, i, p, _, _ in rows]))
    return out


def decompile(work, aml, mask):
    path, stem = work / f'dsdt-{mask:x}.aml', work / f'dsdt-{mask:x}'
    path.write_bytes(aml)
    subprocess.run([IASL, '-d', '-p', stem, path], check=True, capture_output=True, timeout=30)
    dsl = re.sub(r'//[^\n]*|/\*.*?\*/', '', stem.with_suffix('.dsl').read_text(), flags=re.S)
    cpus = [0] + [n for n in (1, 2, 3) if mask >> n & 1]
    devices = re.findall(r'\bDevice\s*\((\w+)\)', dsl)
    require(devices == ['CPU0', 'SDC3', 'MTCH', 'AUD0'] + [f'CPU{n}' for n in cpus[1:]],
            f'mask {mask:#x}: devices {devices}')
    uids = {name: {'Zero': 0, 'One': 1}[v] if v in ('Zero', 'One') else int(v, 16)
            for name, v in re.findall(r'Device\s*\((CPU\d)\)\s*\{\s*Name\s*\(_HID,\s*"ACPI0007"\s*\)'
                                      r'\s*Name\s*\(_UID,\s*(\w+)\)', dsl)}
    require(uids == {f'CPU{n}': n for n in cpus}, f'mask {mask:#x}: processor _UID {uids}')
    return devices


def acpi_checks(lib, work):
    ident = (Core * 4)()
    for i in range(4):
        ident[i].page_pa, ident[i].iface = 0x80800000 + i * 4096, i
    one, four = split_tables(lib, ident, 0, legacy=1), split_tables(lib, ident, 0, legacy=4)
    require(split_tables(lib, ident, 0) == one, 'empty mask differs from production 1-CPU tables')
    require(split_tables(lib, ident, 0xe) == four, 'full mask differs from production 4-CPU tables')
    require(split_tables(lib, ident, 0xe, cpu_count=1) == one, 'DT topology gate did not win')
    require(split_tables(lib, ident, 0xff) == four, 'mask bits outside CPU1-3 not ignored')
    masks, scope = {}, {}
    for mask in range(0, 16, 2):
        t = split_tables(lib, ident, mask)
        require(madt_rows(t['APIC']) == expected_rows(ident, mask), f'mask {mask:#x}: MADT rows')
        buf = (ctypes.c_uint8 * 128)()
        scope['0x%x' % mask] = lib.host_scope(buf, mask)
        masks['0x%x' % mask] = dict(devices=decompile(work, t['DSDT'], mask),
                                    dsdt=dict(bytes=len(t['DSDT']), sha256=hashlib.sha256(t['DSDT']).hexdigest()),
                                    madt=dict(bytes=len(t['APIC']), sha256=hashlib.sha256(t['APIC']).hexdigest()))
    return dict(identical_to_production=dict(empty_mask='1-CPU winacpi_fill', full_mask='4-CPU winacpi_fill',
                                             dt_count_1_full_mask='1-CPU winacpi_fill',
                                             mask_0xff='4-CPU winacpi_fill'),
                cpu_scope_bytes=scope, masks=masks)


def enum_names(gate):
    block = re.search(r'enum mwg_result \{(.*?)\};', gate, re.S)[1]
    return re.findall(r'^\s*MWG_(\w+),', block, re.M)


def suite(work, tag, gate, fill, raw, sym):
    lib = build(work, tag, gate, fill)
    return dict(cases=run_cases(lib, raw, sym, enum_names(gate)), acpi=acpi_checks(lib, work))


MUTATIONS = [
    ('accept RDY1 seen before our SGI', 'gate', '\tif (state != want)\n',
     '\tif (state != want && !(want == MWG_ARM1 && state == MWG_RDY1))\n'),
    ('never send the SGI', 'gate',
     '\t\tp->write_sgir(p->ctx, BIT(16 + c->iface) | (c->wake & 0xf));\n', ''),
    ('skip cache invalidate', 'gate',
     '\tp->invalidate(p->ctx, c->page, 16);\n\tp->invalidate(p->ctx, c->page + MWG_CODE_OFFSET,\n'
     '\t\t      EFI_PAGE_SIZE - MWG_CODE_OFFSET);\n', ''),
    ('deadline inclusive', 'gate', '- since < MWG_DEADLINE_MS);', '- since <= MWG_DEADLINE_MS);'),
    ('skip descriptor words', 'gate', 'if (mwg_word(c, MWG_DESC_OFFSET + 4 * i) != desc[i])',
     'if (0 && mwg_word(c, MWG_DESC_OFFSET + 4 * i) != desc[i])'),
    ('skip receipt words', 'gate', 'if (mwg_word(c, MWG_RECEIPT_OFFSET + 4 + 4 * i) != rcpt[i])',
     'if (0 && mwg_word(c, MWG_RECEIPT_OFFSET + 4 + 4 * i) != rcpt[i])'),
    ('skip mailbox check', 'gate',
     '\tif (mwg_word(c, 0) != MWG_CPU_ID_INVALID || mwg_word(c, 8) ||\n\t    mwg_word(c, 12))\n'
     '\t\treturn MWG_CHANGED;\n', ''),
    ('skip resident code compare', 'gate',
     '\tif (memcmp(c->page + MWG_CODE_OFFSET, r->code, r->code_len))\n\t\treturn MWG_CHANGED;\n', ''),
    ('boot interface check only rejects 0', 'gate',
     'if (cores[0].iface > 7 || target != BIT(cores[0].iface) * 0x01010101u)',
     'if (cores[0].iface > 7 || !target)'),
    ('skip per-core configuration check', 'gate', '\t\tif (!mwg_core_ok(cores, n)) {',
     '\t\tif (!mwg_core_ok(cores, n) && 0) {'),
    ('fill ignores the witness mask', 'fill', '\t\tif (i && !(mask & BIT(i)))\n\t\t\tcontinue;\n', ''),
    ('fill ignores the DT topology gate', 'fill',
     '\tif (res->cpu_count != WINACPI_CPU_COUNT)\n\t\tmask = 0;\n', ''),
    ('fill assumes contiguous pages', 'fill', '.parked_addr    = cores[i].page_pa,',
     '.parked_addr    = cores[0].page_pa + i * EFI_PAGE_SIZE,'),
    ('fill assumes interface = CPU number', 'fill', '.cpu_if_num     = cores[i].iface,',
     '.cpu_if_num     = i,'),
]


def mutations(work, gate, fill, raw, sym):
    out = []
    for i, (label, which, old, new) in enumerate(MUTATIONS):
        texts = dict(gate=gate, fill=fill)
        require(texts[which].count(old) == 1, f'mutation anchor missing: {label}')
        texts[which] = texts[which].replace(old, new)
        try:
            suite(work, f'mut{i}', texts['gate'], texts['fill'], raw, sym)
        except ValueError as exc:
            out.append(dict(mutation=label, rejected_by=str(exc)))
            continue
        raise SystemExit(f'FAIL: mutation survived: {label}')
    return out


def arm_checks(work, gate, fill):
    env = dict(os.environ, LC_ALL='C',
               LD_LIBRARY_PATH=f"{SYSROOT}/lib/x86_64-linux-gnu:{SYSROOT}/lib")
    tool = lambda name: str(SYSROOT / 'bin' / ('arm-linux-gnueabihf-' + name))  # noqa: E731
    flags = ['-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-march=armv7-a', '-marm',
             '-mfloat-abi=soft', '-ffreestanding', '-fno-strict-aliasing', '-g0', '-c']
    entry = ('u32 mwg_entry(const struct mwg_core *c, const struct mwg_resident *r,\n'
             '              const struct mwg_platform *p, u8 *res) { return mwg_qualify(c, r, p, res); }\n')
    units = {
        'gate': ARM_ENV + gate + entry,
        'fill': '\n'.join([ARM_ENV, *production('#define nomap_to_sysmem(p) ((u32)(uintptr_t)(p))'),
                           gate, fill, entry,
                           'void fill_entry(struct winacpi_tables *t, const struct winacpi_resources *r,\n'
                           '                const struct mwg_core *c, u32 m) { winacpi_fill_witnessed(t, r, c, m); }\n'
                           'void legacy_entry(struct winacpi_tables *t, const struct winacpi_resources *r)\n'
                           '{ winacpi_fill(t, r, 0x80800000); }\n'
                           'u8 scope_entry(u8 *o, u32 m) { return (u8)winacpi_cpu_scope(o, m); }\n']),
    }
    out = dict(compiler=subprocess.run([tool('gcc'), '--version'], env=env, capture_output=True, text=True,
                                       check=True).stdout.splitlines()[0], flags=flags[:-1])
    for name, text in units.items():
        src, obj = work / f'arm-{name}.c', work / f'arm-{name}.o'
        src.write_text(text)
        subprocess.run([tool('gcc'), *flags, src, '-o', obj], env=env, check=True, timeout=60)
        undefined = sorted(subprocess.run([tool('nm'), '-u', obj], env=env, capture_output=True, text=True,
                                          check=True).stdout.split()[1::2])
        out[name] = dict(undefined=undefined)
    require(out['gate']['undefined'] == ['memcmp'], f"gate needs {out['gate']['undefined']}")
    require(set(out['fill']['undefined']) <= {'memcmp', 'memcpy', 'memset'}, 'fill imports')
    obj = work / 'arm-gate.o'
    dis = subprocess.run([tool('objdump'), '-d', obj], env=env, capture_output=True, text=True, check=True).stdout
    ops = sorted({line.split('\t')[2].split()[0] for line in dis.splitlines()
                  if re.match(r'^\s+[0-9a-f]+:\t', line) and len(line.split('\t')) > 2})
    banned = {'smc', 'hvc', 'svc', 'mcr', 'mrc', 'mcrr', 'mrrc', 'msr', 'mrs', 'cpsid', 'cpsie',
              'wfi', 'wfe', 'sev', 'dsb', 'dmb', 'isb'}
    require(not banned & set(ops), f'gate uses {sorted(banned & set(ops))}')
    text_bin = work / 'arm-gate.text'
    subprocess.run([tool('objcopy'), '-O', 'binary', '-j', '.text', obj, text_bin], env=env, check=True)
    words = struct.unpack(f'<{text_bin.stat().st_size // 4}I', text_bin.read_bytes())
    high = []
    for w in words:
        if 0x40000000 <= w < 0x80000000:
            high.append(w)                                      # literal or data word
        if w & 0x0ff00000 == 0x03400000 and 0x4000 <= ((w >> 4) & 0xf000 | w & 0xfff) < 0x8000:
            high.append(w)                                      # MOVT of an MMIO-range half
        if (w & 0x0e000000 == 0x02000000 and w >> 28 != 0xf     # data-processing immediate,
                and not (w >> 23 & 3 == 2 and not w >> 20 & 1)):  # not MOVW/MOVT/MSR/hints
            imm, rot = w & 0xff, (w >> 8 & 0xf) * 2
            if 0x40000000 <= ((imm >> rot) | (imm << (32 - rot))) & 0xffffffff < 0x80000000:
                high.append(w)
    require(not high, 'gate object builds an address in 0x40000000-0x7fffffff: %s' % [hex(w) for w in high])
    out['gate'].update(text_bytes=text_bin.stat().st_size, instructions=sorted(ops),
                       no_mmio_range_constants=True)
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--verify', action='store_true')
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    for path, digest in PINS.items():
        require(sha(path) == digest, f'pinned input changed: {rel(path)}')
    raw = RESIDENT.read_bytes()
    sym = {n: int(a, 16) for a, _, n in (line.split() for line in RESIDENT_NM.read_text().splitlines())}
    gate, fill = GATE.read_text(), FILL.read_text()
    with tempfile.TemporaryDirectory(prefix='mocha-witness-gate-', dir='/var/tmp') as tmp:
        work = Path(tmp)
        result = suite(work, 'prod', gate, fill, raw, sym)
        receipt = dict(
            schema='mocha-cpu-witness-gate/1',
            status='Host-only. Not linked into any board build. No AP launcher, SMC, '
                   'power-up or reset code; no device, VM or Windows was used.',
            sources={GATE.name: sha(GATE), FILL.name: sha(FILL)},
            pinned_inputs={rel(k): v for k, v in PINS.items()},
            fixture=dict(boot_gic_interface=BOOT_IF, ap_gic_interfaces={f'CPU{n}': i for n, i in IFACE.items()},
                         sgi=SGI, cpu0_page='0x%x' % CPU0_PA,
                         ap_pages={f'CPU{n}': '0x%x' % (CPU0_PA + 0x11000 * n) for n in (1, 2, 3)},
                         clock='10 ms per now_ms() call; deadline 500 ms',
                         resident='rt.AP from ../cpu-handoff/resident_tests.py (unicorn %s)' % rt.uc.__version__),
            cases=result['cases'],
            acpi=result['acpi'],
            mutations=mutations(work, gate, fill, raw, sym),
            arm=arm_checks(work, gate, fill),
            limits=[
                'The resident runs in Unicorn with injected CP15 reads, GIC registers and wakes; '
                'SGI delivery, cache coherency and timing are modelled, not observed.',
                'No AP is launched here: arming is the resident entry run inside the emulator. '
                'The SMC registration and PMC power-up steps are not part of this code.',
                'Whether Windows 15035 accepts a non-contiguous processor set (for example CPU0 and CPU2) '
                'has not been tested.',
                'The gate is not integrated with the board publisher, which still refuses '
                'CONFIG_MOCHA_AP_OWNER.',
            ])
    text = json.dumps(receipt, indent=2) + '\n'
    if args.verify:
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        print('OK: %d gate cases, %d masks, %d mutations rejected; gate %s' % (
            len(receipt['cases']), len(receipt['acpi']['masks']), len(receipt['mutations']),
            receipt['sources'][GATE.name][:16]))
    elif args.write:
        require(not RECEIPT.exists(), 'receipt.json exists')
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
