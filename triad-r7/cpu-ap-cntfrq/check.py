#!/usr/bin/python3 -B
"""Host checks for the Mocha R7 secondary-CPU CNTFRQ witness (PLAN.md).

Nothing here is linked into a board build or packed. No device, VM or Windows.

1. Rebuilds the v1 isolated resident from ../cpu-handoff exactly as its
   build.py does and requires the pinned resident.bin / resident.nm bytes.
2. Stages a copy of resident.S, applies RES_EDITS (each anchor exactly once)
   and builds v2: the AP records the CNTFRQ it reads at +0xf38, before ARM1.
   The normalised disassembly may differ from v1 only by those edits.
3. Stages a copy of resident_tests.py with FIXTURE_EDITS and runs the whole
   instruction suite on v2, plus record-only CNTFRQ value cases.
4. Stages a copy of witness-gate.c with GATE_EDITS (v2 gate: the AP's CNTFRQ
   must equal the boot CPU's own nonzero CNTFRQ) and drives it with the
   pinned ../cpu-witness-gate/check.py bench against the v2 resident. The 38
   original cases and the ACPI tables must equal that module's receipt.
5. Re-runs 3-4 on mutated copies; each must fail. Cross-compiles the v2 gate.

--verify compares the JSON with receipt.json; --write creates it once.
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

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = HERE.parents[1]
HANDOFF, GATEDIR = TRIAD / 'cpu-handoff', TRIAD / 'cpu-witness-gate'
FROZEN = ROOT / 'build/windows-triad-r7/cpu-handoff'
LATE = ROOT / 'cpu-r6/firmware/tegra124_late.S'
SYSROOT = ROOT / '.deps/sysroot/usr'
RECEIPT = HERE / 'receipt.json'

PINS = {
    HANDOFF / 'resident.S': 'f143e15378938f2a83eb1f9471b3f5bfda31e97b57a9ba51205c07a6cf6cd06f',
    HANDOFF / 'resident.ld': 'a226a0b19d9035a50df59126db328384b53911049c144a523a9aeb8b2cd40a70',
    HANDOFF / 'resident_tests.py': 'e9906c12ab12dd4be6c4f1c5ed57026612c71c95327def7d3b050bd0f9353714',
    HANDOFF / 'build.py': '6376f29b27425986652824029543e65e1511edefcbc95795775f777d0ab0cea7',
    LATE: '3c6cd2c9b57a8258a5f413d8b3b44237d0180ff082f32756dd1c88622d7e9c61',
    FROZEN / 'resident.bin': '5baedc5ef1cb9936978b4d3bd18ca07e52c12d1a34ec0325af8b3999fca42f95',
    FROZEN / 'resident.nm': 'a64664cf53a3f35651391bee7fdea58c07e8d24d7815920ae39c1bc2dabdf266',
    GATEDIR / 'witness-gate.c': '80d3c47eb80be2833e8f384e09de5b711f6c596077d04eb31f0684170b9a44f6',
    GATEDIR / 'witness-fill.c': 'ee539faac55b51274f2a5a5149028a4a46c98d55b83e6c10eb77ac626671f819',
    GATEDIR / 'check.py': 'c53902ffc3c9e872d674feb2bea4705f39467399bd6a3bced96f6e0e8c6b7435',
    GATEDIR / 'receipt.json': '35df1fc4d1ddfb6752240cc91798a9536c606c3726e31fd2a8114eb88cc3ebf1',
    TRIAD / 'cpu-mp-madt/passive-acpi-4cpu.c': 'd63b28bd8deda95d9f2634a01084962ca4d4ba388a991d0a1ade24de8940429a',
}

CNTFRQ = 0x00b71b00            # synthetic 12 MHz used by the fixture; not a board value
TIMER_OFFSET = 0xf38           # receipt word 6

RES_EDITS = [
    ('    add r9, r9, #32                 @ FW-private receipt, six u32s\n',
     '    add r9, r9, #32                 @ FW-private receipt, seven u32s\n'),
    ('    cmp r4, #24\n', '    cmp r4, #28\n'),
    ('    str r4, [r9, #20]\n',
     '    str r4, [r9, #20]\n'
     '    mrc p15, 0, r4, c14, c0, 0      @ CNTFRQ as this AP reads it; record only\n'
     '    str r4, [r9, #24]\n'),
]

FIXTURE_EDITS = [
    ("MPA1, OWN1, INVALID = 0x3141504d, 0x314e574f, 0xffffffff\n",
     "MPA1, OWN1, INVALID = 0x3141504d, 0x314e574f, 0xffffffff\n"
     "CNTFRQ = 0x00b71b00  # synthetic 12 MHz, not a board value\n"),
    ("ctl=1, pmr=0xf0)", "ctl=1, pmr=0xf0, cntfrq=CNTFRQ)"),
    ("buf[0xf20:0xf38] = bytes(24)", "buf[0xf20:0xf3c] = bytes(28)"),
    ("(0,1,0,1):cfg['actlr']}", "(0,1,0,1):cfg['actlr'],(0,14,0,0):cfg['cntfrq']}"),
    ("p+0xf20<=a<p+0xf38 and a%4==0", "p+0xf20<=a<p+0xf3c and a%4==0"),
    ("expected = [self.gen, self.cp[(0,0,0,5)],self.iface,p,self.wait,ARMED]",
     "expected = [self.gen, self.cp[(0,0,0,5)],self.iface,p,self.wait,self.cp[(0,14,0,0)],ARMED]"),
    ("(0xf24,0xf28,0xf2c,0xf30,0xf34,0xf20)", "(0xf24,0xf28,0xf2c,0xf30,0xf34,0xf38,0xf20)"),
    ("want[0xf20:0xf38]=pack(ARMED,*expected[:-1])", "want[0xf20:0xf3c]=pack(ARMED,*expected[:-1])"),
    ("for word in range(6):", "for word in range(7):"),
]

GATE_EDITS = [
    (' * distributor accesses come from struct mwg_platform.\n',
     ' * distributor accesses come from struct mwg_platform, and so does (v2) its own\n'
     ' * CNTFRQ read.\n'),
    (' *   +0xf20  receipt: state, generation, MPIDR, interface, page PA, WFI PC\n',
     ' *   +0xf20  receipt: state, generation, MPIDR, interface, page PA, WFI PC,\n'
     ' *           (v2) CNTFRQ as the AP read it\n'),
    (' * No ARM1 before the deadline,',
     ' * v2: steps 1 and 3 also require the AP\'s recorded CNTFRQ to equal the boot\n'
     ' * CPU\'s own nonzero CNTFRQ.\n'
     ' * No ARM1 before the deadline,'),
    ('#define MWG_RECEIPT_OFFSET\t0xf20\n',
     '#define MWG_RECEIPT_OFFSET\t0xf20\n#define MWG_TIMER_OFFSET\t(MWG_RECEIPT_OFFSET + 24)\n'),
    ("\tMWG_BAD_BOOT_IFACE,\t/* boot CPU's own GIC interface is not as expected */\n",
     "\tMWG_BAD_BOOT_IFACE,\t/* boot CPU's own GIC interface is not as expected */\n"
     "\tMWG_BAD_TIMER,\t\t/* AP CNTFRQ differs from the boot CPU's, or that is 0 */\n"),
    ('\tvoid (*write_sgir)(void *ctx, u32 value);\t/* GICD_SGIR */\n',
     '\tvoid (*write_sgir)(void *ctx, u32 value);\t/* GICD_SGIR */\n'
     '\tu32 (*read_cntfrq)(void *ctx);\t\t\t/* boot CPU\'s own CNTFRQ */\n'),
    ('\t\t\t\t   const struct mwg_platform *p)\n',
     '\t\t\t\t   const struct mwg_platform *p,\n\t\t\t\t   u32 f0, u32 *seen)\n'),
    ('\tif (memcmp(c->page + MWG_CODE_OFFSET, r->code, r->code_len))\n'
     '\t\treturn MWG_CHANGED;\n\treturn MWG_OK;\n',
     '\tif (memcmp(c->page + MWG_CODE_OFFSET, r->code, r->code_len))\n'
     '\t\treturn MWG_CHANGED;\n'
     '\t*seen = mwg_word(c, MWG_TIMER_OFFSET);\t/* recorded even when it differs */\n'
     '\tif (*seen != f0)\n\t\treturn MWG_BAD_TIMER;\n\treturn MWG_OK;\n'),
    ('\t\t\t\tconst struct mwg_platform *p)\n',
     '\t\t\t\tconst struct mwg_platform *p, u32 f0, u32 *seen)\n'),
    ('\t\tres = mwg_inspect(c, n, want, r, p);\n', '\t\tres = mwg_inspect(c, n, want, r, p, f0, seen);\n'),
    ('\t\t       const struct mwg_platform *p, u8 result[MWG_CORES])\n',
     '\t\t       const struct mwg_platform *p, u8 result[MWG_CORES],\n\t\t       u32 seen[MWG_CORES])\n'),
    ('\tu32 mask = 0, start, target, n;\n', '\tu32 mask = 0, start, target, n, f0;\n'),
    ('\tresult[0] = MWG_OK;\n', '\tresult[0] = MWG_OK;\n\tfor (n = 0; n < MWG_CORES; ++n)\n\t\tseen[n] = 0;\n'),
    ('\tstart = p->now_ms(p->ctx);\n',
     '\t/* After both configuration checks; never compare an AP with a zero. */\n'
     '\tf0 = p->read_cntfrq(p->ctx);\n\tseen[0] = f0;\n\tif (!f0) {\n'
     '\t\tfor (n = 1; n < MWG_CORES; ++n)\n\t\t\tresult[n] = MWG_BAD_TIMER;\n\t\treturn 0;\n\t}\n'
     '\tstart = p->now_ms(p->ctx);\n'),
    ('result[n] = mwg_poll(c, n, MWG_ARM1, start, r, p);',
     'result[n] = mwg_poll(c, n, MWG_ARM1, start, r, p, f0, &seen[n]);'),
    ('result[n] = mwg_poll(c, n, MWG_RDY1, p->now_ms(p->ctx), r, p);',
     'result[n] = mwg_poll(c, n, MWG_RDY1, p->now_ms(p->ctx), r, p, f0, &seen[n]);'),
]

RES_MUTATIONS = [
    ('AP does not read CNTFRQ, stores 0',
     '    mrc p15, 0, r4, c14, c0, 0      @ CNTFRQ as this AP reads it; record only\n', '    mov r4, #0\n'),
    ('CNTFRQ stored after ARM1',
     '    mrc p15, 0, r4, c14, c0, 0      @ CNTFRQ as this AP reads it; record only\n'
     '    str r4, [r9, #24]\n    movw r4, #0x5241\n',
     '    movw r4, #0x5241\n'),
    ('cold receipt check still 24 bytes', '    cmp r4, #28\n', '    cmp r4, #24\n'),
    ('CNTFRQ stored at +0xf3c', '    str r4, [r9, #24]\n', '    str r4, [r9, #28]\n'),
    ('AP reads CNTKCTL instead of CNTFRQ', 'c14, c0, 0', 'c14, c1, 0'),
]
# The second mutation also needs the store re-added after ARM1; see res_mutant().
AFTER_ARM1 = ('    str r4, [r9]\n.Lwait:\n',
              '    str r4, [r9]\n    mrc p15, 0, r4, c14, c0, 0\n    str r4, [r9, #24]\n.Lwait:\n')

GATE_MUTATIONS = [
    ('gate does not compare CNTFRQ', '\tif (*seen != f0)\n', '\tif (0 && *seen != f0)\n'),
    ('gate compares CNTFRQ only at ARM1', '\tif (*seen != f0)\n', '\tif (*seen != f0 && want == MWG_ARM1)\n'),
    ('gate sends the SGI before comparing CNTFRQ', '\tif (*seen != f0)\n',
     '\tif (*seen != f0 && want == MWG_RDY1)\n'),
    ('boot CNTFRQ 0 not refused',
     '\tif (!f0) {\n\t\tfor (n = 1; n < MWG_CORES; ++n)\n\t\t\tresult[n] = MWG_BAD_TIMER;\n\t\treturn 0;\n\t}\n', ''),
    ('MWG_BAD_TIMER inserted before MWG_BAD_CONFIG (existing codes shift)',
     "\tMWG_BAD_TIMER,\t\t/* AP CNTFRQ differs from the boot CPU's, or that is 0 */\n", None),
]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sha_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def rel(path):
    return str(Path(path).relative_to(ROOT))


def edit(text, edits, what):
    for old, new in edits:
        if text.count(old) != 1:
            raise SystemExit(f'FAIL: {what} anchor not exactly once: {old!r}')
        text = text.replace(old, new)
    return text


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENV = dict(os.environ, LC_ALL='C', LD_LIBRARY_PATH=f'{SYSROOT}/lib/x86_64-linux-gnu:{SYSROOT}/lib')


def tool(name, *args):
    return subprocess.run([str(SYSROOT / 'bin' / ('arm-linux-gnueabihf-' + name)), *map(str, args)],
                          env=ENV, check=True, capture_output=True, text=True, timeout=60).stdout


# ---------------------------------------------------------------- resident --

def build_resident(work, tag, text):
    """Same commands as ../cpu-handoff/build.py resident()."""
    d = work / f'res-{tag}'
    d.mkdir()
    src = d / 'resident.S'
    src.write_text(text)
    for s, obj in [(LATE, 'late.o'), (src, 'resident.o')]:
        tool('as', '-mcpu=cortex-a15', '-o', d / obj, s)
    elf = d / 'resident.elf'
    tool('ld.bfd', '--fatal-warnings', '--no-undefined', '-T', HANDOFF / 'resident.ld', '-o', elf,
         d / 'resident.o', d / 'late.o')
    if 'There are no relocations' not in tool('readelf', '-rW', elf):
        raise ValueError('unresolved resident relocation')
    nm = tool('nm', '-n', '--defined-only', elf)
    sym = {n: int(a, 16) for a, _, n in (line.split() for line in nm.splitlines())}
    raw = d / 'resident.bin'
    tool('objcopy', '-O', 'binary', '-j', '.park', '-j', '.enter', '-j', '.late', elf, raw)
    data = raw.read_bytes()
    if not len(data) == sym['mocha_late_end'] - 0x800 <= 0x700:
        raise ValueError('unbounded resident copy')
    return dict(raw=data, sym=sym, elf=elf, nm=nm)


INSN = re.compile(r'^\s*([0-9a-f]+):\t(.+)$')


def park_listing(elf):
    """.park instructions with branch / ADR targets replaced by instruction indices."""
    rows = [(int(m[1], 16), m[2].rstrip()) for m in map(INSN.match, tool(
        'objdump', '-d', '--no-show-raw-insn', '-j', '.park', elf).splitlines()) if m]
    index = {a: i for i, (a, _) in enumerate(rows)}
    out = []
    for a, text in rows:
        b = re.match(r'^(b\w*)\t([0-9a-f]+) <[^>]+>$', text)
        adr = re.match(r'^add\t(\w+), pc, #(\d+)$', text)
        if b:
            text = f'{b[1]}\t->{index[int(b[2], 16)]}'
        elif adr:
            text = f'adr\t{adr[1]}, ->{index[a + 8 + int(adr[2])]}'
        elif 'pc' in text and text != 'sub\tr4, pc, #8':
            raise ValueError(f'unhandled pc-relative instruction: {text}')
        out.append(text)
    return out


def instruction_diff(v1, v2):
    a, b = park_listing(v1['elf']), park_listing(v2['elf'])
    k = a.index('str\tr4, [r9, #20]') + 1
    shift = lambda m: f'->{int(m[1]) + 2 if int(m[1]) >= k else int(m[1])}'  # noqa: E731
    want = [re.sub(r'->(\d+)', shift, t) for t in a]
    changed = [i for i, t in enumerate(want) if t == 'cmp\tr4, #24']
    if len(changed) != 1:
        raise ValueError('v1 cold-check compare not found once')
    want[changed[0]] = 'cmp\tr4, #28'
    want[k:k] = ['mrc\t15, 0, r4, cr14, cr0, {0}', 'str\tr4, [r9, #24]']
    if b != want:
        raise ValueError('v2 .park differs from v1 by more than the planned edits')
    park1, park2 = 4 * len(a), 4 * len(b)
    r1, r2 = v1['raw'], v2['raw']
    if not (len(r1) == len(r2) and r1[0x300:] == r2[0x300:] and not any(r1[park1:0x300])
            and not any(r2[park2:0x300])):
        raise ValueError('.enter/.late bytes or the zero gap differ')
    return dict(park_instructions=[len(a), len(b)], park_bytes=[park1, park2],
                inserted_at=['0x%x' % (0x800 + 4 * k), '0x%x' % (0x800 + 4 * k + 4)],
                inserted=want[k:k + 2], changed=dict(at='0x%x' % (0x800 + 4 * changed[0]),
                                                     v1='cmp r4, #24', v2='cmp r4, #28'),
                enter_late_bytes_identical=True,
                note='branch and ADR targets compared as instruction indices; every other '
                     '.park instruction is textually identical after the 8-byte shift')


def resident_suite(rt2, built, v1_cases):
    tests = rt2.check_resident(built['raw'], built['sym'])
    want = list(v1_cases)
    want.insert(want.index('stale_receipt_word5') + 1, 'stale_receipt_word6')
    if tests['cases'] != want or tests['entry_rejects_zero_stores'] != 28:
        raise ValueError(f"v2 resident case list {tests['total']}/{tests['entry_rejects_zero_stores']}")
    values = []
    for value in (0, CNTFRQ, 0xffffffff):
        a = rt2.AP(built['raw'], built['sym'], 1, 3, cntfrq=value)
        a.enter()                                       # arm(): 7 receipt stores, CNTFRQ before ARM1
        if a.word(a.page + TIMER_OFFSET) != value:
            raise ValueError(f'CNTFRQ {value:#x} not recorded at +0xf38')
        a.request(3, rt2.OS)
        if a.wake(7, (5 << 10) | 7) != 'arm' or a.word(a.page + TIMER_OFFSET) != value:
            raise ValueError(f'CNTFRQ {value:#x}: handoff changed')
        values.append(dict(cntfrq='0x%08x' % value, recorded_at='+0xf38', armed_ready_handoff='arm'))
    return tests, values


# -------------------------------------------------------------------- gate --

def gate_bench(wg):
    """v2 pieces on top of the pinned witness-gate bench."""
    old = ('u32 host_qualify(const struct mwg_core *cores, const struct mwg_resident *r,\n'
           '                 const struct mwg_platform *p, u8 *result)\n'
           '{\n    return mwg_qualify(cores, r, p, result);\n}\n')
    new = ('u32 host_qualify(const struct mwg_core *cores, const struct mwg_resident *r,\n'
           '                 const struct mwg_platform *p, u8 *result, u32 *seen)\n'
           '{\n    return mwg_qualify(cores, r, p, result, seen);\n}\n')
    host_api = edit(wg.HOST_API, [(old, new)], 'host API')

    class Platform2(ctypes.Structure):
        _fields_ = [('now_ms', wg.NOW), ('invalidate', wg.INV), ('barrier', wg.BAR),
                    ('read_itargetsr0', wg.RD), ('write_sgir', wg.WR), ('read_cntfrq', wg.RD),
                    ('ctx', ctypes.c_void_p)]

    def build(work, tag, gate, fill):
        shim = 'static uintptr_t origin;\n#define nomap_to_sysmem(p) (0x84000000u + (u32)((uintptr_t)(p)-origin))'
        source = '\n'.join([wg.hg.ENV, *wg.production(shim), gate, fill, host_api])
        lib = ctypes.CDLL(str(wg.hg.native(work, 'cntfrq-' + tag, source, flags=('-shared', '-fPIC'))))
        lib.host_fill.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32, ctypes.c_uint32,
                                  ctypes.c_uint32, ctypes.POINTER(wg.Core), ctypes.c_uint32]
        lib.host_fill.restype = ctypes.c_int
        lib.host_qualify.argtypes = [ctypes.POINTER(wg.Core), ctypes.POINTER(wg.Resident),
                                     ctypes.POINTER(Platform2), ctypes.POINTER(ctypes.c_uint8),
                                     ctypes.POINTER(ctypes.c_uint32)]
        lib.host_qualify.restype = ctypes.c_uint32
        lib.host_scope.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32]
        lib.host_scope.restype = ctypes.c_uint32
        lib.host_abi.restype = ctypes.c_uint32
        abi = lib.host_abi()
        if (abi & 0xff, abi >> 8 & 0xff, abi >> 16) != (ctypes.sizeof(wg.Core), ctypes.sizeof(wg.Resident),
                                                          ctypes.sizeof(Platform2)):
            raise ValueError('ctypes ABI')
        return lib

    class Bench2(wg.Bench):
        def __init__(self, lib, raw, sym, case):
            super().__init__(lib, raw, sym, case)
            self.f0 = case.get('f0', CNTFRQ)
            self.callbacks.append(wg.RD(self.guard(self.read_cntfrq, 0)))
            self.platform = Platform2(*self.callbacks, None)

        def read_cntfrq(self, _):
            self.events.append(('cntfrq',))
            return self.f0

        def run(self, names):
            for n, at in self.arm_at.items():
                if at == 0:
                    self.start(n)
            for hook in self.case.get('before', ()):
                hook(self)
            result = (ctypes.c_uint8 * 4)()
            seen = (ctypes.c_uint32 * 4)(*[0xa5a5a5a5] * 4)   # the gate must clear these itself
            mask = self.lib.host_qualify(self.cores, ctypes.byref(self.resident),
                                         ctypes.byref(self.platform), result, seen)
            if self.errors:
                raise ValueError(f"{self.case['name']}: {self.errors[0]}")
            return mask, [names[x] for x in result], list(seen)

    return build, Bench2


def new_cases(wg):
    BT, BB = 'BAD_TIMER', 'BAD_BOOT_IFACE'
    R = wg.R
    zero = {n: dict(cntfrq=0) for n in (1, 2, 3)}
    return [
        dict(name='CPU2 CNTFRQ differs from the boot CPU', mask=0xa, results=R('OK', BT, 'OK'),
             ap={2: dict(cntfrq=0x0124f800)}),
        dict(name='all APs read CNTFRQ 0', mask=0, results=R(BT, BT, BT), ap=zero),
        dict(name='boot CPU reads CNTFRQ 0 (APs also 0)', mask=0, results=R(BT, BT, BT), ap=zero, f0=0),
        dict(name='CPU3 CNTFRQ word changes after our SGI', mask=0x6, results=R('OK', 'OK', BT),
             after_sgi={3: wg.poke(3, TIMER_OFFSET, xor=1)}),
        dict(name='CPU1 WFI PC and CNTFRQ both changed (fields compared first)', mask=0xc,
             results=R('CHANGED', 'OK', 'OK'),
             before=[wg.poke(1, 0xf34, xor=0x1000), wg.poke(1, TIMER_OFFSET, xor=1)]),
        dict(name='boot interface wrong and boot CNTFRQ 0', mask=0, results=R(BB, BB, BB), itargets=0, f0=0),
        dict(name='APs read three different CNTFRQ values', mask=0, results=R(BT, BT, BT),
             ap={1: dict(cntfrq=0x111), 2: dict(cntfrq=0x222), 3: dict(cntfrq=0x333)},
             seen=[CNTFRQ, 0x111, 0x222, 0x333]),
    ]


def run_gate_cases(wg, Bench2, lib, raw, sym, names, cases):
    out = []
    for c in cases:
        label = c['name']
        bench = Bench2(lib, raw, sym, c)
        mask, results, seen = bench.run(names)
        sent = [(n, (1 << (16 + wg.IFACE[n])) | wg.SGI) for n in (1, 2, 3)
                if c['results'][n] in ('OK', 'NO_READY') or n in c.get('deliver', {})
                or n in c.get('after_sgi', {})]
        sgis = [v for e, *v in bench.events if e == 'sgir']
        if mask != c['mask'] or results != c['results'] or sgis != [[v] for _, v in sent]:
            raise ValueError(f'{label}: mask {mask:#x} results {results} SGIs {sgis}')
        if bench.events[0] != ('itargets',):
            raise ValueError(f'{label}: boot interface not read first')
        reads = [i for i, e in enumerate(bench.events) if e == ('cntfrq',)]
        f0_expected = not (results[1:] == ['BAD_BOOT_IFACE'] * 3 or 'resident' in c)
        first_inv = next((i for i, e in enumerate(bench.events) if e[0] == 'inv'), len(bench.events))
        if len(reads) != int(f0_expected) or (reads and reads[0] > first_inv):
            raise ValueError(f'{label}: boot CNTFRQ reads {reads}')
        sgi_to = {n for n in (1, 2, 3) for v in sgis if v[0] >> 16 & 0xff == 1 << wg.IFACE[n]}
        want = [bench.f0 if reads else 0]
        for n in (1, 2, 3):
            # a zero boot CNTFRQ refuses every AP before any page is scanned
            reached = n in sgi_to or (results[n] == 'BAD_TIMER' and bool(reads) and bench.f0 != 0)
            want.append(struct.unpack_from('<I', bench.bufs[n], TIMER_OFFSET)[0] if reached else 0)
        if seen != want or ('seen' in c and seen != c['seen']):
            raise ValueError(f'{label}: seen_cntfrq {[hex(v) for v in seen]}')
        for n in (1, 2, 3):
            if mask >> n & 1 and bench.aps[n].word(bench.aps[n].page + 0xf20) != wg.RDY1:
                raise ValueError(f'{label}: published CPU{n} is not RDY1')
        rows = wg.madt_rows(wg.split_tables(lib, bench.cores, mask)['APIC'])
        if rows != wg.expected_rows(bench.cores, mask):
            raise ValueError(f'{label}: MADT rows {rows}')
        out.append(dict(case=label, mask='0x%x' % mask, results=results[1:],
                        sgir=['0x%08x' % v for _, v in sent],
                        ap_end={f'CPU{n}': bench.term[n] for n in (1, 2, 3)},
                        madt_gicc=[dict(uid=u, gic_if=i, parked='0x%x' % p) for u, i, p, _, _ in rows],
                        seen_cntfrq=['0x%08x' % v for v in seen]))
    return out


def gate_suite(ctx, work, tag, gate, raw, sym):
    wg, build, Bench2, v1 = ctx['wg'], ctx['build'], ctx['Bench2'], ctx['v1_receipt']
    names = wg.enum_names(gate)
    if names != wg.enum_names(ctx['gate1']) + ['BAD_TIMER']:
        raise ValueError(f'result codes renumbered: {names}')
    lib = build(work, tag, gate, ctx['fill'])
    cases = run_gate_cases(wg, Bench2, lib, raw, sym, names, wg.CASES + new_cases(wg))
    old = [{k: c[k] for k in v1['cases'][0]} for c in cases[:len(wg.CASES)]]
    if old != v1['cases']:
        bad = next(a['case'] for a, b in zip(old, v1['cases']) if a != b)
        raise ValueError(f'original case differs from the v1 receipt: {bad}')
    acpi = json.loads(json.dumps(wg.acpi_checks(lib, work)))
    if acpi != v1['acpi']:
        raise ValueError('ACPI tables differ from the v1 receipt')
    return dict(result_codes=names, cases=cases)


def arm_checks(wg, work, gate, fill):
    """../cpu-witness-gate arm_checks() with the v2 entry signature."""
    tool_ = lambda name: str(SYSROOT / 'bin' / ('arm-linux-gnueabihf-' + name))  # noqa: E731
    flags = ['-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-march=armv7-a', '-marm',
             '-mfloat-abi=soft', '-ffreestanding', '-fno-strict-aliasing', '-g0', '-c']
    entry = ('u32 mwg_entry(const struct mwg_core *c, const struct mwg_resident *r,\n'
             '              const struct mwg_platform *p, u8 *res, u32 *seen)\n'
             '{ return mwg_qualify(c, r, p, res, seen); }\n')
    units = {
        'gate': wg.ARM_ENV + gate + entry,
        'fill': '\n'.join([wg.ARM_ENV, *wg.production('#define nomap_to_sysmem(p) ((u32)(uintptr_t)(p))'),
                           gate, fill, entry,
                           'void fill_entry(struct winacpi_tables *t, const struct winacpi_resources *r,\n'
                           '                const struct mwg_core *c, u32 m) { winacpi_fill_witnessed(t, r, c, m); }\n'
                           'void legacy_entry(struct winacpi_tables *t, const struct winacpi_resources *r)\n'
                           '{ winacpi_fill(t, r, 0x80800000); }\n'
                           'u8 scope_entry(u8 *o, u32 m) { return (u8)winacpi_cpu_scope(o, m); }\n']),
    }
    out = dict(compiler=subprocess.run([tool_('gcc'), '--version'], env=ENV, capture_output=True, text=True,
                                       check=True).stdout.splitlines()[0], flags=flags[:-1])
    for name, text in units.items():
        src, obj = work / f'arm-{name}.c', work / f'arm-{name}.o'
        src.write_text(text)
        subprocess.run([tool_('gcc'), *flags, src, '-o', obj], env=ENV, check=True, timeout=60)
        out[name] = dict(undefined=sorted(subprocess.run([tool_('nm'), '-u', obj], env=ENV, capture_output=True,
                                                         text=True, check=True).stdout.split()[1::2]))
    if out['gate']['undefined'] != ['memcmp'] or not set(out['fill']['undefined']) <= {'memcmp', 'memcpy', 'memset'}:
        raise ValueError('ARM object imports')
    dis = tool('objdump', '-d', work / 'arm-gate.o')
    ops = sorted({line.split('\t')[2].split()[0] for line in dis.splitlines()
                  if re.match(r'^\s+[0-9a-f]+:\t', line) and len(line.split('\t')) > 2})
    banned = {'smc', 'hvc', 'svc', 'mcr', 'mrc', 'mcrr', 'mrrc', 'msr', 'mrs', 'cpsid', 'cpsie',
              'wfi', 'wfe', 'sev', 'dsb', 'dmb', 'isb'}
    if banned & set(ops):
        raise ValueError(f'gate uses {sorted(banned & set(ops))}')
    text_bin = work / 'arm-gate.text'                   # same constant scan as ../cpu-witness-gate
    tool('objcopy', '-O', 'binary', '-j', '.text', work / 'arm-gate.o', text_bin)
    high = []
    for w in struct.unpack(f'<{text_bin.stat().st_size // 4}I', text_bin.read_bytes()):
        if 0x40000000 <= w < 0x80000000:
            high.append(w)
        if w & 0x0ff00000 == 0x03400000 and 0x4000 <= ((w >> 4) & 0xf000 | w & 0xfff) < 0x8000:
            high.append(w)
        if (w & 0x0e000000 == 0x02000000 and w >> 28 != 0xf
                and not (w >> 23 & 3 == 2 and not w >> 20 & 1)):
            imm, rot = w & 0xff, (w >> 8 & 0xf) * 2
            if 0x40000000 <= ((imm >> rot) | (imm << (32 - rot))) & 0xffffffff < 0x80000000:
                high.append(w)
    if high:
        raise ValueError('gate object builds an address in 0x40000000-0x7fffffff: %s' % [hex(w) for w in high])
    out['gate'].update(text_bytes=text_bin.stat().st_size, instructions=ops,
                       no_cp15_or_barrier_instructions=True, no_mmio_range_constants=True)
    return out


# --------------------------------------------------------------- mutations --

def res_mutant(text, label, old, new):
    text = edit(text, [(old, new)], label)
    if label == 'CNTFRQ stored after ARM1':
        text = edit(text, [AFTER_ARM1], label)
    return text


def mutations(ctx, work, res2_text, gate2):
    out = []
    for i, (label, old, new) in enumerate(RES_MUTATIONS):
        text = res_mutant(res2_text, label, old, new)
        try:
            built = build_resident(work, f'mut{i}', text)
            resident_suite(ctx['rt2'], built, ctx['v1_cases'])
            gate_suite(ctx, work, f'rmut{i}', gate2, built['raw'], built['sym'])
        except (ValueError, SystemExit, subprocess.CalledProcessError) as exc:
            out.append(dict(mutation=label, where='resident', rejected_by=str(exc).splitlines()[0]))
            continue
        raise SystemExit(f'FAIL: mutation survived: {label}')
    for i, (label, old, new) in enumerate(GATE_MUTATIONS):
        if new is None:     # move the enum line in front of MWG_BAD_CONFIG
            text = edit(gate2, [(old, '')], label)
            text = edit(text, [('\tMWG_BAD_CONFIG,', old + '\tMWG_BAD_CONFIG,')], label)
        else:
            text = edit(gate2, [(old, new)], label)
        try:
            gate_suite(ctx, work, f'gmut{i}', text, ctx['raw2'], ctx['sym2'])
        except (ValueError, SystemExit) as exc:
            out.append(dict(mutation=label, where='gate', rejected_by=str(exc).splitlines()[0]))
            continue
        raise SystemExit(f'FAIL: mutation survived: {label}')
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--verify', action='store_true')
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    for path, digest in PINS.items():
        if sha(path) != digest:
            raise SystemExit(f'FAIL: pinned input changed: {rel(path)}')
    wg = load('mocha_witness_gate_check', GATEDIR / 'check.py')     # pinned; puts cpu-handoff on sys.path
    rt1 = wg.rt
    res1_text = (HANDOFF / 'resident.S').read_text()
    res2_text = edit(res1_text, RES_EDITS, 'resident')
    gate1 = (GATEDIR / 'witness-gate.c').read_text()
    gate2 = edit(gate1, GATE_EDITS, 'gate')
    fixture2 = edit((HANDOFF / 'resident_tests.py').read_text(), FIXTURE_EDITS, 'fixture')
    v1_receipt = json.loads((GATEDIR / 'receipt.json').read_text())
    with tempfile.TemporaryDirectory(prefix='mocha-ap-cntfrq-', dir='/var/tmp') as tmp:
        work = Path(tmp)
        (work / 'resident_tests_v2.py').write_text(fixture2)
        rt2 = load('resident_tests_v2', work / 'resident_tests_v2.py')
        wg.rt = rt2                                     # the bench now arms v2 AP fixtures

        v1 = build_resident(work, 'v1', res1_text)
        if hashlib.sha256(v1['raw']).hexdigest() != PINS[FROZEN / 'resident.bin'] or \
                v1['nm'] != (FROZEN / 'resident.nm').read_text():
            raise SystemExit('FAIL: v1 rebuild differs from the pinned resident')
        v1_tests = rt1.check_resident(v1['raw'], v1['sym'])
        v2 = build_resident(work, 'v2', res2_text)
        diff = instruction_diff(v1, v2)
        v2_tests, values = resident_suite(rt2, v2, v1_tests['cases'])

        build, Bench2 = gate_bench(wg)
        ctx = dict(wg=wg, rt2=rt2, build=build, Bench2=Bench2, v1_receipt=v1_receipt, gate1=gate1,
                   fill=(GATEDIR / 'witness-fill.c').read_text(), v1_cases=v1_tests['cases'],
                   raw2=v2['raw'], sym2=v2['sym'])
        gate = gate_suite(ctx, work, 'v2', gate2, v2['raw'], v2['sym'])
        receipt = dict(
            schema='mocha-cpu-ap-cntfrq/1',
            status='Host-only. Not linked into any board build; nothing packed; no device, VM or Windows. '
                   'Existing modules and receipts unchanged; the registration call and power-up steps '
                   'are not part of this code.',
            pinned_inputs={rel(k): v for k, v in PINS.items()},
            staged_sources=dict(resident_v2=sha_text(res2_text), witness_gate_v2=sha_text(gate2),
                                resident_tests_v2=sha_text(fixture2)),
            edits=dict(resident=[list(e) for e in RES_EDITS], gate=[list(e) for e in GATE_EDITS],
                       fixture=[list(e) for e in FIXTURE_EDITS]),
            resident=dict(
                v1_rebuild=dict(sha256=PINS[FROZEN / 'resident.bin'], identical_to_pinned=True),
                v2=dict(sha256=hashlib.sha256(v2['raw']).hexdigest(), bytes=len(v2['raw']),
                        entry_offset='0x%x' % v2['sym']['resident_enter'],
                        wait_offset=['0x%x' % v1['sym']['resident_wait'], '0x%x' % v2['sym']['resident_wait']],
                        nm_sha256=sha_text(v2['nm']), cntfrq_word='+0x%x' % TIMER_OFFSET),
                instruction_diff=diff,
                tests=dict(v1=dict(total=v1_tests['total'], entry_rejects_zero_stores=v1_tests['entry_rejects_zero_stores']),
                           v2=dict(total=v2_tests['total'], entry_rejects_zero_stores=v2_tests['entry_rejects_zero_stores'],
                                   cases=v2_tests['cases'])),
                cntfrq_values=values,
                fixture_cntfrq='0x%08x (synthetic)' % CNTFRQ),
            gate=dict(result_codes=gate['result_codes'], original_cases=len(wg.CASES),
                      original_cases_identical_to_v1_receipt=True, acpi_identical_to_v1_receipt=True,
                      new_cases=len(gate['cases']) - len(wg.CASES), cases=gate['cases']),
            mutations=mutations(ctx, work, res2_text, gate2),
            arm=arm_checks(wg, work, gate2, ctx['fill']),
            limits=[
                'Instruction model only: the AP runs in Unicorn with injected CP15 reads; all CNTFRQ '
                'values are synthetic and say nothing about the board.',
                'Gate v2 and resident v2 are not integrated: ../cpu-ap-launch, ../cpu-ap-board and later '
                'modules still use the v1 resident and the v1 mwg_qualify().',
                'This does not change the 2026-12-13 board result (P3); CPU1-3 still do not start on the board.',
                'Whether Windows reads or checks CNTFRQ on a secondary CPU is unknown.',
                'CPU0 CNTFRQ has never been recorded on the board.',
            ])
    text = json.dumps(receipt, indent=2, ensure_ascii=False) + '\n'
    if args.verify:
        if not RECEIPT.is_file() or RECEIPT.read_text() != text:
            raise SystemExit('FAIL: receipt.json differs')
        print('OK: resident v2 %s (%d tests), %d gate cases, %d mutations rejected' % (
            receipt['resident']['v2']['sha256'][:16], v2_tests['total'], len(gate['cases']),
            len(receipt['mutations'])))
    elif args.write:
        if RECEIPT.exists():
            raise SystemExit('FAIL: receipt.json exists')
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
