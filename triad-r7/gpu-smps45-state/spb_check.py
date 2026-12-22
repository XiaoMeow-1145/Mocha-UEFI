#!/usr/bin/python3
"""Build and exercise the private ARMNT SPB reader offline. No OS or SPB device."""
import hashlib
import json
from pathlib import Path
import runpy
import shlex
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
HELPERS = HERE.parent / 'gpu-start-resources'
kit = SimpleNamespace(**runpy.run_path(str(HELPERS / 'check.py')))
rt = SimpleNamespace(**runpy.run_path(str(HELPERS / 'replay.py')))
FRAMEWORK = kit.ROOT / 'touch/vhf/.build/kmdf-1.21'
READ, OBSERVE = 'MochaSmps45ReadByte', 'MochaSmps45Observe'
TABLE_PTR, GLOBAL_PTR, ABI = 'WdfFunctions_01021', 'WdfDriverGlobals', 'MochaSpbTestAbi'
TARGET, GLOBAL, TABLE = 0x719a1000, 0x67100000, rt.IFR
SEND, RESERVE, RELEASE = rt.CB, rt.CB + 4, rt.CB + 8
REGS = (0x44, 0x28, 0x2b)
SEQUENCE = (*REGS, *reversed(REGS))
IOCTL, TIMEOUT_100NS = 0x41808, -1000000
ABI_WORDS = (186, 448, IOCTL, 2, 1, 1, 32, 20, 52, 12, 1, 16, 1)
SENTINEL = bytes([0xa5]) * rt.PAGE
NEED = kit.need


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def object_contract(path):
    b = path.read_bytes()
    machine, sections, stamp, symbols, count = struct.unpack_from('<HHIII', b)
    NEED((machine, stamp) == (0x1c4, 0), 'not timestamp-zero ARMNT COFF')
    for i in range(sections):
        off = 20 + 40*i
        size, = struct.unpack_from('<I', b, off + 16)
        flags, = struct.unpack_from('<I', b, off + 36)
        NEED(not (size and flags & 0x80000000), 'transport has persistent writable storage')
    strings = b[symbols + 18*count:]; i = 0; imports = []; exports = []
    while i < count:
        name, _, section, _, storage, skip = struct.unpack_from('<8sIhHBB', b, symbols + 18*i)
        if storage == 2:
            if not any(name[:4]):
                name = strings[int.from_bytes(name[4:], 'little'):].split(b'\0', 1)[0]
            (imports if section == 0 else exports).append(name.rstrip(b'\0').decode())
        i += 1 + skip
    NEED(sorted(imports) == sorted([GLOBAL_PTR, TABLE_PTR]) and exports == [READ],
         'unexpected external symbols: ' + repr((imports, exports)))
    return sorted(imports)


def build(w):
    # The graphics compile_unit helper requires dispmprt.h; this slice needs
    # ntddk.h, spb.h and KMDF 1.21 only. Use its local toolchain and kit paths.
    inc = [kit.KIT / 'Include' / kit.VER / sub for sub in ('km', 'shared', 'km/crt')]
    inc += [kit.KIT / 'VC/14.15.26726/include', FRAMEWORK / 'Include/wdf/kmdf/1.21']
    roots = [dict(type='directory', name=str(d), contents=[{'type': 'file', 'name': f.name,
             'external-contents': str(f)} for f in sorted(d.iterdir()) if f.is_file()]) for d in inc]
    (w/'vfs.json').write_text(json.dumps({'version': 0, 'case-sensitive': False, 'roots': roots}))
    flags = ['--target=thumbv7-pc-windows-msvc', '-mcpu=cortex-a15', '-mfpu=none',
             '-mno-unaligned-access', '-mno-incremental-linker-compatible', '-fms-extensions',
             '-fms-compatibility-version=19.15', '-D_ARM_=1', '-D_KERNEL_MODE=1',
             '-D_WIN32_WINNT=0x0a00', '-DNTDDI_VERSION=0x0a000003',
             '-DKMDF_VERSION_MAJOR=1', '-DKMDF_VERSION_MINOR=21', '-std=c11', '-O2',
             '-Wall', '-Wextra', '-Werror', '-ivfsoverlay', 'vfs.json',
             *[s for d in inc for s in ('-isystem', str(d))]]
    for name in ('spb_read', 'spb_fixture', 'state'):
        subprocess.run([kit.CC, *flags, '-MD', '-MF', name+'.d', '-c', HERE/(name+'.c'),
                        '-o', name+'.obj'], cwd=w, check=True)
    obj = w/'spb_read.obj'; symbols = object_contract(obj)
    subprocess.run([kit.CC, *flags, '-c', HERE/'spb_read.c', '-o', 'repeat.obj'], cwd=w, check=True)
    NEED(obj.read_bytes() == (w/'repeat.obj').read_bytes(), 'nonreproducible transport object')
    # Verify every transitive input to the real transport (not the fixture)
    # against the two installed, local EWDK extraction manifests.
    manifests = {kit.KIT: json.loads((kit.KIT/'manifest.json').read_bytes())['files'],
                 FRAMEWORK: json.loads((FRAMEWORK/'manifest.json').read_bytes())}
    deps = (w/'spb_read.d').read_text().partition(':')[2].replace('\\\n', ' ')
    paths = set(map(Path, shlex.split(deps)))
    local = {HERE/'spb_read.c', HERE/'spb_read.h'}; NEED(local <= paths, 'missing transport input')
    used = {}
    for path in sorted(paths - local):
        base, = [p for p in manifests if path.is_relative_to(p)]
        key = path.relative_to(base).as_posix(); h = sha(path)
        NEED(h == manifests[base][key]['sha256'], 'header differs from offline manifest: '+key)
        used[path.name.lower()] = h
    critical = ('ntddk.h', 'spb.h', 'wdf.h', 'wdffuncenum.h', 'wdfmemory.h', 'wdfrequest.h', 'wdfiotarget.h')
    hdr = {k:used[k] for k in critical}
    subprocess.run([kit.LD, '/dll', '/noentry', '/nodefaultlib', '/machine:arm', '/subsystem:console',
                    '/timestamp:0', '/out:replay.dll', 'spb_read.obj', 'spb_fixture.obj', 'state.obj',
                    '/export:'+READ, '/export:'+OBSERVE, *('/export:'+s+',DATA' for s in
                                                          (TABLE_PTR, GLOBAL_PTR, ABI))], cwd=w, check=True)
    return {'wdk':kit.VER, 'kmdf':'1.21', 'ntddi':'0x0a000003', 'target':flags[0].split('=')[1],
            'coff_machine':'0x01c4', 'object_bytes':obj.stat().st_size, 'object_sha256':sha(obj),
            'reproducible_object':True, 'undefined_symbols':symbols, 'writable_object_bytes':0,
            'headers_manifest_checked':len(paths-local), 'critical_headers_sha256':hdr}


class Replay(rt.Thumb):
    """Use the repo's guarded Thumb.call ABI harness; supply only one WDF slot."""

    def __init__(self, path):
        pe = rt.pefile.PE(str(path)); h = pe.OPTIONAL_HEADER; base = h.ImageBase
        NEED((pe.FILE_HEADER.Machine, h.Magic, h.AddressOfEntryPoint) == (0x1c4, 0x10b, 0) and
             all(not h.DATA_DIRECTORY[i].Size for i in (1, 4, 9, 13)), 'unexpected replay PE')
        self.sym = {s.name.decode():base+s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if not s.forwarder}
        NEED(set(self.sym) == {READ, OBSERVE, TABLE_PTR, GLOBAL_PTR, ABI} and
             all(self.sym[s] & 1 for s in (READ, OBSERVE)), 'unexpected Thumb exports')
        uc = rt.uc
        self.u = u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_LITTLE_ENDIAN)
        u.mem_map(base, h.SizeOfImage, uc.UC_PROT_READ); u.mem_write(base, pe.get_memory_mapped_image())
        for s in pe.sections:
            if s.Characteristics & 0x20000000:
                NEED(not s.Characteristics & 0x80000000, 'writable executable section')
                n = (max(s.Misc_VirtualSize, s.SizeOfRawData) + rt.PAGE-1) & -rt.PAGE
                u.mem_protect(base+s.VirtualAddress, n, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        pe.close()
        abi = self.words(self.sym[ABI], len(ABI_WORDS))
        NEED(abi == ABI_WORDS, 'unexpected ARM32 SPB/WDF ABI: '+repr(abi))
        for p in (rt.DATA, TABLE): u.mem_map(p, rt.PAGE, uc.UC_PROT_READ)
        for p in (rt.OUT, rt.STACK): u.mem_map(p, rt.PAGE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        for p in (rt.STOP, SEND): u.mem_map(p, rt.PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for p in (SEND, RESERVE, RELEASE): u.mem_write(p, b'\x70\x47')  # bx lr
        u.mem_write(TABLE+4*abi[0], rt.P32(SEND|1))  # all other entries stay zero
        u.mem_write(self.sym[TABLE_PTR], rt.P32(TABLE)); u.mem_write(self.sym[GLOBAL_PTR], rt.P32(GLOBAL))
        self.ops = rt.DATA + rt.PAGE - 12
        u.mem_write(self.ops, rt.P32(RESERVE|1, self.sym[READ], RELEASE|1))
        u.hook_add(uc.UC_HOOK_CODE, self.dispatch, begin=SEND, end=RELEASE)
        entry = self.sym[READ] & ~1
        u.hook_add(uc.UC_HOOK_CODE, self.at_entry, begin=entry, end=entry)
        self.sends = 0; self.lease = None

    def words(self, address, count):
        return struct.unpack('<'+'I'*count, self.u.mem_read(address, count*4))

    def at_entry(self, u, addr, size, data):
        self.caller_sp = u.reg_read(rt.ar.UC_ARM_REG_SP)
        self.caller_out = u.reg_read(rt.ARG[2])

    def dispatch(self, u, addr, size, data):
        a, b, req, code = [u.reg_read(r) for r in rt.ARG]
        if addr == RESERVE:
            NEED(self.composed and a == self.target and self.lease is None, 'bad reservation')
            u.mem_write(b, rt.P32(0x7000d000, 0x58, 7, 1)); self.lease = a
            self.trace.append('reserve'); result = 1
        elif addr == RELEASE:
            NEED(self.composed and a == self.target == self.lease, 'bad release')
            self.lease = None; self.trace.append('release'); result = 0
        else:
            NEED((a, b, req, code) == (GLOBAL, self.target, 0, IOCTL), 'wrong KMDF call arguments')
            NEED(not self.composed or self.lease == b, 'read outside reservation')
            NEED(self.pending, 'unexpected dispatch or retry')
            reg, value, result, count = self.pending.pop(0)
            sp = u.reg_read(rt.ar.UC_ARM_REG_SP)
            NEED(sp % 8 == 0, 'unaligned callback stack')
            desc, outdesc, options, countp = self.words(sp, 4)
            kind, seq, extent = self.words(desc, 3)
            NEED((outdesc, kind, extent) == (0, 1, 52), 'not input-only WDF buffer over both entries')
            NEED(struct.unpack('<IIq', u.mem_read(options, 16)) == (16, 1, TIMEOUT_100NS), 'timeout options')
            header, reserved, n, d0, delay0, fmt0, tx, n0, d1, delay1, fmt1, rx, n1 = self.words(seq, 13)
            NEED((header, reserved, n, d0, delay0, fmt0, n0, d1, delay1, fmt1, n1) ==
                 (32, 0, 2, 2, 0, 1, 1, 1, 0, 1, 1), 'not a pointer-only write plus single-byte read')
            spans = sorted([(sp, 16), (desc, 12), (options, 16), (countp, 4), (seq, 52), (tx, 1), (rx, 1)])
            NEED(rt.STACK <= sp and spans[0][0] == sp and spans[-1][0]+spans[-1][1] <= self.caller_sp and
                 all(p+n <= q for (p,n), (q,_) in zip(spans, spans[1:])) and rx != self.caller_out,
                 'aliased/non-private transfer storage')
            NEED(u.mem_read(tx, 1)[0] == reg and self.words(countp, 1) == (0,), 'pointer byte or stale count')
            # A controller can dirty its receive buffer even when the operation fails.
            u.mem_write(rx, bytes([value]))
            if count is not None: u.mem_write(countp, rt.P32(count))
            self.trace.append(reg); self.sends += 1
        for r in rt.ARG[1:]: u.reg_write(r, 0xd15ea5ed)
        u.reg_write(rt.ARG[0], result)

    def exercise(self, name, args, target, items, status, expected, events):
        self.target = target; self.composed = name == OBSERVE; self.pending = list(items)
        NEED(self.lease is None, 'lease left over from previous call')
        self.u.mem_write(rt.OUT, SENTINEL)
        # A denied call may not transiently publish a receive byte, either.
        self.u.mem_protect(rt.OUT, rt.PAGE, rt.uc.UC_PROT_READ | (rt.uc.UC_PROT_WRITE if expected is not None else 0))
        result = self.call(name, args)
        want = SENTINEL if expected is None else SENTINEL[:-len(expected)] + expected
        NEED(result == status and bytes(self.u.mem_read(rt.OUT, rt.PAGE)) == want,
             f'{name} result/output mismatch: {args} -> {result}, wanted {status}')
        NEED(not self.pending and self.lease is None and self.trace == events,
             f'{name} dispatch or release mismatch: {self.trace}, wanted {events}')


def replay(path):
    m = Replay(path); dest = rt.OUT + rt.PAGE - 1; direct = 0
    def case(reg, status=0, count=2, value=0x87, target=None, out=dest):
        nonlocal direct
        if target is None: target = TARGET + (direct & 1)*0x1000
        dispatch = bool(target and out and reg in REGS)
        success = dispatch and status == 0 and count == 2
        m.exercise(READ, [target, reg, out], target, [(reg, value, status, count)] if dispatch else [],
                   int(success), bytes([value]) if success else None, [reg] if dispatch else [])
        direct += 1

    for reg in range(256): case(reg)
    aliases = sorted({reg | (1 << bit) for reg in REGS for bit in range(8, 32)} | {0xffffffff})
    for reg in aliases: case(reg)
    for reg in REGS:
        case(reg, target=0); case(reg, out=0); case(reg, target=0, out=0)
        for value in range(256): case(reg, value=value)
    statuses = (0, 0x102, 0x103, 0x40000000, 0x80000005, 0xc0000001, 0xc00000b5, 0xc0000120)
    counts = (None, 0, 1, 2, 3, 4, 0xffffffff)
    for reg in REGS:
        for status in statuses:
            for count in counts: case(reg, status, count)
    dsends = m.sends
    full = list(zip(SEQUENCE, (0, 0x71, 0x1a, 0x1a, 0x71, 0), [0]*6, [2]*6))
    def sample(rows, rc, fields, tgt):
        m.exercise(OBSERVE, [m.ops, tgt, rt.OUT+rt.PAGE-28], tgt, rows, rc, rt.P32(*fields),
                   ['reserve', *(x[0] for x in rows), 'release'])
    # Selector 26: 490000 + (26 - 5) * 10000 = 700000 uV.
    sample(full, 0, [1, 3, 0, 1, 26, 0, 700000], TARGET)
    changed = full.copy(); changed[3] = (0x2b, 0x1b, 0, 2)
    sample(changed, 6, [0]*7, TARGET+0x1000)
    for i in range(6):
        sample([*full[:i], (SEQUENCE[i], 0xff, 0xc00000b5, 2)], 4, [0]*7, TARGET+0x1000*i)
    return {'unicorn':rt.uc.__version__, 'direct_calls':direct, 'direct_dispatches':dsends,
            'register_bytes_checked':256, 'wide_registers_refused':len(aliases),
            'null_argument_cases':len(REGS)*3, 'payload_values_per_register':256,
            'status_count_cases':len(REGS)*len(statuses)*len(counts), 'statuses':[hex(s) for s in statuses],
            'counts':list(counts), 'composed_cases':8, 'composed_dispatches':m.sends-dsends,
            'composed_samples':['stable', 'changed', 'timeout at each of six reads'],
            'composed_releases':8, 'retained_targets':0, 'composed_order':list(SEQUENCE)}


def measure(workdir: Path) -> dict:
    """Run in a disposable subdirectory of an existing scratch directory."""
    with TemporaryDirectory(prefix='spb-', dir=workdir) as tmp:
        w = Path(tmp).resolve(); evidence = build(w); results = replay(w/'replay.dll')
    return {'schema':'mocha.smps45.spb.v1', 'build':evidence,
            'transport':{'api':READ, 'registers':list(REGS), 'ioctl':hex(IOCTL), 'wdftable_slot':ABI_WORDS[0],
                         'transfers':['ToDevice(1): register pointer', 'FromDevice(1): value'],
                         'relative_timeout_ms':100, 'success_status':0, 'required_total_bytes':2},
            'replay':results, 'scope':{'binding':'caller-owned, already-open, serialized WDFIOTARGET in D0 at PASSIVE_LEVEL',
                                      'connection_management':False, 'hardware_access':False, 'os_or_vm':False,
                                      'driver_package':False, 'installed':False}}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-smps45-') as scratch:
        print(json.dumps(measure(Path(scratch)), indent=2))
