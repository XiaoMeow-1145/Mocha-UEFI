#!/usr/bin/python3
"""Compile a real SpbCx sequence inspector and replay it on ARMNT, without an OS."""
from collections import Counter
import json
from pathlib import Path
import runpy
import shlex
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import NamedTuple

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
r56 = SimpleNamespace(**runpy.run_path(str(HERE.parent / 'gpu-pmic-connection/open_check.py')))
r54, kit, rt, need = r56.spb, r56.kit, r56.rt, r56.need
API, ABI = 'MochaI2c5InspectSequence', 'MochaI2c5ViewTestAbi'
TABLE, GLOBAL_PTR = 'SpbFunctions', 'SpbDriverGlobals'
CX = kit.KIT / 'Include' / kit.VER / 'km/spb/1.0'
PINS = {'spbcx.h': '21551b4d490c8bee31baef12a751d193cf010511fb89c4bb2c1cbe27fc560d72',
        'spbfuncenum.h': 'b18845b7bf423de012c5ff1246281879ec54ef00b926758d3096375a04e2e217',
        'spb.h': 'ebd39ca047985a4fac04fd6110fb3008528c4e31e8951042d299a63745a113ee',
        'wdf.h': '0f7fcacfacfaf47d7bc043a110b34bfa580e0478c3c863b5695a38eebe4a260a'}
SLOTS = {'target': 7, 'parameters': 9, 'transfer': 10}
# Table, enum values, then sizes and field offsets of the three ARM32 structs.
ABI_WORDS = (13, *SLOTS.values(), 3, 2, 1, 24, 4, 8, 12, 16, 20, 16, 4, 8, 12, 8, 0, 4)


def check_object(path):
    data = path.read_bytes()
    machine, nsec, stamp, sym, count = struct.unpack_from('<HHIII', data)
    need((machine, stamp) == (0x1c4, 0), 'not a timestamp-zero ARMNT COFF object')
    for i in range(nsec):
        n, = struct.unpack_from('<I', data, 20+40*i+16)
        flags, = struct.unpack_from('<I', data, 20+40*i+36)
        need(not (n and flags & 0x80000000), 'reader has persistent writable storage')
    strings = data[sym+18*count:]
    undef, defined = [], []
    i = 0
    while i < count:
        name, _, section, _, storage, aux = struct.unpack_from('<8sIhHBB', data, sym+18*i)
        if storage == 2:
            if name[:4] == bytes(4):
                name = strings[int.from_bytes(name[4:], 'little'):].split(b'\0', 1)[0]
            (undef if section == 0 else defined).append(name.rstrip(b'\0').decode())
        i += aux + 1
    need(sorted(undef) == sorted((TABLE, GLOBAL_PTR)) and defined == [API],
         'unexpected reader COFF symbols: ' + repr((undef, defined)))
    return sorted(undef)


def build(w: Path) -> dict:
    # R54 supplies the ARM32 toolchain contract and case-insensitive kit VFS.
    # Add the versioned SpbCx include root; use no system kit or import libs.
    prior = r54.build(w)
    inc = [r['name'] for r in json.loads((w/'vfs.json').read_bytes())['roots']] + [str(CX)]
    flags = ['--target='+prior['target'], '-mcpu=cortex-a15', '-mfpu=none', '-mno-unaligned-access',
             '-mno-incremental-linker-compatible', '-fms-extensions', '-fms-compatibility-version=19.15',
             '-D_ARM_=1', '-D_KERNEL_MODE=1', '-D_WIN32_WINNT=0x0a00', '-DNTDDI_VERSION='+prior['ntddi'],
             '-DKMDF_VERSION_MAJOR=1', '-DKMDF_VERSION_MINOR=21', '-std=c11', '-O2', '-Wall', '-Wextra',
             '-Werror', '-ivfsoverlay', 'vfs.json', *[a for d in inc for a in ('-isystem', d)]]
    for unit in ('spb_view', 'spb_view_fixture'):
        subprocess.run([kit.CC, *flags, '-MD', '-MF', unit+'.d', '-c', HERE/(unit+'.c'), '-o', unit+'.obj'],
                       cwd=w, check=True)
    obj = w/'spb_view.obj'
    names = check_object(obj)
    subprocess.run([kit.CC, *flags, '-c', HERE/'spb_view.c', '-o', 'view-repeat.obj'], cwd=w, check=True)
    need(obj.read_bytes() == (w/'view-repeat.obj').read_bytes(), 'nonreproducible reader object')

    deps = (w/'spb_view.d').read_text().partition(':')[2].replace('\\\n', ' ')
    paths = {Path(p).resolve() for p in shlex.split(deps)}
    local = {HERE/'spb_view.c', HERE/'spb_view.h'}
    need(local <= paths and {CX/'spbcx.h', CX/'spbfuncenum.h'} <= paths, 'missing real SpbCx reader inputs')
    manifests = {kit.KIT: json.loads((kit.KIT/'manifest.json').read_bytes())['files'],
                 r54.FRAMEWORK: json.loads((r54.FRAMEWORK/'manifest.json').read_bytes())}
    headers = {}
    for path in sorted(paths-local):
        root, = [d for d in manifests if path.is_relative_to(d)]
        key = path.relative_to(root).as_posix()
        h = r54.sha(path)
        need(h == manifests[root][key]['sha256'], 'offline kit manifest mismatch: '+key)
        headers[path.name.lower()] = h
    need(all(headers.get(n) == h for n, h in PINS.items()), 'unrecognized SPB/KMDF headers')
    subprocess.run([kit.LD, '/dll', '/noentry', '/nodefaultlib', '/machine:arm', '/subsystem:console',
                    '/timestamp:0', '/out:view_replay.dll', 'spb_view.obj', 'spb_view_fixture.obj',
                    '/export:'+API, *('/export:'+s+',DATA' for s in (TABLE, GLOBAL_PTR, ABI))], cwd=w, check=True)
    return {'target': prior['target'], 'wdk': prior['wdk'], 'kmdf': prior['kmdf'], 'spbcx': '1.0',
            'ntddi': prior['ntddi'], 'coff_machine': '0x01c4', 'reproducible_object': True,
            'object_bytes': obj.stat().st_size, 'object_sha256': r54.sha(obj), 'undefined_symbols': names,
            'writable_object_bytes': 0, 'headers_manifest_checked': len(paths-local),
            'critical_headers_sha256': {n: headers[n] for n in (*PINS, 'ntddk.h', 'wdm.h')}}


class Transfer(NamedTuple):
    direction: int
    length: int
    delay: int
    mdl: int


# The request, target, globals, and both MDLs are intentionally unmapped.
REQUEST, TARGET, GLOBAL = 0x71401000, 0x71802000, 0x71903000
TX = Transfer(2, 1, 0, 0xe0102000)
RX = Transfer(1, 1, 0, 0xe2304000)
DEST = rt.OUT + rt.PAGE - 8
FULL = ('target', 'parameters', 0, 1)
STUBS = {rt.CB+4*i: op for i, op in enumerate(SLOTS)}
CANARY = b'\xa5' * rt.PAGE


class Replay(r56.Replay):
    """Use R56's output permissions and R54's Thumb caller; install only SpbCx getters."""

    def __init__(self, path):
        pe = rt.pefile.PE(str(path))
        h = pe.OPTIONAL_HEADER
        base = h.ImageBase
        need((pe.FILE_HEADER.Machine, h.Magic, h.AddressOfEntryPoint) == (0x1c4, 0x10b, 0)
             and not any(h.DATA_DIRECTORY[i].Size for i in (1, 4, 9, 13)), 'unexpected reader test PE')
        self.sym = {s.name.decode(): base+s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if not s.forwarder}
        need(set(self.sym) == {TABLE, GLOBAL_PTR, API, ABI} and self.sym[API] & 1, 'unexpected reader exports')
        uc = rt.uc
        self.u = u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_LITTLE_ENDIAN)
        u.mem_map(base, h.SizeOfImage, uc.UC_PROT_READ)
        u.mem_write(base, pe.get_memory_mapped_image())
        for s in pe.sections:
            if s.Characteristics & 0x20000000:
                need(not s.Characteristics & 0x80000000, 'writable executable section')
                size = (max(s.Misc_VirtualSize, s.SizeOfRawData) + rt.PAGE-1) & -rt.PAGE
                u.mem_protect(base+s.VirtualAddress, size, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        pe.close()
        abi = bytes(u.mem_read(self.sym[ABI], len(ABI_WORDS)*4))
        need(abi == rt.P32(*ABI_WORDS), 'unexpected ARM32 SpbCx/view ABI: '+abi.hex())
        need(u.mem_read(self.sym[TABLE], ABI_WORDS[0]*4) == bytes(ABI_WORDS[0]*4), 'not a zeroed SpbCx table')
        u.mem_write(self.sym[GLOBAL_PTR], rt.P32(GLOBAL))
        for p in (rt.OUT, rt.STACK): u.mem_map(p, rt.PAGE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        for p in (rt.CB, rt.STOP): u.mem_map(p, rt.PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for address, op in STUBS.items():
            # Unlike WdfFunctions_01021, SpbFunctions is the table, not a table pointer.
            u.mem_write(self.sym[TABLE]+4*SLOTS[op], rt.P32(address | 1))
            u.mem_write(address, b'\x70\x47')  # bx lr
        u.hook_add(uc.UC_HOOK_CODE, self.dispatch, begin=min(STUBS), end=max(STUBS))
        self.dispatches = Counter()
        self.passed = 0

    def dispatch(self, u, addr, size, data):
        op = STUBS[addr]
        globals_, req, a, b = (u.reg_read(r) for r in rt.ARG)
        sp = u.reg_read(rt.ar.UC_ARM_REG_SP)
        need(globals_ == GLOBAL and req == self.request and rt.STACK <= sp <= rt.SP and sp % 8 == 0,
             'wrong SpbCx globals, request or callback stack')
        self.trace.append(a if op == 'transfer' else op)
        need(tuple(self.trace) == self.expected_trace[:len(self.trace)], 'unexpected getter order/index')
        self.dispatches[op] += 1
        result = 0xd15ea5ed  # void getters promise no NTSTATUS in r0
        if op == 'target':
            result = self.target
        elif op == 'parameters':
            need(sp <= a <= rt.SP-24 and u.mem_read(a, 24) == rt.P32(24, 0, 0, 0, 0, 0),
                 'request parameters not initialized in private callback storage')
            u.mem_write(a, rt.P32(24, *self.params))
        else:
            need(a in (0, 1) and a < self.params[-1], 'out-of-range transfer request')
            mdl_out, = struct.unpack('<I', u.mem_read(sp, 4))
            need(sp+4 <= b <= rt.SP-16 and sp+4 <= mdl_out <= rt.SP-4
                 and (b+16 <= mdl_out or mdl_out+4 <= b), 'descriptor and MDL outputs must be private')
            need(u.mem_read(b, 16) == rt.P32(16, 0, 0, 0), 'transfer descriptor not initialized')
            row = self.rows[a]
            u.mem_write(b, rt.P32(16, row.direction, row.length, row.delay))
            u.mem_write(mdl_out, rt.P32(row.mdl))
            if self.accept and a == 1:
                self.set_output_writable(True)  # earlier writes (including on all refusals) fault
        for r in (*rt.ARG[1:], rt.ar.UC_ARM_REG_R12): u.reg_write(r, 0xd15ea5ed)
        u.reg_write(rt.ARG[0], result)

    def exercise(self, trace, *, accept=False, request=REQUEST, expected_target=TARGET, target=TARGET,
                 callback_count=2, request_type=3, count=2, position=1, previous=0, length=0,
                 tx=TX, rx=RX, dest=DEST):
        self.request, self.target, self.rows = request, target, (tx, rx)
        self.params = request_type, position, previous, length, count
        self.expected_trace, self.accept = trace, accept
        self.u.mem_write(rt.STACK, CANARY)
        self.u.mem_write(rt.OUT, CANARY)
        self.set_output_writable(False)
        want = bytearray(CANARY)
        if accept:
            struct.pack_into('<II', want, dest-rt.OUT, tx.mdl, rx.mdl)
        ret = self.call(API, [expected_target, request, callback_count, dest])
        need(ret == int(accept) and self.u.mem_read(rt.OUT, rt.PAGE) == want, 'wrong result, view or guard')
        need(tuple(self.trace) == trace, 'missing getter: '+repr(self.trace))
        self.passed += int(accept)


def replay(path: Path) -> dict:
    m = Replay(path)
    groups = Counter()

    def case(group, trace=FULL, **kwargs):
        groups[group] += 1
        try:
            m.exercise(trace, **kwargs)
        except Exception as e:
            raise AssertionError(f'{group} case {groups[group]}: {e}') from e

    case('valid', accept=True)
    for mask in range(1, 8):
        case('null_callback_inputs', (), expected_target=0 if mask & 1 else TARGET,
             request=0 if mask & 2 else REQUEST, dest=0 if mask & 4 else DEST)
    for n in (0, 1, 3, 4, 0x102, 0x10002, 0x80000002, 0xffffffff):
        case('callback_count', (), callback_count=n)
        case('request_count', FULL[:2], count=n)
    for target in (0, *(TARGET ^ (1 << bit) for bit in range(32))):
        case('request_target', FULL[:1], target=target)
    for typ in (*range(3), *range(4, 10), 0x103, 0x80000003, 0xffffffff):
        case('request_type', FULL[:2], request_type=typ)
    for i, row in enumerate((TX, RX)):
        for field, values in [('direction', (0, 3, 3-row.direction, 0x100+row.direction, 0xffffffff)),
                              ('length', (0, 2, 3, 0x101, 0x10001, 0x80000001, 0xffffffff)),
                              ('delay', (1, 0x100, 0x10000, 0x80000000, 0xffffffff)), ('mdl', (0,))]:
            for value in values:
                case('transfer_'+field, FULL[:3+i], **{('tx', 'rx')[i]: row._replace(**{field:value})})
    case('same_mdl', rx=RX._replace(mdl=TX.mdl))
    # Request-level fields do not identify transfer indexes or their lengths.
    # Include poison values to catch accidental predicates on unused metadata.
    for pos in (0, 1, 2, 3, 4, 5, 0xffffffff):
        for length in (0, 1, 2, 0x10000, 0xffffffff):
            case('ignored_request_fields', accept=True, position=pos, previous=length ^ 0xffffffff, length=length)
    for i in range(1, 9):
        # Fresh opaque identities on each call, same low 16 bits on each MDL pair.
        tx = TX._replace(mdl=RX.mdl+i*4)
        rx = RX._replace(mdl=tx.mdl ^ 0x80000000)
        case('independent_callbacks', accept=True, request=REQUEST+i*4, expected_target=TARGET+i*4,
             target=TARGET+i*4, tx=tx, rx=rx, dest=DEST-i*8)
    total = sum(groups.values())
    return {'unicorn': rt.uc.__version__, 'calls': total, 'accepted': m.passed, 'refused': total-m.passed,
            'cases_by_group': dict(groups), 'getter_calls': dict(m.dispatches), 'mdls_mapped': False,
            'output_untouched_on_refusal': True}


def measure(workdir: Path) -> dict:
    """Use only a temporary subdirectory of the caller's scratch directory."""
    with TemporaryDirectory(prefix='spb-view-', dir=workdir) as scratch:
        w = Path(scratch).resolve()
        evidence = build(w)
        results = replay(w/'view_replay.dll')
    return {'schema': 'mocha.i2c5.spb-view.v1', 'api': API, 'build': evidence, 'replay': results,
            'arm32_layout': {'request_parameters_bytes': 24, 'transfer_descriptor_bytes': 16,
                             'view_bytes': 8, 'PointerMdl_offset': 0, 'ReceiveMdl_offset': 4},
            'spbcx_slots': SLOTS.copy(), 'scope': {'live_EvtSpbIoSequence_only': True, 'metadata_only': True,
                'request_completed': False, 'hardware_access': False, 'os_or_vm': False, 'installed': False}}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-i2c5-') as scratch:
        print(json.dumps(measure(Path(scratch)), indent=2))
