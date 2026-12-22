#!/usr/bin/python3
"""Replay the real I2C5 prepare path on ARMNT. All request memory belongs to Unicorn."""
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
view = SimpleNamespace(**runpy.run_path(str(HERE/'spb_view_check.py')))
r54, kit, rt, need = view.r54, view.kit, view.rt, view.need
API, ABI = 'MochaI2c5PrepareSequence', 'MochaI2c5PrepareTestAbi'
MAPPER = 'MmMapLockedPagesSpecifyCache'
ABI_WORDS = (28, 4, 4096, 0, 4, 6, 8, 12, 16, 20, 24, 1, 2, 4, 0, 1, 16, 0x40000000,
             32, 0, 4, 8, 12, 16, 20, 24, 28, 28, 0, 16)


def build(w: Path) -> dict:
    # Produces the verified real spb_view.obj and its SpbCx binding/ABI witness.
    prior = view.build(w)
    inc = [r['name'] for r in json.loads((w/'vfs.json').read_bytes())['roots']] + [str(view.CX)]
    flags = ['--target='+prior['target'], '-mcpu=cortex-a15', '-mfpu=none', '-mno-unaligned-access',
             '-mno-incremental-linker-compatible', '-fms-extensions', '-fms-compatibility-version=19.15',
             '-D_ARM_=1', '-D_KERNEL_MODE=1', '-D_WIN32_WINNT=0x0a00', '-DNTDDI_VERSION='+prior['ntddi'],
             '-DKMDF_VERSION_MAJOR=1', '-DKMDF_VERSION_MINOR=21', '-std=c11', '-O2', '-Wall', '-Wextra',
             '-Werror', '-ivfsoverlay', 'vfs.json', *[a for p in inc for a in ('-isystem', p)]]
    manifests = {kit.KIT: json.loads((kit.KIT/'manifest.json').read_bytes())['files'],
                 r54.FRAMEWORK: json.loads((r54.FRAMEWORK/'manifest.json').read_bytes())}
    local = {'prepare': {HERE/'packets.h', HERE/'spb_view.h'},
             'packets': {HERE/'packets.h', HERE.parent/'gpu-smps45-state/state.h'},
             'prepare_fixture': {HERE/'packets.h'}}
    verified = set()
    for unit, headers in local.items():
        src = HERE/(unit+'.c')
        obj = w/(unit+'.obj')
        subprocess.run([kit.CC, *flags, '-MD', '-MF', unit+'.d', '-c', src, '-o', obj], cwd=w, check=True)
        deps = (w/(unit+'.d')).read_text().partition(':')[2].replace('\\\n', ' ')
        inputs = {Path(p).resolve() for p in shlex.split(deps)}
        required = headers | {src}
        need(required <= inputs, 'missing real input to '+unit)
        external = inputs - required
        if unit != 'packets':
            need(kit.KIT/'Include'/kit.VER/'km/wdm.h' in external, 'not the target WDK MDL declaration')
        for path in external - verified:
            root, = (d for d in manifests if path.is_relative_to(d))
            key = path.relative_to(root).as_posix()
            need(r54.sha(path) == manifests[root][key]['sha256'], 'offline header differs from manifest: '+key)
        verified.update(external)
        subprocess.run([kit.CC, *flags, '-c', src, '-o', 'repeat-prepare.obj'], cwd=w, check=True)
        need(obj.read_bytes() == (w/'repeat-prepare.obj').read_bytes(), 'non-reproducible '+unit+' object')
    # The only OS input to the link is an offline import library, not a kernel image.
    lib_hash = r54.sha(kit.LIB)
    need(lib_hash == manifests[kit.KIT][kit.LIB.relative_to(kit.KIT).as_posix()]['sha256'], 'wrong ARM import lib')
    objects = ['prepare', 'packets', 'spb_view', 'spb_view_fixture', 'prepare_fixture']
    subprocess.run([kit.LD, '/dll', '/noentry', '/nodefaultlib', '/machine:arm', '/subsystem:console',
                    '/nxcompat', '/timestamp:0', '/out:prepare_replay.dll', *(n+'.obj' for n in objects), kit.LIB,
                    '/export:'+API, *('/export:'+n+',DATA' for n in (view.TABLE, view.GLOBAL_PTR, view.ABI, ABI))],
                   cwd=w, check=True)
    return {**{k: prior[k] for k in ('target', 'wdk', 'kmdf', 'spbcx', 'ntddi', 'coff_machine')},
            'object_sha256': {k: r54.sha(w/(k+'.obj')) for k in objects}, 'reproducible_objects': True,
            'image_sha256': r54.sha(w/'prepare_replay.dll'), 'import_library_sha256': lib_hash,
            'critical_headers_sha256': prior['critical_headers_sha256'], 'kernel_imports': [MAPPER]}


# No model address is a host pointer or a physical/bus address. The request and
# target handles are opaque, with caller-owned Python state for the live callback.
PAGE = rt.PAGE
TX_META, RX_META, POINTER, RECEIVE, TX_ORIGINAL, RX_ORIGINAL = [i << 20 for i in range(64, 70)]
MAP_STUB = rt.CB + 32
ROUTE, DEST = rt.DATA + PAGE-32, rt.OUT + PAGE-28
TARGET = view.TARGET
GOOD_ROUTE = (TARGET, 0x7000d000, 0x100, 400000, 0x58, 7, 1, 10)  # synthetic caller-supplied tag
MAPPED, LOCKED, NONPAGED = 1, 2, 4
FULL = view.FULL
FAST = FULL + ('byte',)
MAP = FULL + ('map',)
SLOW = MAP + ('byte',)
CANARY = bytes((79*i+23) & 255 for i in range(PAGE))


class Mdl(NamedTuple):
    flags: int = LOCKED | MAPPED
    count: int = 1
    offset: int = PAGE-1
    chained: bool = False
    null_va: bool = False

    def header(self, mapped, original, other):
        # Format is checked against the target-compiled witness, including the
        # trailing PFN slot. No PFN is interpreted or submitted to any system.
        va = (mapped + (self.offset & (PAGE-1)) if self.flags & (MAPPED | NONPAGED) and not self.null_va else 0)
        start = mapped if self.flags & NONPAGED else original
        return struct.pack('<Ihh6I', other if self.chained else 0, 32, self.flags,
                           0, va, start, self.count, self.offset, 0)


class Replay(view.Replay):
    def __init__(self, path):
        uc = rt.uc
        self.u = u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_LITTLE_ENDIAN)
        with rt.pefile.PE(str(path)) as pe:
            h, base = pe.OPTIONAL_HEADER, pe.OPTIONAL_HEADER.ImageBase
            need((pe.FILE_HEADER.Machine, pe.FILE_HEADER.TimeDateStamp, h.Magic, h.AddressOfEntryPoint) ==
                 (0x1c4, 0, 0x10b, 0) and not any(h.DATA_DIRECTORY[i].Size for i in (4, 9, 13)), 'wrong ARM replay PE')
            self.sym = {s.name.decode(): base+s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if not s.forwarder}
            need(set(self.sym) == {API, ABI, view.TABLE, view.GLOBAL_PTR, view.ABI} and self.sym[API] & 1,
                 'unexpected exports or non-Thumb prepare entry')
            imports = [(d.dll.lower(), i) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports]
            need([(dll, i.name) for dll, i in imports] == [(b'ntoskrnl.exe', MAPPER.encode())],
                 'unexpected import (no completion, transport, or hardware API allowed)')
            u.mem_map(base, h.SizeOfImage, uc.UC_PROT_READ)
            u.mem_write(base, pe.get_memory_mapped_image())
            for section in pe.sections:
                if section.Characteristics & 0x20000000:
                    need(not section.Characteristics & 0x80000000, 'writable executable section')
                    size = (max(section.Misc_VirtualSize, section.SizeOfRawData)+PAGE-1) & -PAGE
                    u.mem_protect(base+section.VirtualAddress, size, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
            u.mem_write(imports[0][1].address, rt.P32(MAP_STUB | 1))
        for symbol, words in ((ABI, ABI_WORDS), (view.ABI, view.ABI_WORDS)):
            need(u.mem_read(self.sym[symbol], 4*len(words)) == rt.P32(*words), 'target ABI mismatch: '+symbol)
        table = self.sym[view.TABLE]
        need(u.mem_read(table, 4*view.ABI_WORDS[0]) == bytes(4*view.ABI_WORDS[0]), 'SpbCx slots not empty')
        u.mem_write(self.sym[view.GLOBAL_PTR], rt.P32(view.GLOBAL))
        for p in (rt.CB, rt.STOP): u.mem_map(p, PAGE, uc.UC_PROT_EXEC | uc.UC_PROT_READ)
        for address, op in view.STUBS.items():
            u.mem_write(address, b'\x70\x47')  # bx lr
            u.mem_write(table+4*view.SLOTS[op], rt.P32(address | 1))
        u.mem_write(MAP_STUB, b'\x70\x47')
        u.hook_add(uc.UC_HOOK_CODE, self.getter, begin=min(view.STUBS), end=max(view.STUBS))
        u.hook_add(uc.UC_HOOK_CODE, self.mapper, begin=MAP_STUB, end=MAP_STUB)
        for p in (rt.DATA, TX_META, RX_META, POINTER): u.mem_map(p, PAGE, uc.UC_PROT_READ)
        for p in (rt.STACK, rt.OUT): u.mem_map(p, PAGE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        # Even already-mapped/nonpaged RX data must not be read, including speculatively by guest code.
        u.mem_map(RECEIVE, PAGE, uc.UC_PROT_NONE)
        u.hook_add(uc.UC_HOOK_MEM_READ, self.pointer_read, begin=POINTER, end=POINTER+PAGE-1)
        self.live = {}
        self.dispatches, self.events = Counter(), Counter()
        self.calls = self.accepted = 0

    def getter(self, u, addr, size, data):
        request = u.reg_read(rt.ARG[1])
        need(request in self.live and self.live[request] == (self.target, self.params, self.rows), 'not a live request')
        # Reuse the checked real-SpbCx ABI: private descriptor storage, sizes,
        # index/order, globals and caller-saved registers. Only these slots exist.
        super().dispatch(u, addr, size, data)

    def event(self, name):
        self.trace.append(name)
        need(tuple(self.trace) == self.expected_trace[:len(self.trace)], 'unexpected event: '+repr(self.trace))
        self.events[name] += 1

    def mapper(self, u, addr, size, data):
        sp = u.reg_read(rt.ar.UC_ARM_REG_SP)
        need(rt.STACK <= sp <= rt.SP-8 and sp % 8 == 0, 'bad mapper stack')
        args = tuple(u.reg_read(r) for r in rt.ARG) + struct.unpack('<II', u.mem_read(sp, 8))
        # ARM AAPCS: MDL, KernelMode, MmCached, requested VA, bugcheck, priority | NX.
        need(args == (self.tx_mdl, 0, 1, 0, 0, 0x40000010), 'wrong mapper arguments: '+repr(args))
        need(self.request in self.live, 'map outside request lifetime')
        self.event('map')
        for r in (*rt.ARG[1:], rt.ar.UC_ARM_REG_R12): u.reg_write(r, 0xd15ea5ed)
        u.reg_write(rt.ARG[0], self.source if self.map_ok else 0)

    def pointer_read(self, u, access, addr, size, value, data):
        need((addr, size) == (self.source, 1), 'not a single byte from the returned system mapping')
        self.event('byte')

    def exercise(self, trace, *, accept=False, reg=0x44, route=GOOD_ROUTE, dest=DEST, target=TARGET,
                 null_request=False, callback_count=2, request_type=3, count=2, tx=view.TX, rx=view.RX,
                 tx_mdl=Mdl(), rx_mdl=Mdl(flags=LOCKED, offset=5), map_ok=True):
        u = self.u
        self.calls += 1
        self.request = 0 if null_request else view.REQUEST+4*self.calls
        self.target, self.params = target, (request_type, 1, 0, 2, count)
        self.tx_mdl = TX_META+PAGE-32-4*(self.calls % 8)
        rx_handle = RX_META+PAGE-32-4*(self.calls % 8)
        # tx.mdl/rx.mdl are opaque identities from the getter oracle, not guessed VA arithmetic.
        ids = {view.TX.mdl: self.tx_mdl, view.RX.mdl: rx_handle, 0: 0}
        self.rows = (tx._replace(mdl=ids[tx.mdl]), rx._replace(mdl=ids[rx.mdl]))
        self.source, self.map_ok = POINTER+(tx_mdl.offset & (PAGE-1)), map_ok
        self.expected_trace = trace
        self.accept = False  # do not change guest permissions from inside a Unicorn hook
        u.mem_write(self.tx_mdl, tx_mdl.header(POINTER, TX_ORIGINAL, rx_handle))
        u.mem_write(rx_handle, rx_mdl.header(RECEIVE, RX_ORIGINAL, self.tx_mdl))
        u.mem_write(POINTER, CANARY); u.mem_write(self.source, bytes([reg]))
        u.mem_write(RECEIVE, CANARY); u.mem_write(rt.STACK, CANARY); u.mem_write(rt.OUT, CANARY)
        if route is not None: u.mem_write(ROUTE, rt.P32(*route))
        self.set_output_writable(accept)  # refusals cannot even transiently write to output
        if self.request: self.live[self.request] = self.target, self.params, self.rows
        owner = self.live.copy()
        want = bytearray(CANARY)
        if accept:
            # Independent Tegra packet oracle; register is the ONLY payload byte.
            header = 0x10010 | (route[-1] << 12)
            struct.pack_into('<7I', want, dest-rt.OUT, header, 0, 0x100b0, reg, header, 0, 0xa00b0)
        value = self.call(API, [ROUTE if route is not None else 0, self.request, callback_count, dest])
        need(value == int(accept) and u.mem_read(rt.OUT, PAGE) == want, 'wrong return, packet words, or output guard')
        need(tuple(self.trace) == trace, f'missing event: {self.trace}, expected {trace}')
        need(u.mem_read(RECEIVE, PAGE) == CANARY and self.live == owner, 'changed receive page or request owner')
        if self.request: del self.live[self.request]  # only the synthetic caller ends the borrow
        self.accepted += int(accept)
        return list(struct.unpack('<7I', u.mem_read(dest, 28))) if accept else None


def replay(path: Path) -> dict:
    m = Replay(path)
    groups = Counter()

    def case(group, trace, **kwargs):
        groups[group] += 1
        try:
            return m.exercise(trace, **kwargs)
        except Exception as e:
            raise AssertionError(f'{group} #{groups[group]}: {e}') from e

    sequence = (0x44, 0x28, 0x2b, 0x2b, 0x28, 0x44)
    need(tuple(r54.SEQUENCE) == sequence, 'R54 sequence oracle changed')
    words = [case('R54_sequence', SLOW, accept=True, reg=reg, tx_mdl=Mdl(flags=LOCKED)) for reg in sequence]
    for tag in range(16):
        for i, reg in enumerate(r54.REGS):
            for flags in (LOCKED | MAPPED, NONPAGED, LOCKED):
                case('registers_tags_and_mappings', SLOW if flags == LOCKED else FAST, accept=True, reg=reg,
                     route=(*GOOD_ROUTE[:-1], tag), tx_mdl=Mdl(flags=flags, offset=(0, 177, PAGE-1)[i]),
                     rx_mdl=Mdl(flags=flags, offset=PAGE-1), dest=(rt.OUT if tag % 2 else DEST))
    for reg in range(256):
        if reg not in r54.REGS:
            case('unsupported_register_byte', SLOW if reg % 2 else FAST, reg=reg,
                 tx_mdl=Mdl(flags=LOCKED if reg % 2 else NONPAGED))
    case('null_inputs', (), route=None); case('null_inputs', (), dest=0); case('null_inputs', (), null_request=True)
    for index, value in ((0, 0), (1, 0x7000c000), (2, 0x101), (3, 100000), (4, 0x59), (5, 10),
                         (6, 0), (6, 2), (7, 16), (7, 0x1000000a)):
        route = list(GOOD_ROUTE); route[index] = value
        case('stale_route_or_unknown_tag_before_lookup', (), route=tuple(route))
    case('stale_callback_target', FULL[:1], target=TARGET+4)
    for n in (0, 1, 3, 0x102):
        case('wrong_callback_count', (), callback_count=n)
        case('wrong_request_count', FULL[:2], count=n)
    case('not_a_sequence', FULL[:2], request_type=2)
    for i, (name, row) in enumerate((('tx', view.TX), ('rx', view.RX))):
        for key, value in (('mdl', 0), ('direction', 3-row.direction), ('delay', 1),
                           ('length', 0), ('length', 2), ('length', 0x10000001)):
            case(name+'_descriptor_refusal', FULL[:3+i], **{name: row._replace(**{key: value})})
        for key, values in (('count', (0, 2, 0x10001, 0xffffffff)), ('offset', (PAGE, PAGE+1, 0xffffffff)),
                            ('chained', (True,))):
            for val in values:
                case(name+'_mdl_'+key, FULL, **{name+'_mdl': Mdl(flags=LOCKED)._replace(**{key: val})})
    case('same_mdl', FULL, rx=view.RX._replace(mdl=view.TX.mdl))
    case('map_failure', MAP, tx_mdl=Mdl(flags=LOCKED), map_ok=False)
    for flags in (LOCKED | MAPPED, NONPAGED):
        case('missing_existing_mapping', FULL, tx_mdl=Mdl(flags=flags, null_va=True))
    need(not m.live and m.events['byte'] == m.accepted+groups['unsupported_register_byte'], 'borrow or byte mismatch')
    return {'unicorn': rt.uc.__version__, 'calls': m.calls, 'accepted': m.accepted, 'refused': m.calls-m.accepted,
            'cases_by_group': dict(groups), 'getter_calls': dict(m.dispatches), 'pointer_map_calls': m.events['map'],
            'pointer_byte_reads': m.events['byte'], 'receive_map_calls': 0, 'receive_page_untouched': True,
            'refusal_output_untouched': True, 'caller_owned_request': True, 'r54_register_order': list(sequence),
            'r54_synthetic_tag': GOOD_ROUTE[-1], 'r54_packet_words': words}


def measure(workdir: Path) -> dict:
    with TemporaryDirectory(prefix='prepare-', dir=workdir) as tmp:
        w = Path(tmp).resolve()
        evidence = build(w)
        results = replay(w/'prepare_replay.dll')
    return {'schema': 'mocha.i2c5.prepare.v1', 'api': API, 'build': evidence, 'replay': results,
            'scope': {'synthetic_live_request_only': True, 'hardware_access': False, 'kernel_execution': False,
                      'request_completed': False, 'packet_submitted': False, 'installed': False}}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-i2c5-') as workdir:
        print(json.dumps(measure(Path(workdir)), indent=2))
