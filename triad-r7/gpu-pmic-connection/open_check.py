#!/usr/bin/python3
"""Build the real KMDF open/close helpers; replay on Thumb with no OS or hardware."""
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

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spb = SimpleNamespace(**runpy.run_path(str(HERE.parent / 'gpu-smps45-state/spb_check.py')))
kit, rt, need = spb.kit, spb.rt, spb.NEED
OPEN, CLOSE, ABI = 'MochaPmicOpenAssigned', 'MochaPmicCloseAssigned', 'MochaOpenTestAbi'
TABLE_PTR, GLOBAL_PTR = spb.TABLE_PTR, spb.GLOBAL_PTR
SLOTS = dict(count=304, descriptor=305, create=167, open=168, close=170, delete=208)
LIMIT = 64
PREFIX = '\\Device\\RESOURCE_HUB\\'
ACCESS = 0xc0000000  # GENERIC_READ | GENERIC_WRITE; not an SPB operation.
ABI_WORDS = (448, *SLOTS.values(), 16, 132, 2, 1, 4, 5, 8, 12, 32, 20, 80, 28, 36,
             2, ACCESS, 1, 0x40, 76)


def object_contract(obj):
    """Inspect the actual COFF symbol table, including long, indirect names."""
    b = obj.read_bytes()
    machine, ns, stamp, sym, count = struct.unpack_from('<HHIII', b)
    need((machine, stamp) == (0x1c4, 0), 'not reproducible ARMNT COFF')
    for i in range(ns):
        size, = struct.unpack_from('<I', b, 20 + 40*i + 16)
        flags, = struct.unpack_from('<I', b, 20 + 40*i + 36)
        need(not (size and flags & 0x80000000), 'persistent writable helper storage')
    strings = b[sym + 18*count:]
    external, defined = [], []
    i = 0
    while i < count:
        raw, _, sec, _, storage, skip = struct.unpack_from('<8sIhHBB', b, sym + 18*i)
        if storage == 2:
            if raw[:4] == bytes(4):
                raw = strings[int.from_bytes(raw[4:], 'little'):].split(b'\0', 1)[0]
            (external if sec == 0 else defined).append(raw.rstrip(b'\0').decode())
        i += skip + 1
    need(sorted(external) == sorted((TABLE_PTR, GLOBAL_PTR, 'memset')) and sorted(defined) == sorted((OPEN, CLOSE)),
         'unexpected opener object symbols: ' + repr((external, defined)))
    return sorted(external)


def build(w: Path) -> dict:
    # R54 builds and verifies its real reader and supplies the case-insensitive
    # VFS and the two fixture binding globals. Keep its replay.dll untouched.
    prior = spb.build(w)
    inc = [r['name'] for r in json.loads((w/'vfs.json').read_text())['roots']]
    flags = ['--target=' + prior['target'], '-mcpu=cortex-a15', '-mfpu=none', '-mno-unaligned-access',
             '-mno-incremental-linker-compatible', '-fms-extensions', '-fms-compatibility-version=19.15',
             '-D_ARM_=1', '-D_KERNEL_MODE=1', '-D_WIN32_WINNT=0x0a00', '-DNTDDI_VERSION=' + prior['ntddi'],
             '-DKMDF_VERSION_MAJOR=1', '-DKMDF_VERSION_MINOR=21', '-std=c11', '-O2', '-Wall', '-Wextra',
             '-Werror', '-ivfsoverlay', 'vfs.json', *[s for d in inc for s in ('-isystem', d)]]
    for src in ('open', 'open_fixture'):
        subprocess.run([kit.CC, *flags, '-MD', '-MF', src+'.d', '-c', HERE/(src+'.c'),
                        '-o', src+'.obj'], cwd=w, check=True)
    obj = w/'open.obj'
    names = object_contract(obj)
    subprocess.run([kit.CC, *flags, '-c', HERE/'open.c', '-o', 'open-repeat.obj'], cwd=w, check=True)
    need(obj.read_bytes() == (w/'open-repeat.obj').read_bytes(), 'nonreproducible open.obj')

    manifests = {kit.KIT: json.loads((kit.KIT/'manifest.json').read_bytes())['files'],
                 spb.FRAMEWORK: json.loads((spb.FRAMEWORK/'manifest.json').read_bytes())}
    deps = (w/'open.d').read_text().partition(':')[2].replace('\\\n', ' ')
    paths = set(map(Path, shlex.split(deps)))
    local = {HERE/'open.c', HERE/'open.h'}
    need(local <= paths, 'missing opener source/header')
    headers = {}
    for path in sorted(paths-local):
        root, = [d for d in manifests if path.is_relative_to(d)]
        key = path.relative_to(root).as_posix()
        digest = spb.sha(path)
        need(digest == manifests[root][key]['sha256'], 'header differs from installed manifest: ' + key)
        headers[path.name.lower()] = digest
    critical = ('ntddk.h', 'wdm.h', 'reshub.h', 'wdf.h', 'wdffuncenum.h', 'wdfresource.h',
                'wdfobject.h', 'wdfiotarget.h')
    subprocess.run([kit.LD, '/dll', '/noentry', '/nodefaultlib', '/machine:arm', '/subsystem:console',
                    '/timestamp:0', '/out:open_replay.dll', 'open.obj', 'open_fixture.obj', 'spb_fixture.obj',
                    '/export:'+OPEN, '/export:'+CLOSE,
                    *('/export:'+name+',DATA' for name in (ABI, TABLE_PTR, GLOBAL_PTR))], cwd=w, check=True)
    return {'wdk':prior['wdk'], 'kmdf':prior['kmdf'], 'ntddi':prior['ntddi'], 'target':prior['target'],
            'coff_machine':'0x01c4', 'reproducible_object':True, 'object_bytes':obj.stat().st_size,
            'object_sha256':spb.sha(obj), 'undefined_symbols':names, 'writable_object_bytes':0,
            'headers_manifest_checked':len(paths-local), 'critical_headers_sha256':{n:headers[n] for n in critical}}


DEVICE, LIST, GLOBAL = 0x71101000, 0x71202000, 0x71303000  # unmapped opaque handles
DEST = rt.OUT + rt.PAGE - 4
IDENTITY = 0x0123456789abcdef
STUBS = {rt.CB + 4*i: op for i, op in enumerate(SLOTS)}


class Replay(rt.Thumb):
    """Run the compiled exports with a six-slot, read-only KMDF dispatch table."""

    def __init__(self, path):
        pe = rt.pefile.PE(str(path)); h = pe.OPTIONAL_HEADER; base = h.ImageBase
        need((pe.FILE_HEADER.Machine, h.Magic, h.AddressOfEntryPoint) == (0x1c4, 0x10b, 0)
             and not any(h.DATA_DIRECTORY[i].Size for i in (1, 4, 9, 13)), 'unexpected opener test PE')
        self.sym = {s.name.decode(): base+s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if not s.forwarder}
        need(set(self.sym) == {OPEN, CLOSE, TABLE_PTR, GLOBAL_PTR, ABI} and
             all(self.sym[name] & 1 for name in (OPEN, CLOSE)), 'unexpected opener exports')
        uc = rt.uc
        self.u = u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_LITTLE_ENDIAN)
        u.mem_map(base, h.SizeOfImage, uc.UC_PROT_READ); u.mem_write(base, pe.get_memory_mapped_image())
        for s in pe.sections:
            if s.Characteristics & 0x20000000:
                need(not s.Characteristics & 0x80000000, 'writable executable section')
                n = (max(s.Misc_VirtualSize, s.SizeOfRawData) + rt.PAGE-1) & -rt.PAGE
                u.mem_protect(base+s.VirtualAddress, n, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        pe.close()
        abi = struct.unpack('<'+'I'*len(ABI_WORDS), u.mem_read(self.sym[ABI], 4*len(ABI_WORDS)))
        need(abi == ABI_WORDS, 'unexpected ARM32 opener ABI: '+repr(abi))
        for p in (rt.DATA, rt.IFR): u.mem_map(p, rt.PAGE, uc.UC_PROT_READ)
        for p in (rt.OUT, rt.STACK): u.mem_map(p, rt.PAGE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        for p in (rt.STOP, rt.CB): u.mem_map(p, rt.PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        u.mem_write(self.sym[TABLE_PTR], rt.P32(rt.IFR)); u.mem_write(self.sym[GLOBAL_PTR], rt.P32(GLOBAL))
        for address, op in STUBS.items():
            u.mem_write(address, b'\x70\x47')  # bx lr
            u.mem_write(rt.IFR + 4*SLOTS[op], rt.P32(address | 1))
        u.mem_write(rt.OUT, b'\xa5'*rt.PAGE)
        u.hook_add(uc.UC_HOOK_CODE, self.dispatch, begin=min(STUBS), end=max(STUBS))
        self.live = {}; self.created = self.attempts = self.accepted = self.closes = 0
        self.dispatches = Counter()

    def set_output_writable(self, writable):
        # Page permissions (not a memory-write hook) preserve conditional Thumb IT execution.
        self.u.mem_protect(rt.OUT, rt.PAGE, rt.uc.UC_PROT_READ | (rt.uc.UC_PROT_WRITE if writable else 0))

    def check_params(self, sp, ptr):
        need(sp <= ptr <= rt.SP-80, 'open parameters not private to call')
        raw = self.u.mem_read(ptr, 80)
        length, capacity, buf = struct.unpack_from('<HHI', raw, 28)
        path = (PREFIX + f'{self.identity:016x}' + '\0').encode('utf-16-le')
        need((length, capacity) == (len(path)-2, len(path)) and sp <= buf <= rt.SP-capacity
             and (ptr+80 <= buf or buf+capacity <= ptr) and self.u.mem_read(buf, capacity) == path,
             'wrong counted, terminated 64-bit Resource Hub target path')
        want = bytearray(80)
        struct.pack_into('<II', want, 0, 80, 2)  # WdfIoTargetOpenByName
        struct.pack_into('<HHI', want, 28, length, capacity, buf)
        struct.pack_into('<5I', want, 36, ACCESS, 0, 0, 1, 0x40)  # exclusive, FILE_OPEN, NON_DIRECTORY
        need(raw == want, 'unexpected WDF_IO_TARGET_OPEN_PARAMS')

    def dispatch(self, u, addr, size, data):
        op = STUBS[addr]; g, obj, arg, out = (u.reg_read(r) for r in rt.ARG)
        sp = u.reg_read(rt.ar.UC_ARM_REG_SP)
        need(g == GLOBAL and rt.STACK <= sp <= rt.SP and sp % 8 == 0, 'wrong WDF globals or callback stack')
        if self.dest:
            need(u.mem_read(self.dest, 4) == bytes(4), 'output not NULL throughout admission/open')
        self.trace.append(arg if op == 'descriptor' else op)
        self.dispatches[op] += 1
        result = 0
        if op == 'count':
            need(obj == self.assigned, 'count called on a different list')
            self.set_output_writable(False)  # *out is NULL; publish only after a successful Open
            result = self.count
        elif op == 'descriptor':
            need(obj == self.assigned and arg < len(self.rows) and arg < self.count, 'unassigned descriptor lookup')
            if self.rows[arg] is not None:
                result = self.data + 16*arg
        elif op == 'create':
            need(obj == self.device and sp <= arg <= rt.SP-32 and sp <= out <= rt.SP-4 and
                 (arg+32 <= out or out+4 <= arg), 'create device, attributes, or private target slot')
            need(u.mem_read(arg, 32) == rt.P32(32, 0, 0, 1, 1, obj, 0, 0) and u.mem_read(out, 4) == bytes(4),
                 'incorrect object parent/defaults or nonempty target slot')
            result = self.create_status
            if result:
                u.mem_write(out, rt.P32(0xbad00bad))  # not an owned handle on failed Create
            elif not self.null_target:
                self.created += 1
                self.target = 0x72100000 + 4*self.created
                self.live[self.target] = 'created'
                u.mem_write(out, rt.P32(self.target))
        else:
            need(obj == self.target and obj in self.live, 'wrong or deleted WDF target')
            if op == 'open':
                need(self.live[obj] == 'created', 'opening a target twice')
                self.check_params(sp, arg)
                result = self.open_status
                if not result:
                    self.live[obj] = 'open'
                    self.set_output_writable(True)
            elif op == 'close':
                need(self.live[obj] == 'open', 'closing a target not successfully opened')
                self.live[obj] = 'closed'
            else:  # WdfObjectDelete
                need(self.live[obj] in ('created', 'closed'), 'deleting a still-open target')
                del self.live[obj]
        for r in (*rt.ARG[1:], rt.ar.UC_ARM_REG_R12): u.reg_write(r, 0xd15ea5ed)
        u.reg_write(rt.ARG[0], result)

    def exercise(self, rows, *, identity=IDENTITY, device=DEVICE, assigned=LIST, dest=DEST,
                 count=None, inspected=None, admit=False, create_status=0, null_target=False,
                 open_status=0, keep=False):
        self.identity, self.device, self.assigned, self.dest = identity, device, assigned, dest
        self.count = len(rows) if count is None else count
        self.rows = rows; self.data = self.at_end(b''.join(r if r is not None else bytes(16) for r in rows))
        self.create_status, self.null_target, self.open_status = create_status, null_target, open_status
        self.target = 0; old = self.live.copy()
        visited = len(rows) if inspected is None else inspected
        events = ['count', *range(visited)] if device and assigned and identity and dest else []
        success = admit and not (create_status or null_target or open_status)
        if admit:
            events.append('create')
            if not (create_status or null_target):
                events.append('open')
                if open_status: events.append('delete')
        # Poison both local stack and owner slot, keeping neighboring outputs (including a second owner) untouched.
        self.u.mem_write(rt.STACK, b'\xa5'*rt.PAGE)
        if dest: self.u.mem_write(dest, b'\xa5'*4)
        self.set_output_writable(bool(dest))
        expected = bytearray(self.u.mem_read(rt.OUT, rt.PAGE))
        result = self.call(OPEN, [device, assigned, identity & 0xffffffff, identity >> 32, dest])
        need(self.trace == events, f'wrong WDF path: {self.trace}, expected {events}')
        target = self.target if success else 0
        if dest: struct.pack_into('<I', expected, dest-rt.OUT, target)
        need(result == int(success) and self.u.mem_read(rt.OUT, rt.PAGE) == expected, 'open result/output guard')
        if success: old[target] = 'open'
        need(self.live == old, 'leaked, closed, or otherwise changed an unrelated target')
        self.attempts += 1; self.accepted += int(success)
        if success and not keep: self.close(target)
        return target

    def close(self, target):
        self.dest = 0; self.target = target
        old = self.live.copy()
        if target: del old[target]
        self.set_output_writable(False)
        before = self.u.mem_read(rt.OUT, rt.PAGE)
        self.call(CLOSE, [target])
        need(self.trace == (['close', 'delete'] if target else []) and self.live == old and
             self.u.mem_read(rt.OUT, rt.PAGE) == before, 'unbalanced close/delete or stray output write')
        self.closes += 1


def connection(identity=IDENTITY, cls=2, bus=1, resource_type=132):
    # ARM32 CM_PARTIAL_RESOURCE_DESCRIPTOR; the test PE independently witnesses the offsets.
    return struct.pack('<BBHBBHII', resource_type, 0, 0, cls, bus, 0,
                       identity & 0xffffffff, identity >> 32)


def replay(path):
    machine = Replay(path); groups = Counter()

    def case(group, rows, **kwargs):
        groups[group] += 1
        try:
            return machine.exercise(rows, **kwargs)
        except Exception as exc:
            raise AssertionError(f'{group} case {groups[group]}: {exc}') from exc

    good = connection(); mem = rt.memory(0x57000000, 0x1000000); irq = rt.irq(0x52, 7, 1)
    for mask in range(1, 16):
        case('missing_inputs', [good], device=0 if mask & 1 else DEVICE,
             assigned=0 if mask & 2 else LIST, identity=0 if mask & 4 else IDENTITY,
             dest=0 if mask & 8 else DEST)
    case('missing_inputs', [connection(0)], identity=0)

    case('counts', [])
    for n in range(1, LIMIT+1):
        ordinary = [mem, irq] * (n//2) + [mem] * (n % 2)
        case('counts', ordinary)  # no connection, even at count 64
        case('counts', [*ordinary[:-1], good], admit=True)
    for n in (65, 66, 0x10000, 0xffffffff):
        case('counts', [good, *([mem]*64)], count=n, inspected=0)
    for i in range(LIMIT):
        rows = [irq, mem] * (LIMIT//2); rows[i] = good
        case('connection_position_at_64', rows, admit=True)

    # These ordinary descriptors have matching union bytes; the top-level resource type still matters.
    for typ in (1, 2, 3, 4):
        lookalike = connection(resource_type=typ)
        case('ordinary_descriptors', [lookalike]); case('ordinary_descriptors', [lookalike, good, mem], admit=True)
    for rows, visited in (([None], 1), ([irq, None, good], 2), ([mem, good, None], 3),
                          ([good, *([mem]*62), None], 64)):
        case('null_descriptor', rows, inspected=visited)
    for cls in range(256):
        if cls != 2: case('other_class', [connection(cls=cls)])
    for bus in range(256):
        if bus != 1: case('other_bus_type', [connection(bus=bus)])
    for bit in range(64):
        case('mismatched_id', [connection(IDENTITY ^ (1 << bit))])
    for other in (good, connection(cls=1), connection(bus=2), connection(0), connection(IDENTITY ^ 1),
                  connection(IDENTITY ^ (1 << 32))):
        case('second_connection', [good, *([irq]*62), other])
        case('second_connection', [other, mem, good], inspected=3 if other == good else 1)

    ids = sorted({1 << bit for bit in range(64)} |
                 {IDENTITY, 0xffffffffffffffff, 0xffffffff00000000, 0x00000000ffffffff, 0xfedcba9876543210})
    for identity in ids:
        case('full_id_path', [connection(identity)], identity=identity, admit=True)

    statuses = (1, 0x102, 0x103, 0x40000000, 0x80000005, 0xc0000001, 0xc00000b5, 0xc0000120)
    for status in statuses:
        case('create_failure', [good], admit=True, create_status=status)
        case('open_failure', [good], admit=True, open_status=status)
    case('create_without_target', [good], admit=True, null_target=True)

    # Independent outstanding owners. A failed third open must not disturb either;
    # a subsequent epoch of the original device must create and return a fresh target.
    first = case('lifetime', [good], admit=True, keep=True)
    second_id = IDENTITY ^ (1 << 63)
    second = case('lifetime', [connection(second_id)], identity=second_id, device=DEVICE+4,
                  assigned=LIST+4, dest=DEST-8, admit=True, keep=True)
    case('lifetime', [connection(1)], identity=1, device=DEVICE+8, assigned=LIST+8,
         dest=DEST-16, admit=True, open_status=0xc0000001)
    machine.close(first)
    third = case('lifetime', [irq, good], admit=True, keep=True)
    need(len({first, second, third}) == 3, 'reused target across independent owners/epochs')
    machine.close(second); machine.close(third); machine.close(0)
    need(not machine.live and machine.created == machine.dispatches['delete'] and
         machine.accepted == machine.dispatches['close'], 'unbalanced final target lifecycle')
    return {'unicorn': rt.uc.__version__, 'calls': machine.attempts+machine.closes,
            'open_calls': machine.attempts, 'successful_opens': machine.accepted,
            'refused_opens': machine.attempts-machine.accepted, 'close_calls': machine.closes,
            'open_cases_by_group': dict(groups), 'wdf_dispatches': dict(machine.dispatches),
            'targets_created': machine.created, 'retained_targets': len(machine.live),
            'nonzero_statuses_tested': [hex(s) for s in statuses]}


def measure(workdir: Path) -> dict:
    """Build and execute in a disposable subdirectory. No installed image or WDF runtime is used."""
    with TemporaryDirectory(prefix='open-', dir=workdir) as tmp:
        w = Path(tmp).resolve(); evidence = build(w); results = replay(w/'open_replay.dll')
    return {'schema': 'mocha.pmic.open.v1', 'build': evidence, 'replay': results,
            'api': {'open': OPEN, 'close': CLOSE, 'descriptor_limit': LIMIT, 'wdf_slots': SLOTS.copy(),
                    'target_path': PREFIX + '<16 lowercase hex digits>', 'desired_access': hex(ACCESS)},
            'scope': {'binding': 'synthetic translated resource list and caller-supplied expected ID',
                      'os_or_vm': False, 'hardware_access': False, 'driver_package': False, 'installed': False}}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-pmic-open-') as scratch:
        print(json.dumps(measure(Path(scratch)), indent=2))


