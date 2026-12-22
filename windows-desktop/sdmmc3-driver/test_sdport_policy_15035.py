#!/usr/bin/env python3
"""Offline 15035 SDPORT service-policy loader → client classifier. CLI, stdout only."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm_const as arm

from replay_wp_15035 import (ARG_REGS, BOARD_SHA, CHILD, ORIGINALS, OUT, PHOTO, PORT_SHA,
                             PORT_SLOT, QUERY, REPLY, SCRATCH, STACK, STOP, BoardPort, check)

V1 = OUT / 'mochasd3.inf'
V1_SHA = 'eb727e83d7eb9e97edb4a11a990df7691393f401a781165b3e8854b41859af75'
V2 = OUT.parent / 'cmd-policy-v2/driver/mochasd3.inf'
SERVICE = r'\Registry\Machine\System\CurrentControlSet\Services\mochasd3'
NAMES = ('SdCmdFlags', 'SdAppCmdFlags')
TABLES = (0xd020, 0xd120)  # 256 bytes per table
COMMANDS = (17, 18, 24, 25)
UNKNOWN = 63
MISSING, DENIED, PROTECTED = 0xc0000034, 0xc0000022, 0xc00000a2
NEXT = 0x3184
# Private Unicorn memory, separate from the existing board, PE and stack mappings.
DATA, IMPORTS = 0x4000000, 0x4010000
POOL = DATA + 0x400
PARENT, PARAMS = 0x104, 0x108  # opaque model handles, not guest addresses


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def inf_policy(path):
    """Static, deliberately narrow INF reader. Follow the service's AddReg, not any matching text."""
    raw = path.read_bytes()
    text = raw.decode('utf-16' if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig')
    # These Mocha INFs use unquoted comments and backslash continuation for binary rows.
    logical = re.sub(r'\\[ \t]*\r?\n', '', re.sub(r';[^\r\n]*', '', text))
    sections, section = {}, None
    for line in map(str.strip, logical.splitlines()):
        if line.startswith('[') and line.endswith(']'):
            section = sections.setdefault(line[1:-1].strip().casefold(), [])
        elif line and section is not None:
            section.append(line)

    def fields(row):
        return [v.strip() for v in next(csv.reader([row], skipinitialspace=True, strict=True))]

    def settings(section, key):
        rows = []
        for line in sections[section.casefold()]:
            name, sep, value = line.partition('=')
            if sep and name.strip().casefold() == key.casefold():
                rows.append(fields(value))
        return rows

    service = [row for row in settings('MochaSD3.NT.Services', 'AddService')
               if row[0].casefold() == 'mochasd3']
    check(len(service) == 1 and len(service[0]) == 3 and int(service[0][1], 0) == 2,
          'expected associated Mocha service in ' + str(path))
    values, has_parameters = {}, False
    canonical = {name.casefold(): name for name in NAMES}
    for refs in settings(service[0][2], 'AddReg'):
        for ref in refs:
            for line in sections[ref.casefold()]:
                row = fields(line)
                if len(row) < 2 or (row[0].casefold(), row[1].casefold()) != ('hkr', 'parameters'):
                    continue
                has_parameters = True
                name = canonical.get(row[2].casefold()) if len(row) >= 3 else None
                if name is None:
                    continue
                check(name not in values and len(row) > 4 and int(row[3], 0) == 1,
                      f'{path}: expected one ordinary REG_BINARY AddReg for {name}')
                check(all(re.fullmatch('[0-9a-fA-F]{2}', b) for b in row[4:]), f'{name}: invalid INF byte')
                data = bytes(int(b, 16) for b in row[4:])
                check(len(data) % 2 == 0 and len(set(data[::2])) * 2 == len(data),
                      f'{name}: expected complete, unique opcode/flag pairs')
                values[name] = data
    return digest(raw), has_parameters, values


class Loader:
    """Supply only the imported kernel APIs used by RVA 9ed4; all driver instructions stay intact."""

    def __init__(self, board, pe, has_parameters, values):
        self.h, self.base = board.h, board.base
        self.has_parameters, self.values = has_parameters, values
        self.opens, self.queries, self.closes, self.helpers, self.stores = [], [], [], [], []
        self.live = set()
        self.h.uc.mem_map(DATA, 0x1000)
        self.h.uc.mem_map(IMPORTS, 0x1000)
        methods = {name: getattr(self, name) for name in (
            'ExAllocatePoolWithTag', 'ExFreePoolWithTag', 'RtlQueryRegistryValuesEx',
            'RtlInitUnicodeString', 'ZwOpenKey', 'ZwQueryValueKey', 'ZwClose')}
        self.stubs = {}
        for dll in pe.DIRECTORY_ENTRY_IMPORT:
            for ent in dll.imports:
                name = ent.name.decode() if ent.name else None
                if name in methods:
                    stub = IMPORTS + len(self.stubs)*4
                    self.stubs[stub] = methods.pop(name)
                    self.h.uc.mem_write(stub, b'\x70\x47')  # bx lr
                    self.h.put(ent.address, stub | 1)       # resolve guest IAT, no file writes
        check(not methods, 'missing 15035 import')
        self.h.uc.hook_add(UC_HOOK_CODE, self.external, begin=IMPORTS, end=IMPORTS+0xfff)

    def external(self, uc, address, size, _):
        result = self.stubs[address](*(uc.reg_read(r) for r in ARG_REGS))
        uc.reg_write(arm.UC_ARM_REG_R0, result or 0)

    def wide(self, ptr):
        for size in range(0, 512, 2):
            if self.h.get(ptr+size, 2) == 0:
                return bytes(self.h.uc.mem_read(ptr, size)).decode('utf-16le')
        raise AssertionError('unterminated model input string')

    def string(self, desc):
        length, capacity, buf = struct.unpack('<HHI', self.h.uc.mem_read(desc, 8))
        check(length % 2 == 0 and length <= capacity, 'invalid UNICODE_STRING')
        return bytes(self.h.uc.mem_read(buf, length)).decode('utf-16le')

    def ExAllocatePoolWithTag(self, kind, length, tag, _):
        check((kind, length, tag) == (1, 0x2a0, 0x65476453), 'unexpected pool request')
        return POOL

    def ExFreePoolWithTag(self, ptr, tag, *_):
        check((ptr, tag) == (POOL, 0x65476453), 'unexpected pool free')

    def RtlQueryRegistryValuesEx(self, relative, path, query_table, context):
        check((relative, self.wide(path), query_table, context) == (0x80000001, r'Sdhost\Parameters', POOL, 0),
              'unexpected unrelated global defaults query')
        return MISSING  # modeled negative result; the actual 23-entry fallback runs

    def RtlInitUnicodeString(self, desc, buf, *_):
        n = len(self.wide(buf).encode('utf-16le'))
        self.h.uc.mem_write(desc, struct.pack('<HHI', n, n+2, buf))

    def ZwOpenKey(self, out, access, attrs, _):
        length, root, desc, flags, sd, qos = struct.unpack('<6I', self.h.uc.mem_read(attrs, 24))
        name = self.string(desc)
        check((length, access, flags, sd, qos) == (24, 0x20019, 0x240, 0, 0), 'not a read-only KEY_READ open')
        if root == 0:
            check(name == SERVICE, 'wrong absolute service key')
            handle = PARENT
        else:
            check(root == PARENT and root in self.live and name == 'Parameters', 'wrong relative Parameters key')
            handle = PARAMS if self.has_parameters else None
        self.opens.append((root, name, handle))
        if handle is None:
            return MISSING
        self.live.add(handle)
        self.h.put(out, handle)
        return 0

    def ZwQueryValueKey(self, handle, desc, info_class, out):
        name = self.string(desc)
        sp = self.h.uc.reg_read(arm.UC_ARM_REG_SP)
        caller = (self.h.uc.reg_read(arm.UC_ARM_REG_LR) & ~1) - self.base
        check(handle == PARAMS and handle in self.live and name in NAMES and
              (caller, info_class, self.h.get(sp)) == (0xa06c, 2, 0x210), 'wrong query call or buffer')
        data = self.values.get(name)
        self.queries.append((name, MISSING if data is None else 0))
        if data is None:
            return MISSING
        partial = struct.pack('<III', 0, 3, len(data)) + data  # KEY_VALUE_PARTIAL_INFORMATION, REG_BINARY
        check(len(partial) <= self.h.get(sp), 'policy does not fit original query buffer')
        self.h.uc.mem_write(out, partial)
        self.h.put(self.h.get(sp+4), len(partial))
        return 0

    def ZwClose(self, handle, *_):
        check(handle in self.live, 'closing a non-open key')
        self.live.remove(handle)
        self.closes.append(handle)

    def run(self):
        h, base = self.h, self.base
        start = base + TABLES[0]
        before = bytes(h.uc.mem_read(start, 512))
        check(before == bytes(512), 'expected two clean, zero-initialized PE tables')
        def helper(uc, addr, size, _):
            handle, ptr, dest = (uc.reg_read(r) for r in ARG_REGS[:3])
            self.helpers.append((handle, self.wide(ptr), dest-base))
        def store(uc, op, addr, size, value, _):
            self.stores.append((uc.reg_read(arm.UC_ARM_REG_PC)-base, addr-base, size, value))
        trace = h.uc.hook_add(UC_HOOK_MEM_WRITE, store, begin=start, end=start+511)
        enter = h.uc.hook_add(UC_HOOK_CODE, helper, begin=base+0xa038, end=base+0xa038)
        service = SERVICE.encode('utf-16le')
        h.uc.mem_write(DATA+0x20, service+b'\0\0')
        h.uc.mem_write(DATA, struct.pack('<HHI', len(service), len(service)+2, DATA+0x20))
        try:
            pc, status = invoke(self.h, base, 0x9ed4, (DATA, 0, 0, 0))
        finally:
            h.uc.hook_del(trace)
            h.uc.hook_del(enter)
        check((pc, status) == (STOP, 0) and not self.live, 'loader did not return normally and close its keys')
        check(self.opens == [(0, SERVICE, PARENT), (PARENT, 'Parameters', PARAMS if self.has_parameters else None)],
              'wrong service-to-Parameters open sequence')
        check(self.closes == ([PARAMS, PARENT] if self.has_parameters else [PARENT]), 'wrong close order')
        check(self.helpers == ([(PARAMS, name, table) for name, table in zip(NAMES, TABLES)] if self.has_parameters else []),
              'original helper received wrong value names or table addresses')
        check(self.queries == ([(n, 0 if n in self.values else MISSING) for n in NAMES] if self.has_parameters else []),
              'wrong original value queries')
        expected, stores = bytearray(before), []
        for name, table in zip(NAMES, TABLES):
            data = self.values.get(name, b'')
            for op, flags in zip(data[::2], data[1::2]):
                expected[table-TABLES[0]+op] = flags
                stores.append((0xa084, table+op, 1, flags))
        check(self.stores == stores, 'unexpected guest table store (instruction, destination, size or byte)')
        check(h.uc.mem_read(start, 512) == expected, 'one of 512 bytes differed; unknown entries must stay untouched')
        return {'Parameters': 'open' if self.has_parameters else 'not found',
                'queries': {n: f'0x{s:08X}' for n, s in self.queries}, 'strb_at_A084': len(self.stores),
                'stores_per_table': {n: sum(t <= s[1] < t+256 for s in self.stores) for n, t in zip(NAMES, TABLES)},
                'ordinary_flags': {op: f'0x{h.get(start+op, 1):02X}' for op in COMMANDS}}


def invoke(h, base, entry, args):
    h.uc.reg_write(arm.UC_ARM_REG_SP, STACK+0xb000)
    h.uc.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
    for r, v in zip(ARG_REGS, args):
        h.uc.reg_write(r, v)
    h.uc.emu_start((base+entry) | 1, STOP, count=8000)
    return h.uc.reg_read(arm.UC_ARM_REG_PC), h.uc.reg_read(arm.UC_ARM_REG_R0)


def classifier(board, op, table, cached, flags, expected):
    """Run the same live tables the loader populated. Stop before the first instruction of 3184."""
    h, base = board.h, board.base
    addr = base+TABLES[table]+op
    check(h.get(addr, 1) == flags, f'unexpected loaded byte for table {table}, opcode {op}')
    h.put(PORT_SLOT+0xae3, cached, 1)
    h.put(CHILD+0x98, 2)   # synthetic storage function class
    h.uc.mem_write(QUERY, bytes(0x50))
    h.put(QUERY+0x28, op, 1)
    for offset, value in [(0x2c, table), (0x30, REPLY), (0x34, 2), (0x38, 0x200), (0x40, REPLY)]:
        h.put(QUERY+offset, value)
    reads, callbacks = [], len(board.calls)
    io = (len(h.reads), len(h.writes))
    def lookup(uc, access, a, size, value, _):
        reads.append((a, size, uc.reg_read(arm.UC_ARM_REG_PC)-base))
    trace = h.uc.hook_add(UC_HOOK_MEM_READ, lookup, begin=base+TABLES[0], end=base+TABLES[1]+255)
    stop = h.uc.hook_add(UC_HOOK_CODE, lambda uc, *args: uc.emu_stop(), begin=base+NEXT, end=base+NEXT)
    try:
        pc, status = invoke(h, base, 0x1f00, (CHILD, QUERY, SCRATCH, 0))
    finally:
        h.uc.hook_del(stop)
        h.uc.hook_del(trace)
    check(reads == [(addr, 1, (0x1f1c, 0x1f2a)[table])], 'not exactly one load from the selected PE table')
    check(io == (len(h.reads), len(h.writes)), 'classifier accessed controller MMIO')
    calls = board.calls[callbacks:]
    check(calls == ([0x1f76] if flags & 1 and not cached else []), 'unexpected board WP callback trace')
    if expected == NEXT:
        check(pc == base+NEXT, f'expected pre-transfer boundary for opcode {op}')
        return 'reached 0x3184 (not executed)'
    check(pc == STOP and status == expected, f'opcode {op}: expected {expected:#x}, got PC {pc:#x}, R0 {status:#x}')
    return f'0x{status:08X}'


def report_path(path):
    # Evidence travels with a review ZIP; a home directory is not provenance.
    path = path.resolve()
    return path.relative_to(OUT.parent).as_posix() if path.is_relative_to(OUT.parent) else path.name


def run(port_path, v1_path, v2_path):
    raw = port_path.read_bytes()
    check(digest(raw) == PORT_SHA and digest((OUT/'mochasd3.sys').read_bytes()) == BOARD_SHA, 'unexpected binary hash')
    pe = pefile.PE(data=raw)
    check(pe.FILE_HEADER.Machine == 0x1c4, 'expected ARMNT image')
    old_sha, old_key, old = inf_policy(v1_path)
    new_sha, new_key, new = inf_policy(v2_path)
    if v1_path.resolve() == V1.resolve():
        check(old_sha == V1_SHA, 'original v1 package INF changed')
    check(not old_key and not old and new_key and set(new) == set(NAMES), 'expected v1 without Parameters and v2 with both values')
    check(all(UNKNOWN not in data[::2] for data in new.values()) and 17 not in new[NAMES[1]][::2],
          'expected CMD63, ACMD63 and ACMD17 to be absent, not merely specified with zero flags')
    results = {}
    for label, has_key, values in [('v1', False, old), ('v1_preexisting_empty_Parameters', True, old), ('v2', True, new)]:
        board = BoardPort(pe, PHOTO)  # fresh PE/global tables for each registry model
        result = results[label] = Loader(board, pe, has_key, values).run()
        ordinary = (1, 1, 5, 5) if values else (0, 0, 0, 0)
        for cached in (0, 1):
            result[f'ordinary_cached_wp_{cached}'] = {
                op: classifier(board, op, 0, cached, flags,
                               DENIED if not flags else PROTECTED if cached and op in (24, 25) else NEXT)
                for op, flags in zip(COMMANDS, ordinary)}
        result['unlisted_CMD63_ACMD63'] = [classifier(board, UNKNOWN, t, 0, 0, DENIED) for t in (0, 1)]
        if values:
            # Same opcode, different table: CMD17 permits vs ACMD17 absent;
            # cached WP rejects CMD25 (05) but does not reject ACMD25 (01).
            result['ACMD17_cached_wp_0'] = classifier(board, 17, 1, 0, 0, DENIED)
            result['ACMD25_cached_wp_1'] = classifier(board, 25, 1, 1, 1, NEXT)
        check(not board.h.writes and not board.h.fifo_out and not board.h.completed, 'unexpected board write or transfer')
    return {'status': 'PASS', 'sha256': {'sdport.sys': PORT_SHA, 'mochasd3.sys': BOARD_SHA,
                                         'v1_inf': old_sha, 'v2_inf': new_sha},
            'v1_inf': report_path(v1_path), 'v2_inf': report_path(v2_path), 'v2_REG_BINARY_bytes': {n: len(new[n]) for n in NAMES},
            'executed': '0x9ED4: open service then relative Parameters; 0xA038 → query at 0xA06A → pair stores at 0xA084; 0x1F00 classifier',
            'modeled': 'INF service AddReg statically resolved; supplied service UNICODE_STRING (caller 0xF526 not run), read-only kernel APIs, unrelated Sdhost global query returns not-found, synthetic client objects and cached WP.',
            'limit': 'The 0x3184 entry is a stop, not a successful transfer. No media, Windows registry, install, signing/CI, image, or board boot tested.',
            'cases': results}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sdport', type=Path, default=ORIGINALS/'sdport.sys', help='hash-pinned original 15035 ARMNT PE')
    p.add_argument('--v1-inf', type=Path, default=V1)
    p.add_argument('--v2-inf', '--inf', type=Path, default=V2, help='revised INF (default: generated cmd-policy-v2 package)')
    args = p.parse_args()
    if not args.v2_inf.is_file():
        p.error(f'{args.v2_inf} not found; pass --v2-inf PATH for an explicit source fixture (no package is generated)')
    print(json.dumps(run(args.sdport, args.v1_inf, args.v2_inf), indent=2))
