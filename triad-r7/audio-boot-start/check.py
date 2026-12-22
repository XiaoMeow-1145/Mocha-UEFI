#!/usr/bin/python3 -B
"""Host-only checks of the unsigned boot-start link. Signs, installs and boots nothing."""
import argparse
import importlib.util
import json
import struct
import sys
from hashlib import sha256
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILDS = ROOT / 'build/windows-triad-r7'
sys.path.insert(0, str(ROOT / 'triad-r7/audio-contract'))

import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

LATCH = ('audio-buffer-latch-1', '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35')
NEW = ('audio-boot-start-1', 'cd4e6c5c9933d82e3c7f4fb856c1a55c3e8c84263eb51c64200346696c28410a')
LAYOUT = '0f63ea7d2b1f7f6275c5625a49a649d89081e7134881efa913d1b2574d6ba1f8'
NAME = '\\BaseNamedObjects\\MochaI2C1BusV1'
NOT_READY, NO_RESOURCES = 0xc00000a3, 0xc000009a
BUS_LOCK, BUS_HANDLE, REGIONS = 13 * 4, 14 * 4, 13   # busLock follows regs[RegionCount]
STUB, HW, STACK, MMIO, STOP = 0x01000000, 0x02000000, 0x03000000, 0x04000000, 0x01000f00
EVENT, HANDLE = 0x02001000, 0x1234


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def load(directory, pin):
    folder = BUILDS / directory
    blob = (folder / 'unsigned/MochaAud.sys').read_bytes()
    report = json.loads((folder / 'build.json').read_text())
    need(sha256(blob).hexdigest() == pin == report['sys_sha256'] and
         digest(folder / 'MochaAud.map') == report['map_sha256'] and
         digest(folder / 'arm-layout.json') == LAYOUT, directory + ': unexpected SYS, MAP or layout')
    pe = pefile.PE(data=blob)
    need(pe.FILE_HEADER.Machine == 0x1c4 and pe.OPTIONAL_HEADER.Subsystem == 1, 'expected native ARMNT')
    sig = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    need((sig.VirtualAddress, sig.Size) == (0, 0), directory + ': expected an unsigned link')
    functions = {}
    for line in (folder / 'MochaAud.map').read_text('ascii').splitlines():
        cols = line.split()
        if len(cols) >= 5 and cols[0].startswith('0001:') and cols[3] == 'f':
            functions[int(cols[2], 16)] = cols[1]
    imports = {imp.name.decode(): imp.address for table in pe.DIRECTORY_ENTRY_IMPORT for imp in table.imports}
    return dict(pe=pe, blob=blob, functions=functions, imports=imports, report=report, folder=folder)


def users(link, name):
    """Functions whose literal pool holds the address of one import slot."""
    pe, slot = link['pe'], link['imports'][name]
    text = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
    base = pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
    code = text.get_data()[:text.Misc_VirtualSize]
    starts = sorted(link['functions'])
    found = set()
    for offset in range(0, len(code) - 3, 2):
        if struct.unpack_from('<I', code, offset)[0] == slot:
            found.add(link['functions'][max(s for s in starts if s <= base + offset)])
    need(found, 'no code refers to ' + name)
    return sorted(found)


class Bus:
    """Run the linked MochaBusEnter with only the kernel boundary and registers modelled."""

    def __init__(self, link, create_result):
        pe = link['pe']
        self.u = u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        base = pe.OPTIONAL_HEADER.ImageBase
        image = pe.get_memory_mapped_image()
        u.mem_map(base, (len(image) + 0xfff) & ~0xfff)
        u.mem_write(base, image)
        for start in (STUB, HW, STACK):
            u.mem_map(start, 0x10000)
        u.mem_map(MMIO, 0x1000 * REGIONS)
        u.mem_write(STUB, b'\x70\x47' * 0x800)
        self.names = {}
        for i, (name, slot) in enumerate(sorted(link['imports'].items())):
            self.names[STUB + i * 2] = name
            u.mem_write(slot, struct.pack('<I', STUB + i * 2 | 1))
        for region in range(REGIONS):
            u.mem_write(HW + region * 4, struct.pack('<I', MMIO + region * 0x1000))
        self.entry = next(a for a, n in link['functions'].items() if n == 'MochaBusEnter')
        self.create_result, self.calls, self.writes = create_result, [], 0
        u.hook_add(UC_HOOK_CODE, self.code, begin=STUB, end=STUB + 0x1000)
        u.hook_add(UC_HOOK_MEM_WRITE, self.write, begin=MMIO, end=MMIO + 0x1000 * REGIONS - 1)

    def word(self, address):
        return struct.unpack('<I', self.u.mem_read(address, 4))[0]

    def write(self, u, access, address, size, value, user):
        self.writes += 1
        # Self-clearing controller bits: config load (0x8c) and FIFO flush (0x5c).
        if address - MMIO in (7 * 0x1000 + 0x8c, 7 * 0x1000 + 0x5c):
            self.pending = address

    def code(self, u, address, size, user):
        if getattr(self, 'pending', 0):
            u.mem_write(self.pending, b'\0\0\0\0')
            self.pending = 0
        if address == STOP:
            u.emu_stop()
            return
        name = self.names.get(address)
        need(name is not None, 'unexpected jump into stubs')
        a, b = u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)
        result = 0
        if name == 'RtlInitUnicodeString':
            text = b''
            while not text.endswith(b'\0\0') or len(text) % 2:
                text += bytes(u.mem_read(b + len(text), 1))
            u.mem_write(a, struct.pack('<HHI', len(text) - 2, len(text), b))
            self.calls.append(name)
        elif name == 'IoCreateSynchronizationEvent':
            length, _, buffer = struct.unpack('<HHI', u.mem_read(a, 8))
            need(bytes(u.mem_read(buffer, length)).decode('utf-16le') == NAME, 'wrong shared event name')
            need(b == HW + BUS_HANDLE, 'handle is not stored in the board')
            self.calls.append(name)
            result = self.create_result
            if result:
                u.mem_write(b, struct.pack('<I', HANDLE))
        elif name == 'KeWaitForSingleObject':
            need(a == EVENT, 'wait on something other than the shared event')
            self.calls.append(name)
        elif name == 'KeSetEvent':
            need(a == EVENT, 'release of something other than the shared event')
            self.calls.append(name)
        elif name != 'KeStallExecutionProcessor':
            raise ValueError('unexpected kernel call ' + name)
        u.reg_write(UC_ARM_REG_R0, result)

    def enter(self):
        u = self.u
        self.pending = 0
        u.reg_write(UC_ARM_REG_SP, STACK + 0x8000)
        u.reg_write(UC_ARM_REG_LR, STOP | 1)
        u.reg_write(UC_ARM_REG_R0, HW)
        u.emu_start(self.entry | 1, 0, count=200000)
        need(u.reg_read(UC_ARM_REG_PC) == STOP, 'MochaBusEnter did not return')
        calls, writes = self.calls, self.writes
        self.calls, self.writes = [], 0
        return dict(status=hex(u.reg_read(UC_ARM_REG_R0)), kernel_calls=calls, register_writes=writes,
                    busLock=hex(self.word(HW + BUS_LOCK)), busHandle=hex(self.word(HW + BUS_HANDLE)))


def lifecycle(new):
    """Replay the 8 buffer-latch lifecycle cases on the new link; they must not change."""
    path = ROOT / 'triad-r7/audio-buffer-latch/lifecycle.py'
    need(digest(path) == LIFECYCLE_PY, 'unexpected lifecycle.py')
    spec = importlib.util.spec_from_file_location('latch_lifecycle', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ARMS['candidate'] = (NEW[0], NEW[1], new['report']['map_sha256'])
    fresh = mod.run()['arms']['candidate']
    recorded = json.loads((path.parent / 'lifecycle.json').read_text())['arms']['candidate']
    need(fresh['cases'] == recorded['cases'], 'lifecycle behaviour changed')
    need(fresh['resolved_imports'] == recorded['resolved_imports'], 'import set changed')
    return dict(cases=len(fresh['cases']), identical_to='triad-r7/audio-buffer-latch/lifecycle.json candidate',
                resolved_imports=sum(map(len, fresh['resolved_imports'].values())))


LIFECYCLE_PY = 'dce25942abd3ff69dc7080409886944f240ca3a9d245553383f5412a0c017ed5'


def run():
    need(__debug__, 'run with assertions enabled')
    latch, new = load(*LATCH), load(*NEW)
    need(sorted(latch['imports']) == sorted(new['imports']), 'import names changed')
    need((new['folder'] / 'unsigned/MochaAud.inf').read_bytes() ==
         (latch['folder'] / 'unsigned/MochaAud.inf').read_bytes(), 'INF changed')
    static = {label: users(link, 'IoCreateSynchronizationEvent') for label, link in (('latch', latch), ('new', new))}
    need(static == dict(latch=['MochaBoardOpen'], new=['MochaBusEnter']), 'unexpected users of the event API: %r' % static)

    absent = Bus(new, 0)
    first_absent = absent.enter()
    need(first_absent == dict(status=hex(NOT_READY), kernel_calls=['RtlInitUnicodeString', 'IoCreateSynchronizationEvent'],
                              register_writes=0, busLock='0x0', busHandle='0x0'), 'directory-absent case: %r' % first_absent)
    absent.create_result = EVENT       # the directory exists on a later attempt
    later = absent.enter()
    need(later['status'] == '0x0' and later['busLock'] == hex(EVENT) and later['busHandle'] == hex(HANDLE) and
         later['kernel_calls'] == ['RtlInitUnicodeString', 'IoCreateSynchronizationEvent', 'KeWaitForSingleObject'] and
         later['register_writes'] > 0, 'later-attempt case: %r' % later)
    again = absent.enter()
    need(again['status'] == '0x0' and again['kernel_calls'] == ['KeWaitForSingleObject'], 'second entry: %r' % again)

    return dict(
        links=dict(latch=dict(directory='build/windows-triad-r7/' + LATCH[0], sys_sha256=LATCH[1]),
                   new=dict(directory='build/windows-triad-r7/' + NEW[0], sys_sha256=NEW[1],
                            map_sha256=new['report']['map_sha256'], bytes=len(new['blob']), signed=False,
                            sources=new['report']['sources'])),
        board_layout_sha256=LAYOUT,
        patches={p: digest(ROOT / p) for p in ('triad-r7/audio-buffer-latch/cleanup.patch',
                                               'triad-r7/audio-boot-start/boot-start.patch')},
        event_api_users=static,
        bus_enter=dict(directory_absent=first_absent, later_attempt=later, second_entry=again),
        lifecycle=lifecycle(new),
        limits='Host only. ARM code of MochaBusEnter and the lifecycle paths runs in Unicorn; kernel calls, registers, '
               'DMA, codec and amplifiers are modelled. MochaBoardOpen itself was not executed here. Not signed, not '
               'installed, never loaded by Windows, no sound.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--write', action='store_true', help='create receipt.json')
    mode.add_argument('--verify', action='store_true', help='compare a fresh run with receipt.json')
    args = cli.parse_args()
    text = (json.dumps(run(), indent=2, sort_keys=True) + '\n').encode('ascii')
    receipt = HERE / 'receipt.json'
    if args.verify:
        need(receipt.read_bytes() == text, 'fresh result differs from receipt.json')
        print('verify OK:', sha256(text).hexdigest())
    else:
        receipt.write_bytes(text)
        print('wrote receipt.json:', sha256(text).hexdigest())
