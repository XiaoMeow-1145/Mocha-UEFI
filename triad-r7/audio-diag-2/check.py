#!/usr/bin/python3 -B
"""Host-only checks of the second unsigned diagnostic link, and a decoder for its records.
Signs, installs and boots nothing."""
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
sys.path.insert(0, str(ROOT / 'triad-r7/audio-contract'))

from unicorn import UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1

DIAG1 = ('audio-diag-1', '4938667864e588c498c9e72f5e2f263c26b3fc7102a14feac39396bb196531f8')
NEW = ('audio-diag-2', '53bdfdfb8f15842592dd7165a30a24b5c8d3a3ad858f09f0f1aaba680c70edc3')
D1_CHECK = 'triad-r7/audio-diag-1/check.py'
D1_PIN = 'b54b813c82e50f97bb1a3fe156d1543ce971e4cea32980b31a686b04e5cb53f7'
OLD_BYTES, RECORD_BYTES = 264, 264 + 4 * 22
BUS_NAMES = ('car_010_before', 'car_004_before', 'pin_i2c1_a_before', 'pin_i2c1_b_before', 'gpio_c_before',
             'car_124_before', 'i2c_00', 'i2c_1c', 'i2c_68', 'i2c_64', 'i2c_6c', 'i2c_8c', 'i2c_5c', 'i2c_60',
             'i2c_20', 'i2c_1c_after_1ms', 'i2c_1c_after_11ms', 'i2c_1c_after_111ms', 'car_010_after', 'car_004_after')
PATHS = {0: 'not recorded', 1: 'the shared event could not be created', 2: 'waiting for the shared event failed',
         3: 'controller register 0x1c bit 8 (busy) was set', 4: 'configuration load timed out',
         5: 'FIFO flush timed out', 6: 'entered'}
BUS, EVENT, BUSY, WAIT_TIMEOUT = 7, 0x02001000, 0x80000011, 0x102


def load_d1():
    path = ROOT / D1_CHECK
    if sha256(path.read_bytes()).hexdigest() != D1_PIN:
        raise ValueError('unexpected ' + D1_CHECK)
    spec = importlib.util.spec_from_file_location('diag1_check', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def decode(raw, d1=None):
    """One 352-byte record -> named fields. Register meanings are not interpreted here."""
    d1 = d1 or load_d1()
    if len(raw) != RECORD_BYTES or raw[:4] != b'MDG2':
        raise ValueError('not a second-version MochaAud diagnostic record')
    original, size = ORIGINAL_DECODE or d1.decode, d1.RECORD_BYTES
    d1.RECORD_BYTES = OLD_BYTES            # the first 264 bytes keep the first version's layout
    try:
        out = original(b'MDG1' + raw[4:OLD_BYTES])
    finally:
        d1.RECORD_BYTES = size
    words = struct.unpack('<22I', raw[OLD_BYTES:])
    out['bus_entry'] = dict(path=words[0], path_meaning=PATHS.get(words[0], '?'), wait_status='0x%08x' % words[1],
                            registers={n: '0x%08x' % v for n, v in zip(BUS_NAMES, words[2:])})
    return out


ORIGINAL_DECODE = None


def bus_cases(d1, boot, links, layout):
    """Run the linked MochaBusEnter of both links on the same inputs."""

    class Machine(d1.Machine):
        def __init__(self, link):
            super().__init__(link, layout)
            self.trace, self.kernel, self.pending, self.wait, self.clear_after = [], [], 0, 0, None
            self.delays = 0
            self.u.hook_add(UC_HOOK_MEM_WRITE, self.traced, begin=d1.MMIO, end=d1.MMIO + 0x1000 * d1.REGIONS - 1)

        def reg(self, region, offset, value):
            self.u.mem_write(d1.MMIO + region * 0x1000 + offset, struct.pack('<I', value))

        def traced(self, u, access, address, size, value, user):
            self.trace.append((address - d1.MMIO, value & 0xffffffff))
            if address - d1.MMIO in (BUS * 0x1000 + 0x8c, BUS * 0x1000 + 0x5c):
                self.pending = address          # self-clearing controller bits

        def code(self, u, address, size, user):
            if self.pending:
                u.mem_write(self.pending, b'\0\0\0\0')
                self.pending = 0
            if address == d1.STOP:
                u.emu_stop()
                return
            name = self.names.get(address)
            if name in ('RtlCreateRegistryKey', 'RtlWriteRegistryValue'):
                return super().code(u, address, size, user)
            result = 0
            if name == 'KeWaitForSingleObject':
                boot.need(u.reg_read(UC_ARM_REG_R0) == EVENT, 'wait on something else')
                result = self.wait
            elif name == 'KeSetEvent':
                boot.need(u.reg_read(UC_ARM_REG_R0) == EVENT, 'release of something else')
            elif name == 'KeDelayExecutionThread':
                self.delays += 1
                if self.clear_after == self.delays:
                    self.reg(BUS, 0x1c, 0)
            elif name == 'IoCreateSynchronizationEvent':
                result = 0
            elif name not in ('KeStallExecutionProcessor', 'RtlInitUnicodeString'):
                raise ValueError('unexpected kernel call %r' % name)
            if name != 'KeStallExecutionProcessor':
                self.kernel.append(name)
            u.reg_write(UC_ARM_REG_R0, result)

    def enter(link, *, lock=EVENT, wait=0, busy=None, clear_after=None):
        m = Machine(link)
        m.u.mem_write(d1.HW + 13 * 4, struct.pack('<I', lock))
        m.wait, m.clear_after = wait, clear_after
        if busy is not None:
            m.reg(BUS, 0x1c, busy)
        if 'MochaDiagBegin' in m.fn:
            m.call('MochaDiagBegin')
        m.call('MochaBusEnter', d1.HW)
        status = m.u.reg_read(UC_ARM_REG_R0)
        record = None
        if link is links['new']:
            m.registry = []
            m.board(carBytes=0x500)
            m.call('MochaDiagSave', d1.HW, 1, 3, status)
            record = decode([e for e in m.registry if e[0] == 'write'][0][5], d1)['bus_entry']
        return status, m.trace, m.kernel, record

    out = {}
    for label, args, want_status, want_path in [
            ('entered', {}, 0, 6),
            ('busy_stays', dict(busy=0x100), BUSY, 3),
            ('busy_clears_after_first_delay', dict(busy=0x100, clear_after=1), BUSY, 3),
            ('wait_times_out', dict(wait=WAIT_TIMEOUT), BUSY, 2),
            ('event_cannot_be_created', dict(lock=0), 0xc00000a3, 1)]:
        old = enter(links['old'], **args)
        new = enter(links['new'], **args)
        boot.need(old[0] == new[0] == want_status, label + ': status')
        boot.need(old[1] == new[1], label + ': device register writes differ from the previous link')
        strip = lambda calls: [c for c in calls if c != 'KeDelayExecutionThread']
        boot.need(strip(old[2]) == strip(new[2]), label + ': kernel calls differ beyond the read-only delays')
        record = new[3]
        boot.need(record['path'] == want_path, label + ': path %r' % record)
        out[label] = dict(status='0x%08x' % new[0], register_writes=len(new[1]), record=record)
    r = out['entered']['record']['registers']
    boot.need(r['car_010_before'] == '0x5a000010' and r['pin_i2c1_b_before'] == '0x5a030004' and
              r['i2c_1c'] == '0x5a07001c' and r['i2c_20'] == '0x5a070020' and r['car_004_after'] == '0x5a000004',
              'values land in the wrong slot')
    boot.need(out['busy_stays']['record']['registers']['i2c_1c_after_111ms'] == '0x00000100' and
              out['busy_clears_after_first_delay']['record']['registers']['i2c_1c_after_1ms'] == '0x00000000',
              'busy follow-up reads')
    boot.need(out['wait_times_out']['register_writes'] == 0 and
              out['wait_times_out']['record']['wait_status'] == '0x00000102', 'wait failure')
    return out


def run():
    global ORIGINAL_DECODE
    d1 = load_d1()
    boot = d1.helper('triad-r7/audio-boot-start/check.py')
    old, new = boot.load(*DIAG1), boot.load(*NEW)
    boot.need(sorted(old['imports']) == sorted(new['imports']), 'import set changed')
    boot.need((new['folder'] / 'unsigned/MochaAud.inf').read_bytes() ==
              (old['folder'] / 'unsigned/MochaAud.inf').read_bytes(), 'INF changed')
    layout = json.loads((new['folder'] / 'arm-layout.json').read_text())
    # Reuse the first version's record and lifecycle checks on the longer record.
    ORIGINAL_DECODE = d1.decode
    d1.RECORD_BYTES = RECORD_BYTES
    d1.decode = lambda raw: decode(raw, d1)
    records = d1.records(boot, new, layout)
    for case in records.values():
        boot.need(case['record']['bus_entry']['path'] == 0, 'bus entry recorded without a bus entry')
    return dict(
        links=dict(previous=dict(directory='build/windows-triad-r7/' + DIAG1[0], sys_sha256=DIAG1[1]),
                   new=dict(directory='build/windows-triad-r7/' + NEW[0], sys_sha256=NEW[1],
                            map_sha256=new['report']['map_sha256'], bytes=len(new['blob']), signed=False,
                            imports=len(new['imports']), sources=new['report']['sources'])),
        patch={'triad-r7/audio-diag-2/diag2.patch': boot.digest(HERE / 'diag2.patch')},
        record=dict(bytes=RECORD_BYTES, bus_entry_registers=BUS_NAMES, bus_entry_paths={str(k): v for k, v in PATHS.items()}),
        bus_entry=bus_cases(d1, boot, dict(old=old, new=new), layout),
        records={k: dict(i2c_reads=v['i2c_reads'], registry_values=v['registry_values']) for k, v in records.items()},
        lifecycle=d1.lifecycle(boot, new),
        limits='Host only. MochaBusEnter, the diagnostic routines and the lifecycle paths run as ARM code in Unicorn; '
               'kernel calls, registers, I2C reads, DMA, codec and amplifiers are modelled. Not signed, not '
               'installed, never loaded by Windows.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--write', action='store_true', help='create receipt.json')
    mode.add_argument('--verify', action='store_true', help='compare a fresh run with receipt.json')
    args = cli.parse_args()
    text = (json.dumps(run(), indent=2, sort_keys=True) + '\n').encode('ascii')
    receipt = HERE / 'receipt.json'
    if args.verify:
        if receipt.read_bytes() != text:
            raise ValueError('fresh result differs from receipt.json')
        print('verify OK:', sha256(text).hexdigest())
    else:
        receipt.write_bytes(text)
        print('wrote receipt.json:', sha256(text).hexdigest())
