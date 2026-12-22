#!/usr/bin/python3 -B
"""Host-only checks of the unsigned diagnostic link, and a decoder for its records.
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

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

BOOT = ('audio-boot-start-1', 'cd4e6c5c9933d82e3c7f4fb856c1a55c3e8c84263eb51c64200346696c28410a')
NEW = ('audio-diag-1', '4938667864e588c498c9e72f5e2f263c26b3fc7102a14feac39396bb196531f8')
PINS = {'triad-r7/audio-boot-start/check.py': 'dd51db6288bf8dd1e68010622acc83885a65305f57385e00fca475620b2da02e',
        'triad-r7/audio-buffer-latch/lifecycle.py': 'dce25942abd3ff69dc7080409886944f240ca3a9d245553383f5412a0c017ed5'}
ADDED = {'RtlCreateRegistryKey', 'RtlWriteRegistryValue'}
STUB, HW, STACK, MMIO, STOP = 0x01000000, 0x02000000, 0x03000000, 0x04000000, 0x01000f00
REGIONS = 13
CAR, DMA_GLOBAL, DMA_CHANNEL, APBIF, I2S_ROUTE, I2S = 0, 8, 9, 10, 11, 12
TIMEOUT = 0xc00000b5

# Record layout written by MochaDiagSave (all little-endian ULONG).
HEAD = ('magic', 'seq', 'next', 'status', 'step', 'flags', 'failFile', 'failLine', 'failStatus',
        'ioAddr', 'ioReg', 'ioGot', 'ioMask', 'ioWant', 'progressBytes', 'progress100ns', 'quiet', 'snaps')
RT_REGS = (0xfe, 0xff, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x70, 0x73, 0x80, 0x81, 0x82, 0xfa)
AMP_REGS = (0, 3, 4, 6, 9, 0x0a, 0x80)
CAR_REGS = (0x10, 0x360, 0x1d8, 0x3d0, 0x3ec, 0x49c, 0x4a0)
SNAP_NAMES = (['codec_%02x' % r for r in RT_REGS] + ['left_%02x' % r for r in AMP_REGS] +
              ['right_%02x' % r for r in AMP_REGS] + ['car_%03x' % r for r in CAR_REGS] +
              ['apbif_00', 'apbif_08', 'apbif_14', 'dma_global_00', 'dma_ch0_00', 'dma_ch0_04', 'dma_ch0_24',
               'route_00', 'i2s_00', 'i2s_08', 'i2s_14'])
RECORD_BYTES = 4 * (len(HEAD) + 48)
STEPS = {0: 'before the bus was requested', 1: 'take the shared I2C1 lock and set up the bus',
         2: 'check the audio clocks/paths are free', 3: 'identify both amplifiers and park them',
         4: 'turn on SoC audio clocks and routing', 5: 'codec on, then prepare both amplifiers',
         6: 'start I2S, APBIF and DMA', 7: 'resume after pause', 8: 'measure DMA progress at 48 kHz',
         9: 'enable and unmute both amplifiers', 10: 'RUN completed',
         20: 'monitor: DMA progress', 21: 'monitor: take the bus', 22: 'monitor: amplifier check'}
FILES = {0: '?', 1: 'board.c', 2: 'codec.c', 3: 'tegra.c'}


def decode(raw):
    """Turn one saved record into named fields. Meaning of chip registers is not interpreted here."""
    if len(raw) != RECORD_BYTES:
        raise ValueError('record has %d bytes, expected %d' % (len(raw), RECORD_BYTES))
    words = struct.unpack('<%dI' % (len(raw) // 4), raw)
    head = dict(zip(HEAD, words))
    if head['magic'] != 0x3147444d or head['snaps'] not in (0, len(SNAP_NAMES)):
        raise ValueError('not a MochaAud diagnostic record')
    flags = head['flags']
    out = dict(seq=head['seq'], requested_state=head['next'], status='0x%08x' % head['status'],
               step=head['step'], step_meaning=STEPS.get(head['step'], '?'),
               board=dict(state=flags & 0xff, started=bool(flags & 0x100), running=bool(flags & 0x200),
                          codecOn=bool(flags & 0x400), socOn=bool(flags & 0x800), fault=bool(flags & 0x1000),
                          touchedAmps=flags >> 16 & 0xf, validAmps=flags >> 20 & 0xf),
               first_failure=None, failed_compare=None,
               progress=dict(bytes=head['progressBytes'], interval_100ns=head['progress100ns']))
    if head['failLine']:
        out['first_failure'] = dict(file=FILES.get(head['failFile'], '?'), line=head['failLine'],
                                    status='0x%08x' % head['failStatus'])
    if head['ioAddr']:
        out['failed_compare'] = dict(i2c_address='0x%02x' % head['ioAddr'], register='0x%02x' % head['ioReg'],
                                     got='0x%04x' % head['ioGot'], mask='0x%04x' % head['ioMask'],
                                     wanted='0x%04x' % head['ioWant'])
    snap = words[len(HEAD):len(HEAD) + head['snaps']]
    out['snapshot'] = {name: '0x%08x' % value for name, value in zip(SNAP_NAMES, snap)}
    return out


def helper(relative):
    path = ROOT / relative
    if sha256(path.read_bytes()).hexdigest() != PINS[relative]:
        raise ValueError('unexpected helper ' + relative)
    spec = importlib.util.spec_from_file_location(path.stem + '_pinned', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Machine:
    """Linked diagnostic functions with the kernel boundary, I2C read and registers modelled."""

    def __init__(self, link, layout):
        pe = link['pe']
        self.layout = layout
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
            for offset in range(0, 0x600, 4):       # every register reads back as its own location
                u.mem_write(MMIO + region * 0x1000 + offset, struct.pack('<I', 0x5a000000 | region << 16 | offset))
        self.fn = {name: address for address, name in link['functions'].items()}
        self.bus_get = self.fn['MochaBusGet']
        self.dead, self.i2c_reads, self.mmio_writes, self.registry = set(), [], 0, []
        u.hook_add(UC_HOOK_CODE, self.code, begin=STUB, end=STUB + 0x1000)
        u.hook_add(UC_HOOK_CODE, self.i2c, begin=self.bus_get, end=self.bus_get)
        u.hook_add(UC_HOOK_MEM_WRITE, self.wrote, begin=MMIO, end=MMIO + 0x1000 * REGIONS - 1)

    def wrote(self, *_):
        self.mmio_writes += 1

    def wide(self, address):
        text = b''
        while not text.endswith(b'\0\0') or len(text) % 2:
            text += bytes(self.u.mem_read(address + len(text), 1))
        return text[:-2].decode('utf-16le')

    def i2c(self, u, address, size, user):
        addr, reg = u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2)
        out = u.reg_read(UC_ARM_REG_R3)
        length = struct.unpack('<I', u.mem_read(u.reg_read(UC_ARM_REG_SP), 4))[0]
        if u.reg_read(UC_ARM_REG_R0) != HW or length != 2:
            raise ValueError('unexpected I2C read shape')
        self.i2c_reads.append((addr, reg))
        if addr in self.dead:
            u.reg_write(UC_ARM_REG_R0, TIMEOUT)
        else:
            u.mem_write(out, bytes([addr, reg]))     # value = address:register
            u.reg_write(UC_ARM_REG_R0, 0)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def code(self, u, address, size, user):
        if address == STOP:
            u.emu_stop()
            return
        name = self.names.get(address)
        r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        if name == 'RtlCreateRegistryKey':
            self.registry.append(('create', r[0], self.wide(r[1])))
        elif name == 'RtlWriteRegistryValue':
            sp = u.reg_read(UC_ARM_REG_SP)
            data, length = struct.unpack('<II', u.mem_read(sp, 8))
            self.registry.append(('write', r[0], self.wide(r[1]), self.wide(r[2]), r[3], bytes(u.mem_read(data, length))))
        else:
            raise ValueError('unexpected kernel call %r' % name)
        u.reg_write(UC_ARM_REG_R0, 0)

    def board(self, **fields):
        for name, value in fields.items():
            width = 4 if name == 'carBytes' else 1
            self.u.mem_write(HW + self.layout[name], value.to_bytes(width, 'little'))

    def call(self, name, *args):
        u = self.u
        u.reg_write(UC_ARM_REG_SP, STACK + 0x8000)
        u.reg_write(UC_ARM_REG_LR, STOP | 1)
        for reg, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), (*args, 0, 0, 0, 0)):
            u.reg_write(reg, value)
        u.emu_start(self.fn[name] | 1, 0, count=400000)
        if u.reg_read(UC_ARM_REG_PC) != STOP:
            raise ValueError(name + ' did not return')


def records(boot, new, layout):
    need = boot.need
    cases = {}

    def scenario(label, status, clocked, dead=(), **fields):
        m = Machine(new, layout)
        m.dead = set(dead)
        m.board(carBytes=0x500, **fields)
        m.call('MochaDiagBegin')
        m.call('MochaDiagFail', 2, 123, TIMEOUT)
        m.call('MochaDiagFail', 3, 456, 0xc0000001)       # only the first failure is kept
        m.call('MochaDiagSnapshot', HW, int(clocked))
        m.call('MochaDiagSave', HW, 1, 3, status)
        m.call('MochaDiagSave', HW, 1, 3, status)
        need(m.mmio_writes == 0, label + ': diagnostics wrote a device register')
        writes = [e for e in m.registry if e[0] == 'write']
        creates = [e for e in m.registry if e[0] == 'create']
        need(all(e[1:] == (1, 'MochaAud\\Diag') for e in creates) and len(creates) == 2, label + ': key')
        need(all(e[1:3] == (1, 'MochaAud\\Diag') and e[4] == 3 and len(e[5]) == RECORD_BYTES for e in writes),
             label + ': value shape')
        names = [e[3] for e in writes]
        need(names == (['LastRun', 'FirstFail', 'LastRun'] if status else ['LastRun', 'LastRun']), label + ': %r' % names)
        first, last = decode(writes[0][5]), decode(writes[-1][5])
        need((first['seq'], last['seq']) == (1, 2), label + ': sequence')
        need(first['first_failure'] == dict(file='codec.c', line=123, status='0xc00000b5'), label + ': first failure')
        cases[label] = dict(i2c_reads=len(m.i2c_reads), registry_values=names, record=first)
        return first, m

    ok, m = scenario('run_ok', 0, True, socOn=1, started=1, running=1, codecOn=1)
    snap = ok['snapshot']
    need(len(snap) == len(SNAP_NAMES) == 46 and len(m.i2c_reads) == 28, 'snapshot size')
    need(snap['codec_fe'] == '0x00001cfe' and snap['left_00'] == '0x00003400' and snap['right_80'] == '0x00003780',
         'I2C values land in the wrong slot')
    need(snap['car_49c'] == '0x5a00049c' and snap['apbif_08'] == '0x5a0a0008' and snap['dma_ch0_24'] == '0x5a090024'
         and snap['i2s_14'] == '0x5a0c0014' and snap['route_00'] == '0x5a0b0000', 'register values land in the wrong slot')
    need(ok['board'] == dict(state=0, started=True, running=True, codecOn=True, socOn=True, fault=False,
                             touchedAmps=0, validAmps=0), 'flags')

    stalled, _ = scenario('engine_on_clock_unknown', TIMEOUT, False, socOn=1, started=1)
    need(stalled['snapshot']['i2s_00'] == '0xdead0003' and stalled['snapshot']['apbif_00'] == '0x5a0a0000',
         'I2S must not be read without a measured clock')
    off, _ = scenario('engine_off', TIMEOUT, False)
    need(off['snapshot']['apbif_00'] == off['snapshot']['dma_ch0_00'] == '0xdead0002' and
         off['snapshot']['i2s_00'] == '0xdead0003' and off['snapshot']['car_010'] == '0x5a000010',
         'audio registers must not be read before the engine is on')
    lost, m = scenario('left_amplifier_silent', TIMEOUT, False, dead=(0x34,))
    need(lost['snapshot']['left_00'] == '0xbad000b5' and lost['snapshot']['left_80'] == '0xdead0000' and
         lost['snapshot']['right_00'] == '0x00003700' and len(m.i2c_reads) == 22,
         'one silent chip must cost one read and not hide the other')
    return cases


def lifecycle(boot, new):
    """The buffer-latch lifecycle cases, with the two diagnostic output routines replaced by no-ops."""
    mod = helper('triad-r7/audio-buffer-latch/lifecycle.py')
    recorded = json.loads((ROOT / 'triad-r7/audio-buffer-latch/lifecycle.json').read_text())['arms']['candidate']
    symbols = (new['folder'] / 'MochaAud.map').read_text('ascii').replace('\r\n', '\n')
    image = mod.DriverImage(new['blob'])
    layout = json.loads((new['folder'] / 'arm-layout.json').read_text())
    quiet = {mod.map_address(symbols, name, image, 'codec.obj'): name for name in ('MochaDiagSnapshot', 'MochaDiagSave')}
    seen = []

    class Playback(mod.Playback):
        def __init__(self, *args):
            super().__init__(*args)
            self.targets.update(quiet)

        def api(self, name, a, b, c, d, e, f):
            if name in quiet.values():
                seen.append(name)
                return 0
            if name in ADDED:
                raise ValueError('registry call escaped the stub')
            return super().api(name, a, b, c, d, e, f)

    def play():
        return Playback(image, symbols, layout)

    cases = {}
    for d3 in (False, True):
        for destroy in (False, True):
            name = ('D3' if d3 else 'D0') + ('_destructor' if destroy else '_free')
            cases[name] = mod.stalled_release(play(), True, d3, destroy)
    cases['unpowered_STOP'] = mod.suspended_stop(play())
    for name, failures in [('healthy_active_free', 0), ('one_failed_active_free', 1), ('failed_active_free', 2)]:
        cases[name] = mod.active_release(play(), True, failures)
    boot.need(cases == recorded['cases'], 'lifecycle behaviour changed')
    boot.need(seen.count('MochaDiagSave') > 8 and 'MochaDiagSnapshot' in seen, 'diagnostic hooks were not reached')
    exports = mod.target_exports()['ntoskrnl.exe']
    boot.need(ADDED <= exports, 'target kernel lacks the registry exports')
    return dict(cases=len(cases), identical_to='triad-r7/audio-buffer-latch/lifecycle.json candidate',
                diagnostic_calls=dict(MochaDiagSave=seen.count('MochaDiagSave'),
                                      MochaDiagSnapshot=seen.count('MochaDiagSnapshot')),
                added_imports_exported_by_target_kernel=sorted(ADDED))


def run():
    boot = helper('triad-r7/audio-boot-start/check.py')
    old, new = boot.load(*BOOT), boot.load(*NEW)
    boot.need(set(new['imports']) - set(old['imports']) == ADDED and set(old['imports']) <= set(new['imports']),
              'import set changed by more than the two registry calls')
    boot.need((new['folder'] / 'unsigned/MochaAud.inf').read_bytes() ==
              (old['folder'] / 'unsigned/MochaAud.inf').read_bytes(), 'INF changed')
    layout = json.loads((new['folder'] / 'arm-layout.json').read_text())
    return dict(
        links=dict(previous=dict(directory='build/windows-triad-r7/' + BOOT[0], sys_sha256=BOOT[1]),
                   new=dict(directory='build/windows-triad-r7/' + NEW[0], sys_sha256=NEW[1],
                            map_sha256=new['report']['map_sha256'], bytes=len(new['blob']), signed=False,
                            imports=len(new['imports']), sources=new['report']['sources'])),
        patch={'triad-r7/audio-diag-1/diag.patch': boot.digest(HERE / 'diag.patch')},
        event_api_users=boot.users(new, 'IoCreateSynchronizationEvent'),
        registry_api_users={name: boot.users(new, name) for name in sorted(ADDED)},
        record=dict(bytes=RECORD_BYTES, head=HEAD, snapshot=SNAP_NAMES, steps={str(k): v for k, v in STEPS.items()}),
        records=records(boot, new, layout),
        lifecycle=lifecycle(boot, new),
        limits='Host only. The diagnostic routines and the lifecycle paths run as ARM code in Unicorn; kernel calls, '
               'I2C reads, registers, DMA, codec and amplifiers are modelled. In the lifecycle replay the two '
               'diagnostic output routines are replaced by no-ops. The cold RUN sequence with real chip code was '
               'not replayed. Not signed, not installed, never loaded by Windows.')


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
