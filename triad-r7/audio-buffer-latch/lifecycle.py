#!/usr/bin/python3 -B
"""Compare linked WaveRT buffer lifecycles against a simulated playback backend."""
import argparse
import json
import sys
from hashlib import file_digest, sha256
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'triad-r7/audio-contract'))
sys.path.append(str(ROOT / 'windows-desktop'))

import pefile
from deploy_media import run as archive_command
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R1
from compare import map_address
from registration import DATA, HW
from replay import DriverImage, require
from wavert_buffers import BufferRun, IRQ, MDL, OUT

BUILDS = ROOT / 'build/windows-triad-r7'
ARMS = {
    'baseline': ('audio-host-proposal-1/candidate',
                 'e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4',
                 'cc36bc26e4c807fa5bb96ed50cc9374a766f0089ba1af99ee59d7489692b7260'),
    'candidate': ('audio-buffer-latch-1',
                  '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35',
                  '5103ce7b3b469a5eeafdfc35513fe3265b5c5a3a4e5a64cf6f8e23ba5adc29f6'),
}
LAYOUT_SHA = '0f63ea7d2b1f7f6275c5625a49a649d89081e7134881efa913d1b2574d6ba1f8'
WIM = ROOT / '.deps/windows-media/15035-arm32/sources/install.wim'
WIM_SHA = '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178'
PROVIDERS = {
    'portcls.sys': 'da9a74834684aadd9e46b575cf4364278fb8b151b8cd87db529407cfbd4297ae',
    'ntoskrnl.exe': '4d543dcdce34d2dbc110e7d9e3c579d19574b2c68bdc75a205df3c9e0f8756d1',
    'hal.dll': '0fc1a42f95f632c7e9c03a662945bdfcdce02adf7135ebdcf42c4280321dacbc',
}
STOP, ACQUIRE, PAUSE, RUN, SUSPEND = range(5)
IO_ERROR, TIMEOUT, NOT_READY = 0xc0000185, 0xc00000b5, 0xc00000a3
SIZE, EVENT, MMIO = 32768, DATA + 0x3700, 0x2000000
DMA_GLOBAL, CHANNEL, APBIF, I2S = 8, 9, 10, 12
ENABLE, EOC = 0x80000000, 0x40000000
BOARD_SYMBOLS = ('MochaBoardState', 'MochaBoardAlloc', 'MochaBoardFree', 'Quiesce',
                 'Monitor', 'DmaInterrupt', 'PeriodDpc')
CHIP_SYMBOLS = ('MochaParkPair', 'MochaCodecOn', 'MochaAmpsMute', 'MochaAmpsOff', 'MochaCodecOff')
SOC_SYMBOLS = ('MochaBusEnter', 'MochaBusLeave', 'MochaSocAvailable', 'MochaSocOn', 'MochaSocOff')


class MonitorIdle(Exception):
    """End a synchronous monitor call at its next unarmed indefinite wait."""


class Playback(BufferRun):
    def __init__(self, image, symbols, layout):
        super().__init__(image, symbols)
        self.layout = layout
        self.board = {name: map_address(symbols, name, image, 'board.obj') for name in BOARD_SYMBOLS}
        require(self.targets.pop(self.board['MochaBoardState']) == 'MochaBoardState', 'unexpected state hook')
        for name in BOARD_SYMBOLS:
            image.checked_rva(self.board[name], 2, executable=True)
        for owner, names in [('codec.obj', CHIP_SYMBOLS), ('tegra.obj', SOC_SYMBOLS)]:
            for name in names:
                address = map_address(symbols, name, image, owner)
                image.checked_rva(address, 2, executable=True)
                self.targets[address] = name
        self.calls, self.wakes, self.cleanup, self.amp_shutdown = [], [], [], []
        self.last_board_entry = None
        for name in ('MochaBoardState', 'MochaBoardFree', 'Quiesce'):
            self.u.hook_add(UC_HOOK_CODE, self.observe, name, self.board[name], self.board[name])
        self.us, self.transferred = 1000, 0
        self.registers = {(APBIF, 8): 16 << 24}
        self.bus_held = self.stalled = self.dpc_queued = False
        self.amp_off_failures = self.notifications = self.monitor_ticks = 0
        for region in (0, DMA_GLOBAL, CHANNEL, APBIF, 11, I2S):
            addr = MMIO + 4096 * region
            self.u.mmio_map(addr, 4096, self.mmread, region, self.mmwrite, region)
            self.w(HW + layout['regs'] + region * 4, addr)

    def observe(self, cpu, pc, size, name):
        if name != 'Quiesce':
            self.last_board_entry = name
        self.calls.append(cpu.reg_read(UC_ARM_REG_R1) if name == 'MochaBoardState' else name)

    def field(self, name, width=1):
        return int.from_bytes(self.u.mem_read(HW + self.layout[name], width), 'little')

    def flag(self, name, value):
        self.u.mem_write(HW + self.layout[name], bytes([value]))

    def mmread(self, cpu, offset, size, region):
        require(size == 4, 'unexpected MMIO width')
        if (region, offset) == (CHANNEL, 0x24):
            period = self.field('period', 4)
            return period - 4 - (self.transferred & ~15) % period
        return self.registers.get((region, offset), 0)

    def mmwrite(self, cpu, offset, size, value, region):
        require(size == 4, 'unexpected MMIO width')
        if (region, offset) == (APBIF, 4):
            value = 0  # self-clearing FIFO reset
        elif (region, offset) == (CHANNEL, 4):
            value = self.registers.get((CHANNEL, 4), 0) & ~value  # EOC write-one-to-clear
        elif (region, offset) == (CHANNEL, 0) and value & ENABLE and not self.field('started'):
            self.transferred = 0
        self.registers[region, offset] = value

    def advance_time(self, us):
        self.us += us
        if self.registers.get((I2S, 0), 0) & ENABLE and not self.stalled:
            self.transferred += us * 192000 // 1000000

    def api(self, name, a, b, c, d, e, f):
        # Model only chip/clock helpers and kernel/HAL boundaries. Board state,
        # monitor, quiesce, DMA engine, ISR/DPC and user-facing methods execute in ARM.
        if name in CHIP_SYMBOLS + SOC_SYMBOLS:
            require(a == HW and HW + 0x60 in self.locks, 'chip helper outside board control')
            if name == 'MochaBusEnter':
                require(not self.bus_held, 'nested bus entry')
                self.bus_held = True
            else:
                require(self.bus_held, 'hardware helper without bus ownership')
                if name == 'MochaBusLeave':
                    self.bus_held = False
                elif name in ('MochaSocOn', 'MochaSocOff'):
                    self.flag('socOn', int(name == 'MochaSocOn'))
                elif name == 'MochaCodecOn':
                    self.flag('codecOn', 1)
                    self.flag('touchedAmps', 3)
                elif name == 'MochaAmpsOff':
                    status = TIMEOUT if self.amp_off_failures else 0
                    self.amp_shutdown.append(dict(caller=self.last_board_entry, status=hex(status)))
                    if status:
                        self.amp_off_failures -= 1
                        return status
                    self.flag('touchedAmps', 0)
                elif name == 'MochaCodecOff':
                    require(not self.field('touchedAmps'), 'clock removed before park')
                    self.flag('codecOn', 0)
            return 0
        if name == 'KeDelayExecutionThread':
            ticks = int.from_bytes(self.u.mem_read(c, 8), 'little', signed=True)
            require(ticks < 0, 'expected a relative delay')
            self.advance_time(-ticks // 10)
            return 0
        if name == 'KeStallExecutionProcessor':
            self.advance_time(a)
            return 0
        if name == 'KeQueryInterruptTimePrecise':
            ticks = self.us * 10
            self.u.mem_write(a, ticks.to_bytes(8, 'little'))
            self.u.reg_write(UC_ARM_REG_R1, ticks >> 32)
            return ticks & 0xffffffff
        if name == 'KeWaitForSingleObject' and a == HW + self.layout['monitorWake']:
            require(not self.locks and self.stalled, 'unexpected monitor wait')
            if e:
                require(not self.monitor_ticks and int.from_bytes(self.u.mem_read(e, 8), 'little', signed=True)
                        == -5000000, 'expected one armed 500 ms wait')
                self.monitor_ticks += 1
                self.advance_time(500000)
                return 0x102  # STATUS_TIMEOUT at the kernel wait boundary
            require(self.monitor_ticks == 1 and self.field('fault'), 'monitor did not park after the stall')
            raise MonitorIdle
        if name == 'KeSetEvent' and a == HW + self.layout['monitorWake']:
            require(HW + 0x60 in self.locks, 'monitor wake outside control mutex')
            self.wakes.append(self.last_board_entry)
            return 0
        if name == 'KeSetEvent' and a == EVENT:
            self.notifications += 1
            return 0
        if name in ('KeInsertQueueDpc', 'KeRemoveQueueDpc'):
            require(a == HW + 0x40, 'wrong board DPC')
            self.dpc_queued = name == 'KeInsertQueueDpc'
            self.cleanup.append(name)
            return 1
        if name == 'KeFlushQueuedDpcs':
            require(not self.dpc_queued, 'flushed with an undrained DPC')
            self.cleanup.append(name)
            return 0
        if name == 'IoFreeMdl' and self.mdl_built:
            require(not self.dpc_queued and IRQ not in self.locks and HW + 0x60 in self.locks,
                    'MDL freed with undrained DPC or wrong locks')
            require(not any(self.field(n, 4) for n in ('bytes', 'mdl')) and not self.field('running')
                    and not self.field('started'), 'MDL released before detaching/stopping DMA')
            # The two pointer fields immediately preceding started are callback and cookie.
            require(not any(self.u.mem_read(HW + self.layout['started'] - 8, 8)), 'stale notification target')
            self.cleanup.append(name)
        if name == 'FreeCommon':
            self.cleanup.append(name)
        return super().api(name, a, b, c, d, e, f)

    def state(self, next_state):
        return self.method(self.stream, 4, next_state)

    def buffer(self, periods=2):
        self.allocate(SIZE, periods, SIZE, 0)

    def start_playback(self, periods=2):
        self.buffer(periods)
        for state in (ACQUIRE, PAUSE, RUN):
            require(self.state(state) == 0, 'could not start playback')
        require(self.field('running') and self.field('started') and not self.field('fault'), 'RUN not active')

    def stall(self):
        self.stalled = True
        try:
            self.call(self.board['Monitor'], HW)
        except MonitorIdle:
            pass
        finally:
            self.stalled = False
        require(self.monitor_ticks == 1 and self.field('fault') and not self.field('state', 4)
                and not self.field('running') and not self.field('started'), 'missing monitor protection latch')

    def release_buffer(self, destroy, periods=2):
        self.calls.clear()
        self.wakes.clear()
        self.cleanup.clear()
        self.amp_shutdown.clear()
        if destroy:
            entry = 'Stream::~Stream'
            require(self.method(self.stream, 2) == 0 and self.stream not in self.allocs, 'stream not destroyed')
        else:
            entry = 'FreeAudioBuffer' if periods is None else 'FreeBufferWithNotification'
            self.free(periods, SIZE)
        self.empty()
        require(not self.locks and not self.bus_held, 'unbalanced cleanup locks')
        require(self.cleanup[-2:] == ['IoFreeMdl', 'FreeCommon'], 'wrong resource release order')
        return dict(entry=entry, board_calls=self.calls.copy(), monitor_wake_from=self.wakes.copy(),
                    amp_off_attempts=self.amp_shutdown.copy(), cleanup=self.cleanup.copy(),
                    fault_after_free=bool(self.field('fault')))


def stalled_release(h, fixed, d3, destroy):
    periods = None if not d3 and not destroy else 2
    h.start_playback(periods)
    h.stall()
    require(h.state(RUN) == IO_ERROR and h.method(h.stream, 5, OUT) == IO_ERROR, 'fault did not gate the stream')
    if d3:
        h.calls.clear()
        h.method(h.power, 3, 4)  # PowerDeviceD3
        require(h.calls == [SUSPEND, 'Quiesce'] and h.field('fault'), 'D3 cleared a protection fault')
    h.calls.clear()
    h.wakes.clear()
    h.free(periods, SIZE, MDL + 0x40)
    require(not h.calls, 'stream passed a foreign MDL to the board')
    h.call(h.board['MochaBoardFree'], HW, MDL + 0x40)
    require(h.calls == ['MochaBoardFree'] and not h.trace and not h.wakes and h.mdl_live == MDL and
            h.field('fault') and not h.locks, 'foreign MDL disturbed fault or mapping')
    result = h.release_buffer(destroy, periods)
    expected_calls = ([] if fixed or d3 else [STOP, 'Quiesce']) + ['MochaBoardFree', 'Quiesce']
    require(h.calls == expected_calls and not h.wakes and bool(h.field('fault')) == fixed, 'latched release path')
    if d3:
        h.calls.clear()
        h.method(h.power, 3, 1)  # PowerDeviceD0, no saved render intent after release
        require(not h.calls and bool(h.field('fault')) == fixed, 'unexpected D0 replay')
    if destroy:
        h.open_stream()
    require(h.method(h.stream, 5, OUT) == NOT_READY, 'position gate open without mapping')
    h.buffer(periods)
    position = h.method(h.stream, 5, OUT)
    retried = [h.state(n) for n in (ACQUIRE, PAUSE, RUN)]
    require([position, *retried] == [IO_ERROR if fixed else 0] * 4,
            f'before explicit STOP: position={position:#x}, ACQUIRE/PAUSE/RUN={list(map(hex, retried))}')
    require(bool(h.field('running')) != fixed, 'retry engine state disagrees with stream status')
    require(h.state(STOP) == 0 and not h.field('fault') and h.state(RUN) == 0 and h.field('running'),
            'explicit powered STOP did not permit a new RUN')
    result.update(position_after_reallocation=hex(position), retry_before_STOP=[hex(s) for s in retried],
                  explicit_STOP_then_RUN=True)
    h.release_buffer(False, periods)
    require(h.method(h.stream, 2) == 0 and len(h.allocs) == 3 and not h.locks, 'stream leaked')
    return result


def suspended_stop(h):
    h.start_playback()
    h.stall()
    h.calls.clear()
    h.method(h.power, 3, 4)
    require(h.calls == [SUSPEND, 'Quiesce'] and h.field('fault'), 'SUSPEND cleared latch')
    h.calls.clear()
    require(h.state(STOP) == 0 and not h.calls and h.field('fault'), 'unpowered STOP reached the board')
    h.method(h.power, 3, 1)
    require(not h.calls and h.field('fault') and h.state(RUN) == IO_ERROR, 'power transition reset the latch')
    require(h.state(STOP) == 0 and h.state(RUN) == 0 and h.field('running'), 'powered STOP recovery failed')
    h.release_buffer(False)
    require(h.method(h.stream, 2) == 0 and len(h.allocs) == 3, 'stream leaked')
    return dict(unpowered_STOP_status='0x0', unpowered_STOP_reached_board=False,
                RUN_after_D0=hex(IO_ERROR), explicit_powered_STOP_then_RUN=True)


def active_release(h, fixed, failures):
    h.start_playback()
    require(h.method(h.stream, 13, EVENT) == 0, 'could not register notification')
    for deliver in (True, False):
        h.registers[CHANNEL, 4] = EOC
        require(h.call(h.board['DmaInterrupt'], IRQ, HW) == 1 and h.dpc_queued, 'IRQ did not queue a DPC')
        if deliver:
            h.dpc_queued = False  # scheduler dequeues it before entry
            h.call(h.board['PeriodDpc'], HW + 0x40, HW, 0, 0)
            require(h.notifications == 1, 'registered stream did not receive a notification')
    h.amp_off_failures = failures
    result = h.release_buffer(False)
    cleanup = ['KeRemoveQueueDpc', 'KeFlushQueuedDpcs', 'IoFreeMdl', 'FreeCommon']
    require(h.cleanup == cleanup and not h.dpc_queued and not h.field('running'), 'active DMA release order')
    expected_calls = ([] if fixed else [STOP, 'Quiesce']) + ['MochaBoardFree', 'Quiesce']
    require(h.calls == expected_calls and h.wakes == ['MochaBoardFree' if fixed else 'MochaBoardState'],
            'ordinary active release missed its monitor wake or repeated a transition')
    # Baseline's implicit STOP consumes a one-shot failure; its subsequent BoardFree retries and clears it.
    latched = failures > 0 if fixed else failures > 1
    require(all(bool(h.field(n)) == latched for n in ('fault', 'touchedAmps', 'codecOn', 'socOn')),
            'shutdown status disagrees with latch and retained clock ownership')
    require(all(not h.registers[reg] & ENABLE for reg in ((CHANNEL, 0), (I2S, 0), (APBIF, 0)))
            and h.registers[DMA_GLOBAL, 0x24] == 1, 'DMA request, channel or interrupt left enabled')
    require(h.call(h.board['DmaInterrupt'], IRQ, HW) == 0, 'released channel still claims IRQs')
    h.call(h.board['PeriodDpc'], HW + 0x40, HW, 0, 0)
    require(h.notifications == 1 and not h.locks, 'notification delivered after release')
    h.free(2, SIZE)
    require(not h.trace, 'duplicate free reached the HAL')
    attempts = result['amp_off_attempts']
    expected = [('MochaBoardFree' if fixed else 'MochaBoardState', TIMEOUT if failures else 0)]
    if failures and not fixed:
        expected.append(('MochaBoardFree', TIMEOUT if failures > 1 else 0))
    require([(a['caller'], int(a['status'], 16)) for a in attempts] == expected, 'wrong amp shutdown sequence')
    h.buffer()
    retry = h.state(RUN)
    require(retry == (IO_ERROR if latched else 0) and bool(h.field('running')) != latched,
            'RUN after independent reallocation disagrees with fault')
    failed_stop = None
    if failures > 1:
        h.amp_off_failures = 1
        failed_stop = h.state(STOP)
        require(failed_stop == TIMEOUT and h.field('fault') and h.state(RUN) == IO_ERROR,
                'failed powered STOP cleared an existing fault')
    stop = h.state(STOP)
    require(stop == 0 and not h.field('fault'), 'successful explicit STOP left a fault')
    restarted = h.state(RUN)
    require(restarted == 0 and h.field('running'), 'RUN after explicit STOP failed')
    h.release_buffer(False)
    require(h.method(h.stream, 2) == 0 and len(h.allocs) == 3 and not h.locks, 'notification/stream leak')
    result.update(free_timeout_budget=failures, notification_deliveries=h.notifications,
                  RUN_after_reallocation=hex(retry), failed_explicit_STOP=hex(failed_stop) if failed_stop else None,
                  explicit_STOP=hex(stop), RUN_after_explicit_STOP=hex(restarted),
                  late_IRQ_claimed=False, duplicate_free_reached_HAL=False)
    return result


def target_exports():
    with WIM.open('rb') as source:
        require(file_digest(source, 'sha256').hexdigest() == WIM_SHA, 'unexpected target WIM')
    exports = {}
    for name, pin in PROVIDERS.items():
        directory = 'drivers/' if name.endswith('.sys') else ''
        member = '/Windows/System32/' + directory + name
        raw = archive_command('wimlib-imagex', 'extract', WIM, '1', member, '--no-globs', '--to-stdout').stdout
        require(sha256(raw).hexdigest() == pin, 'unexpected target provider ' + name)
        with pefile.PE(data=raw, fast_load=True) as provider:
            require(provider.FILE_HEADER.Machine == 0x1c4, 'expected ARMNT target provider ' + name)
            provider.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
            exports[name] = {s.name.decode('ascii') for s in provider.DIRECTORY_ENTRY_EXPORT.symbols
                             if s.name and s.address and not s.forwarder}
    return exports


def run():
    require(__debug__, 'run with assertions enabled')
    exports = target_exports()
    report = {}
    for arm, (directory, sys_pin, map_pin) in ARMS.items():
        folder = BUILDS / directory
        linkmap = folder / 'MochaAud.map'
        blob, map_bytes = (folder / 'unsigned/MochaAud.sys').read_bytes(), linkmap.read_bytes()
        build = json.loads((folder / 'build.json').read_text())
        layout_bytes = (folder / 'arm-layout.json').read_bytes()
        digest = sha256(blob).hexdigest()
        require(digest == sys_pin == build['sys_sha256'] and
                sha256(map_bytes).hexdigest() == map_pin == build['map_sha256'] and
                sha256(layout_bytes).hexdigest() == LAYOUT_SHA, f'{arm}: unexpected SYS, MAP or board layout')
        image, symbols = DriverImage(blob), map_bytes.decode('ascii').replace('\r\n', '\n')
        signature = image.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        require(build['target'] == 'ARMNT 15035' and build['endpoint_only'] is False and
                (signature.VirtualAddress, signature.Size) == (0, 0) and image.pe.verify_checksum(),
                f'{arm}: expected full unsigned private build')
        imports = {table.dll.decode('ascii').lower(): sorted(entry.name.decode('ascii') for entry in table.imports)
                   for table in image.pe.DIRECTORY_ENTRY_IMPORT}
        require(not image.pe.OPTIONAL_HEADER.DATA_DIRECTORY[13].Size and imports.keys() == exports.keys() and
                sum(map(len, imports.values())) == 45 and all(set(names) <= exports[m] for m, names in imports.items()),
                f'{arm}: imports do not resolve directly in target exports')
        layout = json.loads(layout_bytes)
        fixed = arm == 'candidate'
        cases = {}
        for d3 in (False, True):
            for destroy in (False, True):
                name = ('D3' if d3 else 'D0') + ('_destructor' if destroy else '_free')
                cases[name] = stalled_release(Playback(image, symbols, layout), fixed, d3, destroy)
        cases['unpowered_STOP'] = suspended_stop(Playback(image, symbols, layout))
        for name, failures in [('healthy_active_free', 0), ('one_failed_active_free', 1), ('failed_active_free', 2)]:
            cases[name] = active_release(Playback(image, symbols, layout), fixed, failures)
        report[arm] = dict(directory=folder.relative_to(ROOT).as_posix(), sys_sha256=digest, map_sha256=map_pin,
                           cases=cases, resolved_imports=imports)
    require(report['baseline']['resolved_imports'] == report['candidate']['resolved_imports'], 'changed import set')
    return dict(arms=report, board_layout_sha256=LAYOUT_SHA,
                counts=dict(links=len(report), lifecycle_cases=sum(len(arm['cases']) for arm in report.values()),
                            resolved_imports_per_link=45),
                target=dict(wim=WIM.relative_to(ROOT).as_posix(), wim_sha256=WIM_SHA, index=1,
                            provider_sha256=PROVIDERS),
                model='Linked WaveRT stream, adapter power, board state, allocator/free, DMA engine, IRQ/DPC and monitor. '
                      'Simulated REG/FIFO, DMA residue, kernel clock, PortCls, HAL/MDL and chip/clock helper boundaries. '
                      'One 500 ms zero-progress interval after successful RUN sets the fault in guest code. '
                      'Amplitude, chip protection, electrical safety, Windows scheduling and device output are unmeasured.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true', help='exclusively create the adjacent lifecycle.json')
    mode.add_argument('--verify', action='store_true', help='compare the replay with lifecycle.json byte for byte')
    args = cli.parse_args()
    report = run()
    text = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode('ascii')
    receipt = HERE / 'lifecycle.json'
    if args.verify:
        require(receipt.read_bytes() == text, 'fresh measurements differ from lifecycle.json')
        print('Verified', report['counts'])
    elif args.record:
        with receipt.open('xb') as output:
            output.write(text)
        print('Recorded', report['counts'])
    else:
        sys.stdout.buffer.write(text)
