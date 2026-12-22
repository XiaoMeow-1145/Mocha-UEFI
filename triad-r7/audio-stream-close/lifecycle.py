#!/usr/bin/python3 -B
"""Compare two linked ARM32 drivers' final WaveRT stream Release, entirely on the host."""
import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
BASE = HERE.parents[1] / 'build/windows-triad-r7/audio-car-split-1'
SYS, MAP, LAYOUT = 'unsigned/MochaAud.sys', 'MochaAud.map', 'arm-layout.json'
# Published audio-car-split/verify_split.py pins. The close overlay has no board ABI change.
SPLIT_PINS = {SYS: 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05',
              MAP: 'd12314cb75a4238920fe9c475bfdb72d223ffb63d09550dc9ab2f6bcaba94b90',
              LAYOUT: '74d009d2b3a0604a15824ad08c1a46086e424f790962840f4fca3a1ffa12f4ba'}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def playback_fixture():
    # playback_replay imports its older sibling as lifecycle. This file must also
    # work with an ordinary import lifecycle, without replacing the caller's module.
    paths = sys.path[:]
    previous = sys.modules.get('lifecycle')
    try:
        latch = load('_close_latch_fixture', HERE.parent / 'audio-buffer-latch/lifecycle.py')
        sys.modules['lifecycle'] = latch
        return load('_close_clock_fixture', HERE.parent / 'audio-car-split/playback_replay.py')
    finally:
        sys.path[:] = paths
        if previous is None:
            sys.modules.pop('lifecycle', None)
        else:
            sys.modules['lifecycle'] = previous


clock = playback_fixture()
l = clock.l
need = l.require
STOP, ACQUIRE, PAUSE, RUN, SUSPEND = l.STOP, l.ACQUIRE, l.PAUSE, l.RUN, l.SUSPEND
D0, D3, REMOVED = 1, 4, 0xc00002b6
# ARM32 Adapter object layout. Check this read-only observation against each
# public SetState and wake; never write an adapter state or fault in this replay.
DESIRED = 0x38


def checked_link(folder, baseline):
    pins = {name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in SPLIT_PINS}
    need(pins[LAYOUT] == SPLIT_PINS[LAYOUT], 'not the split ARM board ABI')
    if baseline:
        need(pins == SPLIT_PINS, 'not the verified audio-car-split-1 link')
    manifest = json.loads((folder / 'build.json').read_bytes())
    need(manifest['target'] == 'ARMNT 15035' and manifest['endpoint_only'] is False,
         'expected a full private ARMNT 15035 link')
    link = clock.linked(folder)  # checks both binary and map against this build manifest
    pe = link[0].pe
    cert = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    need((cert.VirtualAddress, cert.Size) == (0, 0) and pe.verify_checksum(),
         'expected a checksummed unsigned link')
    return link


class Probe(clock.ClockRun):
    """Additional observation only; the inherited board state and SoC code still execute."""
    def __init__(self, link):
        self.reads = self.writes = self.starts = 0
        super().__init__(link)
        from unicorn import UC_HOOK_CODE
        pc = l.map_address(link[1], 'StartEngine', link[0], 'board.obj')
        link[0].checked_rva(pc, 2, executable=True)
        self.u.hook_add(UC_HOOK_CODE, self.on_start, None, pc, pc)
        self.disconnect = l.map_address(link[1], '?Disconnect@Adapter@@QAAXXZ', link[0], 'adapter.obj')
        link[0].checked_rva(self.disconnect, 2, executable=True)
        need(self.allocs[self.adapter] >= DESIRED + 4 and self.desired() == STOP, 'invalid Adapter::desired probe')
        self.empty()

    def on_start(self, cpu, pc, size, unused):
        self.starts += 1

    def mmread(self, cpu, offset, size, region):
        self.reads += 1
        return super().mmread(cpu, offset, size, region)

    def mmwrite(self, cpu, offset, size, value, region):
        self.writes += 1
        return super().mmwrite(cpu, offset, size, value, region)

    def desired(self):
        return self.r(self.adapter + DESIRED)

    def take(self):
        """Snapshot linked fields and calls since the previous observation, then reset logs only."""
        need(not self.locks and not self.bus_held and self.bus_counts[0] == self.bus_counts[1],
             'unbalanced lock or bus ownership')
        row = dict(board_calls=self.calls.copy(), desired=self.desired(), board_state=self.field('state', 4),
                   fault=self.field('fault'), running=self.field('running'), started=self.field('started'),
                   engine_starts=self.starts, chip_calls=[name for _, name in self.chips],
                   mmio_reads=self.reads, mmio_writes=self.writes, bus_grants=self.bus_counts[0])
        self.calls.clear()
        self.chips.clear()
        self.bus_counts[:] = [0, 0]
        self.reads = self.writes = self.starts = 0
        return row

    def states(self, states):
        for state in states:
            rc = self.state(state)
            need(rc == 0 and self.desired() == state and self.field('state', 4) == state,
                 f'SetState({state}) returned {rc:#x} or failed to update board/adapter state')

    def power_to(self, state):
        self.method(self.power, 3, state)  # IAdapterPowerManagement::PowerChangeState (void)

    def close_stream(self):
        result = self.method(self.stream, 2)  # final IUnknown::Release, invokes the linked destructor
        need(result == 0 and self.stream not in self.allocs and len(self.allocs) == 3, 'stream did not close')
        self.empty()


def check(row, calls, desired, board_state, *, quiet=True, fault=0):
    need((row['board_calls'], row['desired'], row['board_state'], row['fault']) ==
         (calls, desired, board_state, fault), f'unexpected transition: {row}')
    if quiet:
        need(not any(row[k] for k in ('running', 'started', 'engine_starts', 'mmio_reads', 'mmio_writes',
                                      'chip_calls', 'bus_grants')), f'unexpected hardware activity: {row}')
    return row


def empty_release(link, fixed, last, asleep):
    h = Probe(link)
    states = list(range(ACQUIRE, last + 1))
    h.states(states)
    need(h.method(h.stream, 5, l.OUT) == l.NOT_READY, 'position gate open without a buffer')
    check(h.take(), states, last, last)
    if asleep:
        h.power_to(D3)
        check(h.take(), [SUSPEND, 'Quiesce'], last, STOP)
    h.close_stream()
    wanted = STOP if fixed else last
    pending_awake = fixed and last != STOP and not asleep
    close = check(h.take(), [SUSPEND, 'Quiesce'] if pending_awake else [], wanted, STOP if asleep else wanted)
    if not asleep:
        h.power_to(D3)
        check(h.take(), [SUSPEND, 'Quiesce'], wanted, STOP)
    h.power_to(D0)
    wake = check(h.take(), [] if fixed else states, wanted, wanted)
    return dict(close=close, wake=wake)


def running(h, row, calls):
    check(row, calls, RUN, RUN, quiet=False)
    need(row['running'] == row['started'] == row['engine_starts'] == 1 and
         row['mmio_reads'] and row['mmio_writes'] and row['bus_grants'] and
         'MochaCodecOn' in row['chip_calls'] and 'MochaAmpsMute' in row['chip_calls'] and
         h.mdl_live == l.MDL and h.registers[l.CHANNEL, 0] & l.ENABLE and h.registers[l.I2S, 0] & l.ENABLE,
         f'RUN did not start the mapped playback engine: {row}')


def replacement(link, fixed):
    h = Probe(link)
    h.states([ACQUIRE, PAUSE])
    check(h.take(), [ACQUIRE, PAUSE], PAUSE, PAUSE)
    h.close_stream()
    old_intent = STOP if fixed else PAUSE
    check(h.take(), [SUSPEND, 'Quiesce'] if fixed else [], old_intent, old_intent)
    h.open_stream()  # same adapter, new live COM stream; no SetState yet
    before = check(h.take(), [], old_intent, old_intent)
    h.power_to(D3)
    check(h.take(), [SUSPEND, 'Quiesce'], old_intent, STOP)
    h.power_to(D0)
    first = check(h.take(), [] if fixed else [ACQUIRE, PAUSE], old_intent, old_intent)

    # A still-live, intentionally paused stream must replay even before allocation.
    h.states([ACQUIRE, PAUSE])
    check(h.take(), [ACQUIRE, PAUSE], PAUSE, PAUSE)
    h.power_to(D3)
    check(h.take(), [SUSPEND, 'Quiesce'], PAUSE, STOP)
    h.power_to(D0)
    paused = check(h.take(), [ACQUIRE, PAUSE], PAUSE, PAUSE)
    h.buffer()
    h.states([RUN])
    first_run = h.take()
    running(h, first_run, [RUN])
    h.power_to(D3)
    asleep = check(h.take(), [SUSPEND, 'Quiesce'], RUN, STOP, quiet=False)
    need(not asleep['running'] and not asleep['started'] and h.mdl_live == l.MDL, 'D3 lost MDL or left DMA armed')
    h.power_to(D0)
    resumed = h.take()
    running(h, resumed, [ACQUIRE, PAUSE, RUN])
    position = h.method(h.stream, 5, l.OUT)
    need(position == 0, f'live replacement GetPosition failed: {position:#x}')
    h.states([STOP])
    h.close_stream()
    check(h.take(), [STOP, 'Quiesce', 'MochaBoardFree', 'Quiesce'], STOP, STOP, quiet=False)
    return dict(at_open=before, wake_without_own_intent=first, live_empty_PAUSE_wake=paused,
                first_RUN=first_run, live_buffered_RUN_wake=resumed, position_status=hex(position))


def fault_release(link, asleep, buffered):
    h = Probe(link)
    h.start_playback()
    h.stall()  # Simulated 500 ms of zero DMA progress; linked Monitor/Quiesce/Latch set fault.
    need(h.monitor_ticks == 1 and h.desired() == RUN and h.field('fault') == 1 and
         h.state(RUN) == l.IO_ERROR, 'linked monitor did not leave a gated fault')
    h.take()
    if asleep:
        h.power_to(D3)
        check(h.take(), [SUSPEND, 'Quiesce'], RUN, STOP, fault=1)
    # Free-then-Release exercises the no-MDL destructor with a real retained latch.
    if not buffered:
        h.free(2, l.SIZE)
        h.empty()
        check(h.take(), ['MochaBoardFree', 'Quiesce'], STOP, STOP, fault=1)
    h.close_stream()
    closed = check(h.take(), ['MochaBoardFree', 'Quiesce'] if buffered else [], STOP, STOP, fault=1)
    if not asleep:
        h.power_to(D3)
        check(h.take(), [SUSPEND, 'Quiesce'], STOP, STOP, fault=1)
    h.power_to(D0)
    wake = check(h.take(), [], STOP, STOP, fault=1)
    h.open_stream()
    h.buffer()
    position = h.method(h.stream, 5, l.OUT)
    retry = [h.state(n) for n in (ACQUIRE, PAUSE, RUN)]
    need([position, *retry] == [l.IO_ERROR] * 4, 'replacement bypassed the protection latch')
    check(h.take(), [ACQUIRE, PAUSE, RUN], STOP, STOP, fault=1)
    h.states([STOP])
    ack = check(h.take(), [STOP, 'Quiesce'], STOP, STOP)
    h.states([RUN])
    restarted = h.take()
    running(h, restarted, [RUN])
    h.close_stream()
    check(h.take(), ['MochaBoardFree', 'Quiesce'], STOP, STOP, quiet=False)
    return dict(monitor_timeouts=h.monitor_ticks, close=closed, wake=wake, reallocated_position=hex(position),
                retry_ACQUIRE_PAUSE_RUN=[hex(s) for s in retry], fault_after_explicit_STOP=ack['fault'],
                starts_after_explicit_STOP=restarted['engine_starts'])


def disconnected(link):
    h = Probe(link)
    h.states([ACQUIRE, PAUSE])
    check(h.take(), [ACQUIRE, PAUSE], PAUSE, PAUSE)
    # Invoke the linked Adapter::Disconnect used by PnP. PortCls dispatch and
    # physical board destruction are not simulated; BoardClose is a checked boundary.
    h.call(h.disconnect, h.adapter)
    removed = check(h.take(), [STOP, 'Quiesce'], STOP, STOP)
    need(h.closes == 1, 'disconnect did not close the now idle board')
    status = h.method(h.stream, 5, l.OUT)
    state_status = h.state(PAUSE)
    need(status == state_status == REMOVED, 'disconnected stream did not report removal')
    h.close_stream()
    closed = check(h.take(), [], STOP, STOP)
    h.power_to(D3)
    h.power_to(D0)
    wake = check(h.take(), [], STOP, STOP)
    need(h.closes == 1, 'empty close double-closed a disconnected board')
    return dict(disconnect=removed, position=hex(status), SetState=hex(state_status), close=closed,
                subsequent_power=wake, board_close_boundary_calls=h.closes)


def arm(link, fixed):
    cases = {}
    for asleep in (False, True):
        power = 'D3' if asleep else 'D0'
        for last, label in ((STOP, 'fresh'), (ACQUIRE, 'ACQUIRE'), (PAUSE, 'PAUSE')):
            cases[f'{label}_{power}'] = empty_release(link, fixed, last, asleep)
    faults = {f'{kind}_{power}': fault_release(link, asleep, buffered)
              for power, asleep in (('D0', False), ('D3', True))
              for kind, buffered in (('empty', False), ('buffered', True))}
    return dict(empty_release=cases, replacement=replacement(link, fixed), latched_release=faults,
                disconnected=disconnected(link))


def run(candidate: Path):
    """Replay the pinned split baseline and a caller-supplied full scratch link. No writes."""
    need(__debug__, 'run with assertions enabled')
    base, new = checked_link(BASE, True), checked_link(Path(candidate), False)
    old, fixed = arm(base, False), arm(new, True)
    need(old['latched_release'] == fixed['latched_release'] and old['disconnected'] == fixed['disconnected'],
         'close changed retained-fault or disconnected behavior')
    return dict(baseline=old, candidate=fixed, state_codes=dict(STOP=STOP, ACQUIRE=ACQUIRE, PAUSE=PAUSE,
                RUN=RUN, SUSPEND=SUSPEND), observed='Linked ARM32 WaveRT NewStream, SetState, GetPosition, '
                'Release, adapter power/Disconnect, board state, monitor, allocation/free, SoC and DMA code.',
                modeled='Unicorn process memory/MMIO, PortCls and kernel/HAL boundaries, DMA progress/time, '
                'chip responses, BoardOpen/BoardClose. No Windows scheduling, target hardware, audio output or field run.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('candidate', type=Path, help='full scratch link directory')
    print(json.dumps(run(cli.parse_args().candidate), indent=2, sort_keys=True))
