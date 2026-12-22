#!/usr/bin/python3 -B
"""Replay native post-RUN monitoring, WaveRT buffer return and recovery on frozen links."""
from collections import Counter, deque
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
TRI = Path(__file__).resolve().parents[1]
ROOT = TRI.parent
sys.path[:0] = [str(TRI / 'audio-car-split'), str(ROOT / 'audio-speaker/tests')]
import playback_replay as car
from playback_replay import l
from runtime_progress import AMP, BOARD, NOMINAL, ClockedBoard

LATCH_LAYOUT = '0f63ea7d2b1f7f6275c5625a49a649d89081e7134881efa913d1b2574d6ba1f8'
PINS = {
    'split': ('audio-car-split-1',
              'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05',
              'd12314cb75a4238920fe9c475bfdb72d223ffb63d09550dc9ab2f6bcaba94b90',
              '74d009d2b3a0604a15824ad08c1a46086e424f790962840f4fca3a1ffa12f4ba'),
    'latch_control': ('audio-buffer-latch-1',
                      '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35',
                      '5103ce7b3b469a5eeafdfc35513fe3265b5c5a3a4e5a64cf6f8e23ba5adc29f6', LATCH_LAYOUT),
    'pre_latch': ('audio-host-proposal-1/candidate',
                  'e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4',
                  'cc36bc26e4c807fa5bb96ed50cc9374a766f0089ba1af99ee59d7489692b7260', LATCH_LAYOUT),
    'pre_monitor': ('audio-format-fix-1',
                    '0f787c34766696451c4ad033de3990024ff99f62b137dd4b73b5775ded240464',
                    'fcb9343c991e250df686194dc985504273e81b8e55e39fcf93e7a9ada6c8a69f',
                    'd794fe142938b14e77471f17ed49b3df1627613b6970375cbebb7ead0d5cec63'),
}


def load(arm):
    directory, *pins = PINS[arm]
    folder = l.BUILDS / directory
    names = ('unsigned/MochaAud.sys', 'MochaAud.map', 'arm-layout.json')
    hashes = [sha256((folder / name).read_bytes()).hexdigest() for name in names]
    l.require(hashes == pins, f'{directory}: SYS/map/layout hash mismatch')
    link = car.linked(folder)
    image, symbols, layout = link
    signature = image.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    l.require((signature.VirtualAddress, signature.Size) == (0, 0) and image.pe.verify_checksum(),
              f'{directory}: invalid unsigned link')
    l.require(('carHigh' in layout) == (arm == 'split'), f'{directory}: wrong CAR layout')
    rvas = {}
    for name in ('MochaBoardState', 'Monitor', 'MochaBoardFree', 'Quiesce', 'PeriodDpc', 'DmaInterrupt'):
        address = l.map_address(symbols, name, image, 'board.obj')
        rvas[name] = hex(image.checked_rva(address, 2, executable=True))
    identity = dict(directory=folder.relative_to(ROOT).as_posix(), sys_sha256=hashes[0],
                    map_sha256=hashes[1], layout_sha256=hashes[2], board_entry_rvas=rvas)
    return folder, link, identity


class MonitorBoard(ClockedBoard):
    """Give the DMA/chip replay the same disjoint CAR mappings as the stream replay."""
    def __init__(self, folder):
        super().__init__(folder)
        self.end = self.aperture
        self.physical = Counter()
        self.split = 'carHigh' in self.layout
        if self.split:
            self.u.mmio_map(car.HIGH, 4096, self.mmread, car.HIGH_TAG, self.mmwrite, car.HIGH_TAG)
            self.set('carHigh', car.HIGH + car.HIGH_BIAS)
            self.set('carHighBytes', self.end - car.HI_START)

    def mmread(self, u, off, size, region):
        if region in (0, car.HIGH_TAG):
            off = car.ClockRun.logical(self, region, off, size, 'R')
            region = 0
        return super().mmread(u, off, size, region)

    def mmwrite(self, u, off, size, value, region):
        if region in (0, car.HIGH_TAG):
            off = car.ClockRun.logical(self, region, off, size, 'W')
            region = 0
            if off in car.ALIASES:
                word, enable = car.ALIASES[off]
                old = self.mm[0, word]
                self.mm[0, word] = old | value if enable else old & ~value
        super().mmwrite(u, off, size, value, region)


def monitor_case(board, events, fault, *, amp_bit=0, dsp_crash=False, resume=False, guarded=True):
    l.require(board.state(l.RUN) == 0 and [a for a, _ in board.chips.unmutes] == list(AMP), 'initial RUN')
    if resume:
        l.require(board.state(l.PAUSE) == 0, 'could not pause')
        frozen = board.transferred()
        board.us += 1500000
        l.require(board.transferred() == frozen and board.state(l.RUN) == 0, 'paused DMA or resume')
    board.faultbits = amp_bit
    board.inject = 'dsp-crash' if dsp_crash else ''
    board.events = deque(events)
    board.residue_reads.clear()
    board.status_reads.clear()
    board.call('Monitor', BOARD)
    armed = [w[0] for w in board.waits]
    l.require(board.monitor == 2 and not board.events and armed == [True] * len(events) + [not fault],
              'wrong monitor arming or incomplete event delivery')
    state = board.field('state')
    running, started, latched = (bool(board.field(n, 1)) for n in ('running', 'started', 'fault'))
    parked = [bool(board.chips.parked(a)) for a in AMP]
    l.require(latched == fault and running == started == (not fault) and state == (l.STOP if fault else l.RUN)
              and parked == [fault, fault] and all(bool(board.chips.sws(a)) != fault for a in AMP),
              'unexpected engine or amplifier state after monitoring')
    reads = [b[1] - a[1] for a, b in zip(board.waits, board.waits[1:])]
    l.require(sum(reads) == len(board.residue_reads) and all((n > 0) == guarded for n in reads),
              'unexpected DMA residue sampling')
    event_mode = events[0][2]
    if event_mode in ('race', 'pending'):
        l.require(board.status_reads == ([False, True] if event_mode == 'race' else [True]) and
                  board.residue_reads == ([0, 65532] if event_mode == 'race' else [65532]), 'EOC sampling')
    if event_mode == 'near-wrap':
        l.require(board.waits[-2][2] < 2**32 <= board.waits[-1][2], 'byte counter did not wrap')
    retry = {}
    if latched:
        retry = {n: hex(board.state(s)) for n, s in [('SUSPEND', l.SUSPEND), ('RUN', l.RUN)]}
        l.require(all(int(rc, 16) != 0 for rc in retry.values()) and board.field('fault', 1), 'lost monitor latch')
    board.inject, board.faultbits = '', 0
    stop = board.state(l.STOP)
    l.require(stop == 0 and not board.field('fault', 1) and all(board.chips.parked(a) for a in AMP),
              'explicit STOP did not leave both amplifiers parked')
    return dict(input_events=[list(e) for e in events], right_amp_status_xor=amp_bit, dsp_crash=dsp_crash,
                after_resume=resume, armed_waits=armed, residue_reads_per_wait=reads,
                state=state, running=running, started=started, fault_latched=latched, amps_parked=parked,
                retry=retry, explicit_STOP=hex(stop))


def monitor_suite(folder, guarded):
    tick, stall, off_rate = (500000, NOMINAL, ''), (500000, 0, ''), (500000, 176400, '')
    cases = [('late_stall', [tick, stall], guarded), ('44100_hz', [tick, off_rate], guarded)]
    if guarded:
        cases += [('nominal', [tick] * 3, False), ('immediate_stall', [stall], True),
                  ('half_rate', [(500000, 96000, '')], True), ('double_rate', [(500000, 384000, '')], True),
                  ('inside_tolerance', [(500000, 188160, '')], False), ('late_healthy', [(3000000, NOMINAL, '')], False),
                  ('late_stall_reseed', [(3000000, 0, '')], True), ('short_healthy', [(1000, NOMINAL, ''), tick], False),
                  ('short_stall', [(1000, 0, '')], True), ('frozen_time', [(3000000, NOMINAL, 'frozen')], True),
                  ('byte_counter_wrap', [(0, NOMINAL, 'near-wrap'), tick], False),
                  ('pending_eoc', [(0, NOMINAL, 'pending')], False), ('racing_eoc', [(0, NOMINAL, 'race')], False),
                  ('resume_healthy', [tick], False), ('resume_stall', [stall], True)]
    trips = {'overtemperature': 4, 'overvoltage': 8, 'undervoltage': 16, 'overcurrent': 32, 'clock_loss': 64,
             'mtp_busy': 256, 'speaker_error': 1024, 'cold_start': 2048, 'watchdog': 8192, 'dsp_crash': 0}
    if guarded:
        cases.extend((name, [tick], True) for name in trips)
    results = {}
    accesses = Counter()
    for name, events, fault in cases:
        board = MonitorBoard(folder)
        results[name] = monitor_case(board, events, fault, amp_bit=trips.get(name, 0), dsp_crash=name == 'dsp_crash',
                                     resume=name.startswith('resume_'), guarded=guarded)
        accesses.update(board.physical)
    return results, dict(accesses)


def buffer_returns(link):
    results = {}
    for d3 in (False, True):
        for destroy in (False, True):
            name = ('D3' if d3 else 'D0') + ('_destructor' if destroy else '_free')
            results[name] = l.stalled_release(car.ClockRun(link), True, d3, destroy)
    results['unpowered_STOP'] = l.suspended_stop(car.ClockRun(link))
    for failures in range(3):
        results[f'active_free_{failures}_amp_timeouts'] = l.active_release(car.ClockRun(link), True, failures)
    return results


def resume_return(link, drop, preserves_fault):
    h = car.ClockRun(link)
    h.start_playback()
    l.require(h.state(l.PAUSE) == 0, 'pause before resume injection')
    wraps, signals = h.period_wraps, h.period_signals
    h.inject_clock = 'lost-period-event' if drop else ''
    resume = h.state(l.RUN)
    wraps, signals = h.period_wraps - wraps, h.period_signals - signals
    h.inject_clock = ''
    retry = h.state(l.RUN)
    l.require((wraps, signals, resume, retry) == (1, int(not drop), 0xc0000186 if drop else 0,
              l.IO_ERROR if drop else 0) and bool(h.field('fault')) == drop and bool(h.field('running')) != drop,
              'resume fault or healthy control did not reach the expected state')
    h.method(h.power, 3, 4)  # PowerDeviceD3
    l.require(bool(h.field('fault')) == drop and not h.field('running'), 'D3 changed the latch')
    release = h.release_buffer(False)
    expected = drop and preserves_fault
    l.require(release['board_calls'] == ['MochaBoardFree', 'Quiesce'] and release['fault_after_free'] == expected,
              'unexpected D3 buffer return')
    h.calls.clear()
    d3_stop = h.state(l.STOP)
    fault_d3 = bool(h.field('fault'))
    l.require(d3_stop == 0 and not h.calls and fault_d3 == expected, 'D3 STOP reached the board')
    h.method(h.power, 3, 1)  # PowerDeviceD0; no more saved RUN intent
    fault_d0 = bool(h.field('fault'))
    position = h.method(h.stream, 5, l.OUT)
    run = h.state(l.RUN)
    l.require(not h.calls and fault_d0 == expected and position == l.NOT_READY and run == 0xc0000184,
              'bufferless power-up attempted playback')
    stop = h.state(l.STOP)
    stop_calls = h.calls.copy()
    fault_stop = bool(h.field('fault'))
    l.require(stop == 0 and stop_calls == [l.STOP, 'Quiesce'] and not fault_stop and
              h.method(h.stream, 5, l.OUT) == l.NOT_READY, 'powered STOP did not recover without a buffer')
    h.buffer()
    position_new = h.method(h.stream, 5, l.OUT)
    restarted = h.state(l.RUN)
    l.require(position_new == restarted == 0 and h.field('running'), 'fresh buffer on same stream did not play')
    h.release_buffer(False)
    l.require(h.method(h.stream, 2) == 0 and len(h.allocs) == 3 and not h.locks and not h.bus_held and
              h.bus_counts[0] == h.bus_counts[1], 'stream/lock/bus ownership after recovery')
    return dict(period_wraps=wraps, delivered_period_signals=signals, resume=hex(resume), immediate_RUN=hex(retry),
                D3_return=release, unpowered_STOP=hex(d3_stop), fault_after_unpowered_STOP=fault_d3,
                fault_after_D0=fault_d0, position_without_buffer=hex(position), RUN_without_buffer=hex(run),
                powered_STOP_without_buffer=hex(stop), powered_STOP_board_calls=stop_calls, fault_after_STOP=fault_stop,
                position_after_reallocation=hex(position_new), same_stream_RUN_after_reallocation=hex(restarted))


def run():
    l.require(__debug__, 'the ARM replay requires assertions enabled')
    arms = {}
    for arm in PINS:
        folder, link, evidence = load(arm)
        if arm != 'pre_latch':
            evidence['post_RUN'], evidence['monitor_CAR_accesses'] = monitor_suite(folder, arm != 'pre_monitor')
        if arm in ('split', 'latch_control'):
            evidence['buffer_returns'] = buffer_returns(link)
        if arm != 'pre_monitor':
            evidence['resume_return'] = {name: resume_return(link, drop, arm != 'pre_latch')
                                         for name, drop in [('delivered', False), ('lost', True)]}
        arms[arm] = evidence
    split, control = arms['split'], arms['latch_control']
    for key in ('post_RUN', 'buffer_returns', 'resume_return'):
        l.require(split[key] == control[key], 'split and contiguous outcomes differ: ' + key)
    loc, prior = split['monitor_CAR_accesses'], control['monitor_CAR_accesses']
    l.require(loc['base'] > 0 and loc['high'] > 0 and prior == {'base': sum(loc.values())}, 'CAR mapping coverage')
    return dict(schema_version=1, arms=arms, split_matches_latch_control=True,
                counts={k: sum(len(a.get(k, {})) for a in arms.values()) for k in ('post_RUN', 'buffer_returns', 'resume_return')},
                model='Native ARMNT SYS routines on modeled CAR, DMA, I2C/chips and kernel services. '
                      'WaveRT return cases use chip-helper and HAL boundaries. Device and Windows endpoint behavior unmeasured.')


if __name__ == '__main__':
    print(json.dumps(run(), indent=2, sort_keys=True))
