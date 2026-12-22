#!/usr/bin/python3 -B
"""Replay period notifications from the verified ARMNT close candidate, not a live endpoint."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

import lifecycle as close
from format_open import CLOSE, HERE, RECEIPT, checked, need

l = close.l
RESULT = HERE / 'period-cadence.json'
RATE = 48000 * 2 * 2


def verified(folder):
    identity = json.loads(checked(HERE / 'receipt.json', RECEIPT))['identity']
    need(identity['candidate'][close.SYS] == CLOSE, 'Unexpected candidate receipt')
    checked(HERE / 'build_close.py', identity['builder_sha256'])
    cmpfile = HERE.parent / 'audio-car-split/compare_build.py'
    checked(cmpfile, identity['recipe_sha256']['triad-r7/audio-car-split/compare_build.py'])
    build = close.load('cadence_builder', HERE / 'build_close.py')
    cmp = close.load('cadence_map', cmpfile)
    raw = checked(folder / close.SYS, CLOSE)
    layout = checked(folder / close.LAYOUT, identity['candidate'][close.LAYOUT])
    linkmap = (folder / close.MAP).read_bytes()
    key = sha256(build.canonical_map(cmp, linkmap, raw)).hexdigest()
    need(key == identity['candidate_canonical_map_sha256'], 'Wrong canonical candidate map')
    return (l.DriverImage(raw), linkmap.decode('ascii').replace('\r\n', '\n'), json.loads(layout)), key


class Cadence(close.Probe):
    def __init__(self, link, size, groups, bank, stride):
        self.attempts, self.dpc_batches, self.removed = [], [], []
        self.in_dpc = False
        super().__init__(link)
        self.size, self.groups, self.bank = size, groups, bank
        self.allocate(size, groups, size, 0)
        need((self.field('period', 4), self.field('notifyStride', 4)) == (bank, stride), 'Bad bank geometry')
        need(self.method(self.stream, 13, l.EVENT) == 0, 'RegisterNotificationEvent failed')
        self.states((close.ACQUIRE, close.PAUSE, close.RUN))
        need(self.period_wraps == self.field('completed', 4) == 0 and self.starts == 1 and not self.dpc_queued,
             'Startup crossed a bank before the test began')
        self.addresses = []

    def api(self, name, a, b, c, d, e, f):
        if name in ('KeInsertQueueDpc', 'KeRemoveQueueDpc'):
            need(a == l.HW + 0x40, 'Unexpected DPC object')
            was_queued = self.dpc_queued
            self.cleanup.append(name)
            if name == 'KeInsertQueueDpc':
                need(not (b or c), 'Unexpected DPC arguments')
                self.dpc_queued = True
                self.attempts.append((self.field('completed', 4), not was_queued))
                return int(not was_queued)
            self.dpc_queued = False
            if was_queued:
                self.removed.append(self.field('completed', 4))
            return int(was_queued)
        if name == 'KeSetEvent' and a == l.EVENT:
            need(self.in_dpc and bool(self.locks) and l.IRQ not in self.locks and not (b or c),
                 'Stream event signaled outside the notification DPC or with the IRQ lock held')
        return super().api(name, a, b, c, d, e, f)

    def irq(self):
        need(self.field('running') and not self.field('fault') and not self.registers[l.CHANNEL, 4] & l.EOC,
             'Expected a running channel with no unacknowledged EOC')
        n = self.field('completed', 4) + 1
        remaining = self.bank - self.transferred % self.bank
        self.advance_time((remaining * 1000000 + RATE - 1) // RATE)
        need(self.period_wraps == self.period_signals == n and self.registers[l.CHANNEL, 4] & l.EOC,
             'Modeled clock did not reach exactly one bank boundary')
        need(self.call(self.board['DmaInterrupt'], l.IRQ, l.HW) == 1 and self.field('completed', 4) == n and
             not self.registers[l.CHANNEL, 4] & l.EOC, 'Completion was not acknowledged once')
        offset = self.registers[l.CHANNEL, 0x10] - self.common[2]
        need(offset == (n + 1) * self.bank % self.size, 'Wrong next DMA bank at wrap')
        self.addresses.append(offset)
        before = (len(self.attempts), self.notifications, self.dpc_queued)
        need(self.call(self.board['DmaInterrupt'], l.IRQ, l.HW) == 0 and self.field('completed', 4) == n and
             before == (len(self.attempts), self.notifications, self.dpc_queued), 'Spurious IRQ advanced the stream')

    def dispatch(self):
        if not self.dpc_queued:
            return 0
        old = self.notifications
        self.dpc_queued = False  # kernel removes a DPC from the queue before calling it
        self.in_dpc = True
        try:
            self.call(self.board['PeriodDpc'], l.HW + 0x40, l.HW, 0, 0)
        finally:
            self.in_dpc = False
        delta = self.notifications - old
        self.dpc_batches.append(delta)
        return delta

    def finish(self, attempts, batches, removed=()):
        need(self.attempts == attempts and self.dpc_batches == batches and self.removed == list(removed) and
             self.notifications == sum(batches) and not self.dpc_queued, 'Cadence or DPC ownership differs')
        need(self.method(self.stream, 14, l.EVENT) == 0, 'UnregisterNotificationEvent failed')
        self.free(self.groups, self.size)
        self.empty()
        self.close_stream()
        need(not self.locks and not self.bus_held and not self.dpc_queued and self.notifications == sum(batches),
             'Leaked stream resource or late signal')
        return dict(buffer_bytes=self.size, notifications_per_ring=self.groups, hardware_bank_bytes=self.bank,
                    completed_banks=len(self.addresses), next_bank_offsets=self.addresses, insert_attempts=[
                        dict(bank=bank, newly_queued=fresh) for bank, fresh in attempts],
                    cancelled_queued_dpc_at_bank=list(removed), event_calls_per_dpc=batches,
                    stream_KeSetEvent_calls=self.notifications)


def measure(folder):
    need(__debug__, 'Assertions must be enabled')
    link, map_key = verified(folder)
    cases = {}
    h = Cadence(link, 32768, 2, 16384, 1)
    for _ in range(4):
        h.irq()
        need(h.dispatch() == 1, 'Missing per-bank signal')
    cases['immediate'] = h.finish([(i, True) for i in range(1, 5)], [1]*4)

    h = Cadence(link, 65568, 1, 32784, 2)
    for _ in range(6):
        h.irq()
    need(h.notifications == 0 and h.dispatch() == 3, 'Deferred DPC lost or duplicated a period')
    cases['delayed'] = h.finish([(2, True), (4, False), (6, False)], [3])

    h = Cadence(link, 65568, 1, 32784, 2)
    for _ in range(3):
        h.irq()
    need(h.dpc_queued and not h.notifications, 'No outstanding notification at PAUSE')
    h.states((close.PAUSE,))
    at_pause = h.transferred
    h.advance_time(50000)
    need(not h.field('running') and h.transferred == at_pause and not h.dpc_queued and h.dispatch() == 0 and
         h.field('completed', 4) == 3 and not h.notifications, 'Pause did not drain its queued work')
    h.states((close.RUN,))
    need(h.starts == 1 and not h.field('fault') and not h.dpc_queued, 'Resume restarted DMA or retained a DPC')
    for expected in (1, 0, 1):
        h.irq()
        need(h.dispatch() == expected, 'Resume lost subperiod phase or replayed a cancelled notification')
    cases['pause_with_backlog'] = h.finish([(2, True), (4, True), (6, True)], [1, 1], [3])

    h = Cadence(link, 65568, None, 32784, 2)
    for _ in range(4):
        h.irq()
        need(h.dispatch() == 0, 'Polling-only allocation queued a notification')
    cases['polling_only'] = h.finish([], [])

    h = Cadence(link, 32768, 2, 16384, 1)
    h.irq()
    need(h.dpc_queued and h.method(h.stream, 14, l.EVENT) == 0 and h.dispatch() == 0,
         'DPC signaled an event removed before dispatch')
    need(h.method(h.stream, 13, l.EVENT) == 0, 'Could not subscribe again')
    h.irq()
    need(h.dispatch() == 1, 'Subscription did not resume on the next period')
    cases['unsubscribe_queued'] = h.finish([(1, True), (2, True)], [0, 1])
    return dict(schema='mocha-speaker-cadence/1', sys_sha256=CLOSE, canonical_map_sha256=map_key, cases=cases,
                scope='ARM driver instructions with modeled DMA, DPC scheduling, kernel events and peripherals. Counts are KeSetEvent calls, not observed Windows thread wakeups, PCM samples or sound.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path, help='reviewed unsigned SYS, MAP and ARM layout build directory')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    output = json.dumps(measure(args.folder), indent=2, sort_keys=True, allow_nan=False) + '\n'
    if args.verify:
        need(RESULT.read_bytes() == output.encode('ascii'), 'Stored notification replay differs')
        print('Verified 5 notification cases:', CLOSE)
    else:
        print(output, end='')
