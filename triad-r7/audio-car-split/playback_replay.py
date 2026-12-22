#!/usr/bin/python3 -B
"""Execute the two linked playback paths with independent synthetic CAR windows."""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'audio-buffer-latch'))
import lifecycle as l

# Physical devices are never mapped. These are addresses in the Unicorn process.
HIGH, HIGH_BIAS, HIGH_TAG = l.MMIO + 0x30000, 0x90, 13
BUS, BUS_EVENT = 7, l.DATA + 0x3e80
LO_END, HI_START = 0x280, 0x298
BUSY, CONFIG = 0x80000011, 0xc0000182
READ = {4, 8, 0x10, 0x14, 0x50, 0x124, 0x1d8, 0x358, 0x360, 0x3d0, 0x3ec, 0x49c, 0x4a0, 0x55c}
WRITE = {0x124, 0x1d8, 0x300, 0x304, 0x30c, 0x320, 0x324, 0x328, 0x3d0, 0x3ec,
         0x430, 0x434, 0x440, 0x444, 0x49c, 0x4a0}
# W1S/W1C semantics for the aliases reached by the audio path, not clock grants.
ALIASES = {0x320:(0x10,1), 0x324:(0x10,0), 0x328:(0x14,1), 0x300:(4,1), 0x304:(4,0),
           0x30c:(8,0), 0x440:(0x360,1), 0x444:(0x360,0), 0x430:(0x358,1), 0x434:(0x358,0)}


def digest(obj):
    return hashlib.sha256(json.dumps(obj, separators=(',', ':'), sort_keys=True).encode()).hexdigest()


def linked(folder):
    data = (folder / 'unsigned/MochaAud.sys').read_bytes()
    text = (folder / 'MochaAud.map').read_bytes()
    manifest = json.loads((folder / 'build.json').read_bytes())
    for key, blob in [('sys_sha256', data), ('map_sha256', text)]:
        l.require(hashlib.sha256(blob).hexdigest() == manifest[key], 'unmatched link/map: ' + key)
    return l.DriverImage(data), text.decode('ascii').replace('\r\n','\n'), json.loads((folder / 'arm-layout.json').read_bytes())


class ClockRun(l.Playback):
    def __init__(self, link, end=0x500, osc=0xc0000000, spare=0, fault=''):
        self.split = 'carHigh' in link[2]
        self.end, self.inject_clock, self.phase = end, fault, 'init'
        self.events, self.physical, self.chips, self.bus_counts = [], Counter(), [], [0, 0]
        self.period_wraps = self.period_signals = 0
        super().__init__(*link)
        image, symbols, layout = link
        for sym in l.SOC_SYMBOLS:
            addr = l.map_address(symbols, sym, image, 'tegra.obj')
            l.require(self.targets.pop(addr) == sym, 'expected linked clock/bus boundary')
        for r in range(1, 8):
            addr = l.MMIO + r * 4096
            self.u.mmio_map(addr, 4096, self.mmread, r, self.mmwrite, r)
            self.w(l.HW + layout['regs'] + 4*r, addr)
        self.w(l.HW + 13*4, BUS_EVENT)  # busLock follows regs[RegionCount].
        self.w(l.HW + layout['carBytes'], end)
        if self.split:
            self.u.mmio_map(HIGH, 4096, self.mmread, HIGH_TAG, self.mmwrite, HIGH_TAG)
            self.w(l.HW + layout['carHigh'], HIGH + HIGH_BIAS)
            self.w(l.HW + layout['carHighBytes'], end-HI_START)
        self.registers.update({(0,0x50):osc, (0,0x55c):spare, (0,0x14):0x8000, (0,8):0x8004,
                               (0,4):0x40001000, (0,0x10):0x100, (0,0x124):0xa5a61111})
        if fault == 'dma-busy':
            self.registers.update({(0,0x14):0x8004, (0,8):0x8000, (l.CHANNEL,0):0x80000000})

    def logical(self, region, offset, size, rw):
        l.require(size == 4 and offset % 4 == 0, 'misaligned CAR operation')
        if region == HIGH_TAG:
            logical = HI_START + offset - HIGH_BIAS
            l.require(self.split and logical >= HI_START and logical+4 <= self.end, 'outside second CAR mapping')
        else:
            logical = offset
            l.require(logical+4 <= (LO_END if self.split else self.end), 'low pointer crossed its mapping')
        l.require(logical in (READ if rw == 'R' else WRITE), f'{rw}: unexpected CAR offset {logical:#x}')
        self.physical['high' if region == HIGH_TAG else 'base'] += 1
        return logical

    def mmread(self, cpu, offset, size, region):
        if region in (0, HIGH_TAG):
            off = self.logical(region, offset, size, 'R')
            value = self.registers.get((0,off), 0)
            self.events.append((self.phase,'R',off,value))
            return value
        if region == BUS and offset == 0x1c:
            return 0x100 if self.inject_clock == 'bus-busy' else 0
        if region == BUS and offset in (0x8c,0x5c):
            return 0  # config load and FIFO flush complete
        return super().mmread(cpu, offset, size, region)

    def mmwrite(self, cpu, offset, size, value, region):
        if region in (0, HIGH_TAG):
            off = self.logical(region, offset, size, 'W')
            self.events.append((self.phase, 'W', off, value))
            if off in (0x30c, 0x328):
                l.require(not value & 0x8000, 'write included the I2C5 bit')
            if off in ALIASES:
                word, set_bit = ALIASES[off]
                old = self.registers.get((0,word), 0)
                self.registers[0,word] = old | value if set_bit else old & ~value
            else:
                self.registers[0,off] = value
            return
        super().mmwrite(cpu, offset, size, value, region)

    def advance_time(self, us):
        before = self.transferred
        super().advance_time(us)
        period = self.field('period', 4)
        if period and self.transferred // period != before // period:
            l.require(self.transferred // period == before // period + 1,
                      'test interval crossed more than one unserviced DMA period')
            self.period_wraps += 1
            if self.inject_clock != 'lost-period-event':
                self.period_signals += 1
                self.registers[l.CHANNEL, 4] = self.registers.get((l.CHANNEL, 4), 0) | l.EOC

    def api(self, name, a, b, c, d, e, f):
        if name == 'KeWaitForSingleObject' and a == BUS_EVENT:
            l.require(not self.bus_held and l.HW+0x60 in self.locks, 'I2C1 event ownership order')
            if self.inject_clock == 'no-bus-event':
                return 0x102
            self.bus_counts[0] += 1
            self.bus_held = True
            return 0
        if name == 'KeSetEvent' and a == BUS_EVENT:
            l.require(self.bus_held, 'released unheld I2C1 event')
            self.bus_counts[1] += 1
            self.bus_held = False
            return 0
        if name in l.CHIP_SYMBOLS:
            self.chips.append((self.phase, name))
        return super().api(name, a, b, c, d, e, f)


def state_case(link, name, end, osc, spare, inject, expected):
    h = ClockRun(link, end, osc, spare, inject)
    h.buffer()
    for s in (l.ACQUIRE, l.PAUSE):
        l.require(h.state(s) == 0 and not h.events, 'premature hardware access')
    h.phase = 'first-run'
    rc = h.state(l.RUN)
    l.require(rc == expected, f'{name}: first RUN {rc:#x} expected {expected:#x}')
    first = list(h.events)
    resume_status = None
    if rc:
        l.require(h.field('fault') and not h.field('running') and not h.chips, 'fault reached codec or lost latch')
        if inject == 'no-bus-event':
            l.require(not first, 'clock access despite no I2C1 ownership')
        else:
            l.require([(op,o,v) for _,op,o,v in first[:2]] == [('W',0x320,1<<12),('W',0x304,1<<12)], 'I2C1 setup order')
            if inject == 'bus-busy':
                l.require(len(first) == 2, 'busy bus continued into clock divider')
    else:
        l.require(h.field('running') and not h.field('fault'), 'start reported without engine')
        l.require([(op,o,v) for _,op,o,v in first[:2]] == [('W',0x320,1<<12),('W',0x304,1<<12)], 'wrong initial CAR writes')
        l.require(any(o==0x55c for _,_,o,_ in first) == (end==0x560), 'optional SPARE descriptor not respected')
        for phase, s in [('pause',l.PAUSE),('resume',l.RUN),('stop',l.STOP)]:
            h.phase = phase
            status = h.state(s)
            lost = phase == 'resume' and inject == 'lost-period-event'
            if phase == 'resume':
                resume_status = hex(status)
                l.require(h.period_wraps == 1 and h.period_signals == int(not lost),
                          'resume did not exercise precisely one DMA period boundary')
            l.require(status == (0xc0000186 if lost else 0), f'{phase}: unexpected {status:#x}')
            if lost:
                l.require(h.field('fault') and not h.field('running') and h.state(l.RUN) == l.IO_ERROR,
                          'resume lost its protection latch after a missed completion')
        l.require(not h.field('socOn') and not h.field('running'), 'hardware state left active')
    h.phase = 'free'
    h.release_buffer(False)
    l.require(h.bus_counts[0]==h.bus_counts[1] and not h.bus_held and not h.locks, 'unbalanced controls')
    l.require((h.registers[0,8] & 0x8000) and (h.registers[0,0x14] & 0x8000), 'I2C5 state bits touched')
    return h, dict(first_RUN=hex(rc), resume=resume_status, dma_wraps=h.period_wraps,
                   dma_period_signals=h.period_signals, accesses=len(h.events), trace_sha256=digest(h.events),
                   phase_counts=dict(Counter(e[0] for e in h.events)),
                   offsets=sorted({hex(e[2]) for e in h.events}, key=lambda x:int(x,16)),
                   first_writes=[(hex(o),hex(v)) for _,op,o,v in first[:4] if op=='W'],
                   chip_boundary_sha256=digest(h.chips), i2c1_grants_and_returns=h.bus_counts)


SCENARIOS = [('common',0x500,0xc0000000,12,'',0),('wide',0x560,0xc0000000,0,'',0),
             ('38.4-div2',0x560,0x54000000,4,'',0),('lost-period-on-resume',0x500,0xc0000000,0,'lost-period-event',0),
             ('wide-wrong-spare',0x560,0xc0000000,12,'',CONFIG),
             ('invalid-osc',0x500,0xf0000000,0,'',CONFIG),('bus-lock-timeout',0x500,0,0,'no-bus-event',BUSY),
             ('busy-after-i2c1-gate',0x500,0,0,'bus-busy',BUSY),('active-other-dma',0x560,0,0,'dma-busy',BUSY)]


def test_one(link):
    rows, normal, physical = {}, {}, Counter()
    for name, *params in SCENARIOS:
        h, rows[name] = state_case(link,name,*params)
        normal[name] = h.events
        physical.update(h.physical)
    cases = {}
    def fresh():
        h=ClockRun(link)
        h.phase='buffer-lifecycle'
        return h
    for d3 in (False,True):
        for destroy in (False,True):
            cases[f'stall_D{3 if d3 else 0}_'+('destroy' if destroy else 'free')] = l.stalled_release(fresh(),True,d3,destroy)
    cases['suspended_stop'] = l.suspended_stop(fresh())
    for n in range(3):
        cases[f'active_free_{n}_amp_faults'] = l.active_release(fresh(),True,n)
    return rows, normal, dict(physical), cases


def replay(old, new):
    a,b=linked(old),linked(new)
    oa,ot,op,oc=test_one(a)
    na,nt,np,nc=test_one(b)
    l.require(oa==na and ot==nt and oc==nc,'split mapping changed an access, state or fault result')
    l.require(not op.get('high') and np['high']>0 and np['base']>0 and sum(op.values())==sum(np.values()), 'second mapping was not exercised')
    return dict(playback_pairs=len(na), buffer_lifecycle_pairs=len(nc), playback=na, clocks_by_mapping={'old':op,'split':np},
                buffer_lifecycle=nc, same_logical_CAR_sequence=True, physical_audio_or_gpu_run=False,
                model='Linked ARM32 clock, I2C1 setup, state, DMA/stream methods and cleanup. Synthetic register, bus-ready, codec/amp, timing, interrupt and allocator inputs.')


if __name__ == '__main__':
    import build_split as b
    if sys.argv[1:]==['--baseline']:
        rows,_,moves,cases=test_one(linked(b.BASE))
        print('Verified baseline',len(rows),'state paths',len(cases),'lifecycle controls',moves)
    elif not sys.argv[1:]:
        print(json.dumps(replay(b.BASE,b.DEST),sort_keys=True,indent=2))
    else:
        raise SystemExit('Usage: playback_replay.py [--baseline]')
