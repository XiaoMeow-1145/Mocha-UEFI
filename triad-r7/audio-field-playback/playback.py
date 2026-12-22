#!/usr/bin/python3
"""Positive field WaveRT replay. No installed driver, OS endpoint, VM or physical speaker.

open_session(label, sys_bytes, map_bytes) starts one checked ARMNT miniport. Call
session.propose(instance, verb, fmt) on its registered filter property; play(complete_fmt)
uses the SAME Wave object and closes after one normal run. close() also works without play.
The standalone command plays a positive control on each image; it DOES NOT perform discovery.
"""
from pathlib import Path
import json
import struct
import sys
from uuid import UUID

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / 'audio-speaker/tests'), str(ROOT / 'audio-speaker')]
from field_machine import FieldMachine, PINS, digest
from arm_audio_host import COMMON
from profiles import FILES
from replay_audio import REF, amp_state, invoke, ok, pcm, profile_trace, shutdown_trace
from speaker_model import APB, CHANNEL, DMA_BUS, ENABLE, GLOBAL, I2S, LEFT, REGIONS, RIGHT, ROUTE

PIN = UUID('8c134960-51ad-11cf-878a-94f801c10000').bytes_le
AUDIO = UUID('73647561-0000-0010-8000-00aa00389b71').bytes_le
PCM = UUID('00000001-0000-0010-8000-00aa00389b71').bytes_le
WFX = UUID('05589f81-c356-11ce-bf01-00aa0055595a').bytes_le
SHORT = struct.pack('<4I', 64, 0, 0, 0) + AUDIO + PCM + WFX
RANGE_SHA = '3da7b2b0fd4c9153547d33cf06f3668404db63f1b0df6c55e574297b4c605aba'
# 85.33 ms per notification leaves the field's initial 5 ms + 50 ms progress window
# inside one bank. Thereafter the fixture delivers the level IRQ at every 1 ms step.
PERIOD = 16384
PERIODS = 3
RING = PERIODS * PERIOD
FRAMES = RING // 4
LIMITS = [
    'Single normal pin-0 stereo S16 48 kHz render; deterministic positive PCM ring, not a recording.',
    'Emulated ARMNT miniport with bounded PortCls/HAL, Tegra DMA/I2S and I2C register/packet models.',
    'Nominal 13 MHz oscillator and 48,000 LRCLK edges/s, 1 ms foreground interrupt servicing; no realtime scheduling.',
    'Nominal TFA revisions, factory MTP and DSP mailbox/status; DSP firmware instructions and analog circuitry not modeled.',
    'Bit comparison ends at each enabled, unmuted TFA digital input. No physical sound, power, quality or SPL measurement.',
]


def normal_format(rate):
    return (struct.pack('<4I',104,0,4,0) + AUDIO + PCM + WFX +
            struct.pack('<HHIIHHHHI',0xfffe,2,rate,4*rate,4,16,22,16,3) + PCM)


NORMAL = (SHORT, normal_format(48000), normal_format(44100))


def frame_bytes(frames):
    return b''.join(struct.pack('<hh', *v) for v in frames)


def words(h, p, n):
    return struct.unpack(f'<{n}I', h.uc.mem_read(p, n*4))


class Session:
    proposal_formats = NORMAL
    proposal_access = 0x202  # KSPROPERTY_TYPE_BASICSUPPORT | SET

    def __init__(self, label, image, linkmap):
        self.label = label
        self._start(FieldMachine(label, image, linkmap))

    def _start(self, h):
        self.machine = h
        self.closed = self.played = False
        self.stream = self.registered = 0
        driver = h.alloc(256)
        ok(h.call(h.entry, driver, h.alloc(8)))
        assert h.get(h.sym('__security_cookie_complement')) == 0xffffffff ^ h.get(h.sym('__security_cookie'))
        ok(h.call(h.add_device, driver, h.pdo))
        ok(h.call(h.start_device, h.fdo, h.irp, h.resource_obj))
        assert len(h.mapped) == len(h.regions) and h.isr and set(h.ports) == {'Wave', 'Topology'}
        h.step_monitor()
        assert h.monitor_return and not h.signaled
        self.wave = h.methods[h.ports['Wave']]
        self.out = h.alloc(32)
        ok(invoke(h, self.wave, '?GetDescription@Wave@@', self.out))
        self.descriptor = desc = h.get(self.out)
        assert desc == h.sym('?WaveFilter@@')
        _, automation, pin_size, pins, first = words(h, desc, 5)
        assert (pin_size, pins) == (64, 2) and words(h,first+32,4)[::2] == (1,1)
        size, count, self.item = words(h, automation, 3)
        prop_set, prop_id, access, self.handler = words(h, self.item, 4)
        assert (size, count, bytes(h.uc.mem_read(prop_set, 16)), prop_id, access, self.handler) == (
            16, 1, PIN, 14, self.proposal_access, h.sym('?ProposeFormat@@') | 1)
        self.range_address = h.get(h.get(first+36))
        assert self.range_address == h.sym('?pcmRange@@')
        self.data_range = bytes(h.uc.mem_read(self.range_address, 88))
        assert digest(self.data_range) == RANGE_SHA
        self.req, self.instance, self.value = h.alloc(64), h.alloc(8), h.alloc(104)

    def counters(self):
        h = self.machine
        return dict(new_stream_calls=h.hits['?NewStream@Wave@@'], signal_count=h.signals,
                    serial_frames=len(h.hw.serial), amp_samples={'left':len(h.hw.amp_samples[LEFT]),
                                                               'right':len(h.hw.amp_samples[RIGHT])})

    def propose(self, instance, verb, fmt):
        """Run the registered PCPROPERTY_ITEM for the normal KSP_PIN tail supplied by the caller."""
        h = self.machine
        if self.closed or self.played:
            raise RuntimeError('session is no longer accepting proposals')
        if instance != bytes(8) or verb != 2 or fmt not in self.proposal_formats:
            raise ValueError('unexpected format, instance or verb for this pin-0 replay')
        # PCPROPERTY_REQUEST: MajorTarget, MinorTarget, Node, PropertyItem, Verb,
        # InstanceSize, Instance, ValueSize, Value. PortCls strips the KSPROPERTY prefix.
        h.uc.mem_write(self.req, struct.pack('<9I', self.wave,0,0xffffffff,self.item,verb,8,self.instance,len(fmt),self.value))
        h.uc.mem_write(self.instance, bytes(instance))
        h.uc.mem_write(self.value, bytes(fmt))
        status = h.call(self.handler, self.req)
        return status, h.get(self.req+28), bytes(h.uc.mem_read(self.value, len(fmt)))

    def state(self, value):
        h = self.machine
        ok(invoke(h, self.stream, '?SetState@Stream@@', value))
        h.step_monitor()

    def position(self, stopped=False):
        h = self.machine
        ok(invoke(h, self.stream, '?GetPosition@Stream@@', self.out))
        result = [h.get(self.out,8), h.get(self.out+8,8)]
        expected = [0,0] if stopped else [(len(h.hw.serial)*4) % RING, (len(h.hw.apb_bytes)+16) % RING]
        assert result == expected, ('WaveRT position vs FIFO and DMA', result, expected)
        return result

    def close(self):
        """Drop held PortCls references, join the real monitor, and verify all modeled resources released."""
        if self.closed:
            return
        h = self.machine
        if self.stream:
            if self.registered:
                ok(invoke(h, self.stream, '?UnregisterNotificationEvent@Stream@@', h.notification))
                self.registered = 0
            if h.mdl:
                invoke(h, self.stream, '?FreeBufferWithNotification@Stream@@', h.mdl, RING)
            assert not h.common and not h.mdl
            assert h.call(h.get(h.get(self.stream)+8), self.stream) == 0
            self.stream = 0
        for obj in (self.wave, h.methods[h.ports['Topology']], h.power_adapter):
            assert h.call(h.get(h.get(obj)+8), obj) == 0
        assert not h.pools and not h.mapped and not h.isr and not h.queued and h.thread_closed
        assert not h.open_mutex and not h.locks and not h.hw.bus_owned and h.held_bus == h.bus_releases
        self.closed = True

    def open_stream(self, complete_fmt):
        if self.closed or self.played:
            raise RuntimeError('session is closed or has already played')
        if complete_fmt != normal_format(48000):
            raise ValueError('play requires the normal complete 48 kHz stereo S16 format')
        self.played = True
        h, out, fmt = self.machine, self.out, self.value
        h.uc.mem_write(fmt, bytes(complete_fmt))
        # The field miniport takes but does not use PPORTWAVERTSTREAM. Supply a real
        # guest pointer to a fail-closed modeled interface, not a fake stream result.
        port, table = h.alloc(8), h.alloc(64)
        h.put(port, table)
        for slot in range(16):
            h.put(table+slot*4, h.stub(f'unexpected PortWaveRTStream slot {slot}'))
        ok(invoke(h, self.wave, '?NewStream@Wave@@', out, port, 0, 0, fmt))
        self.stream = stream = h.get(out)
        dispatch, = h.stream_dispatches
        assert (dispatch['wave_object'],dispatch['port_stream'],dispatch['pin'],dispatch['capture'],dispatch['format_sha256']) == (
            hex(self.wave), hex(port), 0, 0, digest(complete_fmt))
        assert h.hits['?NewStream@Wave@@'] == 1 and stream in h.pools
        ok(invoke(h,stream,'?QueryInterface@Stream@@',h.sym('IID_IMiniportWaveRTStreamNotification'),out))
        assert h.get(out) == stream and h.call(h.get(h.get(stream)+8),stream) == 1
        ok(invoke(h,stream,'?SetFormat@Stream@@',fmt))
        ok(invoke(h,stream,'?AllocateBufferWithNotification@Stream@@',PERIODS,RING,out,out+4,out+8,out+12))
        mdl, size, offset, cache = words(h,out,4)
        assert (mdl,size,offset,cache) == (h.mdl,RING,0,0) and h.common == RING
        start_va, byte_count, byte_offset = words(h,mdl+16,3)
        ring_va = start_va + byte_offset + offset
        assert (ring_va,byte_count) == (COMMON,RING) and not any(h.uc.mem_read(ring_va,RING))
        return ring_va

    def play(self, complete_fmt):
        ring_va = self.open_stream(complete_fmt)
        h, size = self.machine, RING
        hw = h.hw
        stream = self.stream
        dispatch, = h.stream_dispatches
        stimulus = frame_bytes(pcm(i) for i in range(FRAMES))
        h.uc.mem_write(ring_va, stimulus)
        readback = bytes(h.uc.mem_read(ring_va, size))
        assert readback == stimulus
        ok(invoke(h,stream,'?RegisterNotificationEvent@Stream@@',h.notification))
        self.registered = True
        for value in (1, 2, 3):  # ACQUIRE, PAUSE, RUN
            self.state(value)
        assert hw.active and hw.bus.serial_clock() and not h.irq_count
        assert all(a.output and (a.reg[6] & 0xffa0) == 0x6000 for a in hw.bus.amps.values())
        assert [hw.bus.amps[a].reg[4] for a in (LEFT,RIGHT)] == [0x88ab,0x8893]
        assert h.hits['VerifyProgress'] == 1 and h.hits['Transferred'] == 2
        (t0,n0),(t1,n1) = h.progress_samples
        assert t1-t0 == 500000 and n1-n0 == 9600, 'DMA bus bytes independently observed during real VerifyProgress'
        for filename, (_, sha) in FILES.items():
            assert digest((REF/filename).read_bytes()) == sha
        profiles = profile_trace(h)
        clocks = hw.bus.rate(13000000)
        assert all(abs(rate-48000)<24 for rate in clocks)
        run_state = amp_state(h)
        positions = {'start':self.position()}
        health = [hw.bus.amps[a].health_reads for a in (LEFT, RIGHT)]
        for _ in range(550):
            h.advance(1000)
            h.deliver()
            h.step_monitor()
        assert h.monitor_polls == 1 and [hw.bus.amps[a].health_reads for a in (LEFT, RIGHT)] == [n+1 for n in health]
        positions['after_two_wraps'] = self.position()
        assert len(hw.finished) >= 2*PERIODS and hw.finished == [DMA_BUS+(i%PERIODS)*PERIOD for i in range(len(hw.finished))]
        assert len(hw.finished) == h.irq_count == h.dpc_count == h.signals
        self.state(2)
        assert hw.r[CHANNEL][0xc] & ENABLE and not hw.r[I2S][0] & ENABLE
        assert all(not a.output and a.reg[6] & 0x20 and not a.reg[9] & 0x18 for a in hw.bus.amps.values())
        paused_state = amp_state(h)
        positions['paused'] = self.position()
        counts = self.counters()
        h.advance(50000); h.deliver(); h.step_monitor()
        assert self.counters() == counts and positions['paused'] == self.position()
        # Expected values come from the just-read MDL contents by frame index, never
        # from a second output generator. Hash only OBSERVED bus/serial/amp buffers.
        serial = frame_bytes(hw.serial)
        assert len(serial) and serial + frame_bytes(hw.fifo) == hw.apb_bytes
        assert hw.apb_bytes == (readback * (len(hw.apb_bytes)//RING+1))[:len(hw.apb_bytes)]
        assert all(fr == struct.unpack_from('<hh',readback,(i%FRAMES)*4) for i,fr in enumerate(hw.serial))
        per_side = {}
        for slot, (addr, side) in enumerate(((LEFT,'left'),(RIGHT,'right'))):
            amp, samples = hw.bus.amps[addr], hw.amp_samples[addr]
            (begin,on),(end,off) = amp.gates
            assert on and not off and 0 < begin < end <= len(hw.serial)
            assert len(samples) == end-begin and all(index == begin+i and value == struct.unpack_from(
                '<h', readback, (index%FRAMES)*4 + slot*2)[0] for i,(index,value) in enumerate(samples)), side
            per_side[side] = dict(address=hex(addr), input_slot=slot+1, first_serial_frame=begin,
                end_serial_frame_exclusive=end, frames=len(samples), first_samples=[v for _,v in samples[:5]],
                sha256=digest(b''.join(struct.pack('<h',v) for _,v in samples)))
        assert per_side['left']['sha256'] != per_side['right']['sha256']
        pending_frames = len(hw.fifo)
        first_event = len(hw.bus.power_events)
        self.state(0)
        positions['stopped'] = self.position(stopped=True)
        assert not hw.active and not hw.bus.serial_clock() and not hw.fifo
        assert hw.r[GLOBAL][0x1c] == 0x80 and hw.r[ROUTE][0] == 2 and hw.r[I2S][8] == 0x20002
        assert not hw.r[APB][0] & ENABLE and not hw.r[I2S][0] & ENABLE
        assert all(a.reg[9] & 0x19 == 1 and a.reg[6] & 0x20 for a in hw.bus.amps.values())
        shut = shutdown_trace(hw.bus.power_events[first_event:])
        h.advance(50000); h.deliver(); h.step_monitor()
        assert self.counters() == counts and len(hw.apb_bytes) == len(serial)+4*pending_frames
        self.close()
        return dict(image=self.label, sys_sha256=h.identities[0], map_sha256=h.identities[1],
            scope=LIMITS, new_stream=dict(dispatch, stream_object=hex(stream), status='0x00000000'),
            states=['ACQUIRE','PAUSE','RUN','PAUSE','STOP'], run_status='0x00000000',
            ring=dict(frames=FRAMES,bytes=size,period_bytes=PERIOD,periods=PERIODS,sha256=digest(readback)),
            apbif=dict(frames=len(hw.apb_bytes)//4,sha256=digest(hw.apb_bytes)),
            i2s=dict(frames=len(hw.serial),sha256=digest(serial),flushed_paused_fifo_frames=pending_frames),
            amp_inputs=per_side, amp_states=dict(run=run_state,paused=paused_state,stop=amp_state(h)),
            monitor=dict(health_polls=h.monitor_polls, joined=h.joined, thread_handle_closed=h.thread_closed),
            verify_progress=dict(elapsed_100ns=t1-t0, measured_apb_bytes=n1-n0),
            irq_dpc_notifications=[h.irq_count,h.dpc_count,h.signals], positions_bytes=positions,
            period_offsets=[a-DMA_BUS for a in hw.finished], modeled_pll_rates_hz=clocks,
            vendor_profile_wire_checks=profiles, shutdown_order=shut, counters=self.counters())


def open_session(label, image, linkmap):
    return Session(label, image, linkmap)


def standalone():
    sys.path.insert(0, str(HERE.parent/'audio-field-proposal'))
    import field
    _, _, _, signed, archived = field.held()
    expected_output = None
    for label in PINS:
        image, link = ((signed, field.COMPANION.read_bytes()) if label == 'signed' else
                       tuple((field.OUT/label/name).read_bytes() for name in ('MochaAud.sys','MochaAud.map')))
        if label == 'control':
            assert image == archived
        session = open_session(label, image, link)
        statuses = [session.propose(bytes(8),2,x) for x in NORMAL]
        assert statuses == list(zip([0xc00000bb if label=='candidate' else 0xc0000272,0,0xc0000272],map(len,NORMAL),NORMAL))
        assert session.counters() == dict(new_stream_calls=0,signal_count=0,serial_frames=0,amp_samples={'left':0,'right':0})
        report = session.play(NORMAL[1])
        outputs = {k:report[k] for k in ('ring','apbif','i2s','amp_inputs','irq_dpc_notifications')}
        if expected_output is None:
            expected_output = outputs
        assert outputs == expected_output
        print(json.dumps(dict(image=label, direct_playback_control=True, proposals=[hex(s[0]) for s in statuses],
                              **outputs),sort_keys=True), flush=True)


if __name__ == '__main__':
    standalone()
