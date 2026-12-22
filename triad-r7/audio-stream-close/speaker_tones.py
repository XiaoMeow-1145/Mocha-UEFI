#!/usr/bin/python3 -B
"""Follow the field stereo test through the repaired WaveRT driver to the two modeled TFA inputs."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import UUID
from zipfile import ZipFile

from unicorn.arm_const import UC_ARM_REG_SP

from format_open import CLOSE, HERE, RECEIPT, TRI, checked, need
import build_close

sys.dont_write_bytecode = True
sys.path[:0] = [str(TRI / 'audio-car-split'), str(TRI / 'audio-field-playback')]
import compare_build
import table_pair as aml
import playback as wave
from host_bridge import OsAudio, WAVE_ID
from evidence import AUDIO, DAC, SPEAKER
from inputs import Image
from arm_audio_host import ARG, WINDOWS_MMIO
from field_machine import FieldMachine
from speaker_model import CAR, DMA_BUS, LEFT, REGIONS, RIGHT

PARTS = HERE.parents[1] / 'build/windows-triad-r7'
REVIEW = PARTS / 'Mocha-15035-speaker-stream-close-publisher-review.zip'
DSDT_SHA = '75e2728bbcc02daf8019c5203f3eff4fb771ddddc5f224100f5a5e5c1f396ebd'
HIGH = len(REGIONS)
PHOTO = runpy.run_path(str(TRI / 'audio-path-photo/cache.py'))
TAG_ROUTE = PHOTO['tag_routes']


def board_spans():
    with ZipFile(REVIEW) as archive:
        board = archive.read('DSDT-1cpu-audio-split.aml')
    report = json.loads((PARTS / 'audio-stream-close-firmware/verification.json').read_bytes())
    need(wave.digest(board) == DSDT_SHA == report['tables']['DSDT']['sha256'] and
         report['unsigned_driver_sha256'] == CLOSE, 'Wrong firmware and driver pair')
    aml.pinned(*aml.PINS['decoder'])
    aml.pinned(*aml.PINS['iasl'])
    decode = runpy.run_path(str(aml.PINS['decoder'][0]))['decode']
    with TemporaryDirectory(prefix='mocha-tone-dsdt-') as tmp:
        audio = decode('DSDT', board, Path(tmp))['AUD0']
    need(audio['hid'] == 'MOCH0002' and audio['level_high_exclusive_gsi'] == [136], 'Wrong board audio node')
    return [(int(base, 16), int(length, 16)) for base, length in audio['fixed_rw_base_length']]


class SplitMachine(FieldMachine):
    def __init__(self, folder):
        identity = json.loads(checked(HERE / 'receipt.json', RECEIPT))['identity']
        checked(Path(build_close.__file__), identity['builder_sha256'])
        checked(Path(compare_build.__file__), identity['recipe_sha256']['triad-r7/audio-car-split/compare_build.py'])
        image = checked(folder / compare_build.SYS, CLOSE)
        linkmap = (folder / compare_build.MAP).read_bytes()
        need(wave.digest(build_close.canonical_map(compare_build, linkmap, image)) == identity['candidate_canonical_map_sha256'],
             'Wrong speaker link map')
        self.identities = CLOSE, wave.digest(linkmap)
        self.spans = board_spans()
        sizes = dict(self.spans)
        # The peripheral model indexes its 13 devices in this order. The high CAR
        # mapping has its own virtual page and addresses the same CAR peripheral.
        self.regions = tuple((base, sizes[base]) for base, _ in REGIONS) + ((aml.CAR + aml.START, sizes[aml.CAR + aml.START]),)
        need(len(self.spans) == len(self.regions) == len(sizes) and set(self.spans) == set(self.regions),
             'Unexpected DSDT resources')
        self.by_pa = {(aml.translated(base), length): i for i, (base, length) in enumerate(self.regions)}
        self.bridge = None
        self._load_verified(image, linkmap)

    def resource_list(self, translated, scenario):
        descriptors = [aml.m.mem(aml.translated(base) if translated else base, length) for base, length in self.spans]
        descriptors.append(aml.m.irq(0x6a) if translated else aml.m.irq(136, level=136))
        data = aml.m.cm(descriptors)
        ptr = self.alloc(len(data))
        self.uc.mem_write(ptr, data)
        return ptr

    def external(self, cpu, address, size, unused):
        name = self.stubs.get(address)
        if name == 'MmMapIoSpace':
            lo, hi, length, cache = (cpu.reg_read(r) for r in ARG)
            idx = self.by_pa[(lo | hi << 32, length)]
            need(not cache and idx not in self.mapped, 'Unexpected resource mapping')
            self.mapped.add(idx)
            cpu.reg_write(ARG[0], WINDOWS_MMIO + idx * 4096)
        elif name == 'MmUnmapIoSpace':
            ptr, length = (cpu.reg_read(r) for r in ARG[:2])
            idx, offset = divmod(ptr - WINDOWS_MMIO, 4096)
            need(idx in self.mapped and offset == 0 and length == self.regions[idx][1], 'Unexpected resource release')
            self.mapped.remove(idx)
        elif name == 'PcRegisterPhysicalConnection':
            fdo, src, src_pin, dst = (cpu.reg_read(r) for r in ARG)
            dst_pin = self.get(cpu.reg_read(UC_ARM_REG_SP))
            super().external(cpu, address, size, unused)
            need(fdo == self.fdo and cpu.reg_read(ARG[0]) == 0 and self.bridge is None,
                 'Unexpected physical connection registration')
            names = {port: label for label, port in self.ports.items()}
            self.bridge = [names[src], src_pin, names[dst], dst_pin]
        else:
            super().external(cpu, address, size, unused)

    def high_offset(self, offset, width):
        need(HIGH in self.mapped and width == 4 and offset % 4 == 0 and 0 <= offset <= self.regions[HIGH][1] - 4,
             'Access outside the mapped upper CAR window')
        return aml.START + offset

    def mmio_read(self, cpu, offset, width, slot):
        if slot[0] == HIGH:
            return self.hw.read(CAR, self.high_offset(offset, width))
        return super().mmio_read(cpu, offset, width, slot)

    def mmio_write(self, cpu, offset, width, value, slot):
        if slot[0] == HIGH:
            self.hw.write(CAR, self.high_offset(offset, width), value)
        else:
            super().mmio_write(cpu, offset, width, value, slot)


class SpeakerSession(wave.Session):
    proposal_access = 0x203  # The reviewed callback also supports KSPROPERTY_TYPE_GET.
    proposal_formats = PHOTO['loop']['TagSession'].proposal_formats + wave.NORMAL[1:]

    def __init__(self, folder):
        self._start(SplitMachine(folder))
        self.range = self.data_range  # The format bridge supplies the live pin's KSDATARANGE to MMDevAPI.

    def submit(self, instance, verb, data):
        status, size, after = self.propose(instance, verb, data)
        need(after == data and size == len(data), 'Format callback changed its proposal')
        return status, size

    def pin_fields(self):
        h = self.machine
        result = {}
        for name in ('Wave', 'Topology'):
            miniport = h.methods[h.ports[name]]
            getter = h.get(h.get(miniport) + 12)
            need(getter == (h.sym('?GetDescription@' + name + '@@') | 1), 'Wrong IMiniport::GetDescription')
            wave.ok(h.call(getter, miniport, self.out))
            desc = h.get(self.out)
            need(desc == h.sym('?' + name + 'Filter@@'), 'Wrong registered filter descriptor')
            stride, count, first, node_stride, node_count, nodes, edge_count, edges = wave.words(h, desc + 8, 8)
            expected_nodes = [DAC] if name == 'Wave' else []
            end = 0xffffffff  # PCFILTER_NODE
            expected_edges = [(end, 0, 0, 1), (0, 0, end, 1)] if name == 'Wave' else [(end, 0, end, 1)]
            need((stride, count, node_stride, node_count, edge_count) ==
                 (64, 2, 16, len(expected_nodes), len(expected_edges)), 'Wrong filter descriptor counts')
            node_types = [str(UUID(bytes_le=bytes(h.uc.mem_read(h.get(nodes + i * node_stride + 8), 16))))
                          for i in range(node_count)]
            connections = [wave.words(h, edges + i * 16, 4) for i in range(edge_count)]
            need(node_types == expected_nodes and connections == expected_edges, 'Unexpected registered filter path')
            pins = []
            for pin in range(count):
                flow, communication, category = wave.words(h, first + pin * stride + 40, 3)
                pins.append(dict(id=pin, ks_dataflow=flow, ks_communication=communication,
                                 category=str(UUID(bytes_le=bytes(h.uc.mem_read(category, 16))))))
            expected_pins = [(1, 1, AUDIO), (2, 0, AUDIO)] if name == 'Wave' else [(1, 0, AUDIO), (2, 0, SPEAKER)]
            need([(p['ks_dataflow'], p['ks_communication'], p['category']) for p in pins] == expected_pins,
                 'Unexpected registered host, bridge or speaker pin')
            result[name] = dict(pins=pins, nodes=node_types, connections=connections)
        need(h.bridge == ['Wave', 1, 'Topology', 0], 'Registered bridge differs from the COM fixture')
        return result

    def render(self, fmt, reference, checker):
        from field_client import run_client
        backend = RenderBuffer(self, fmt)
        client = run_client(checker, backend, fmt[64:])
        pcm = bytes(backend.submitted)
        need(client['exit_code'] == 0 and pcm == reference and backend.copied == len(pcm),
             'Field playback client failed or its released bytes differ from the independent queue capture')
        h, hw = self.machine, self.machine.hw
        need(backend.stopped and len(hw.serial) * 4 >= len(pcm), 'Client stopped before the test sequence drained')
        serial = wave.frame_bytes(hw.serial)
        bus = bytes(hw.apb_bytes)
        need(bus == pcm.ljust(len(bus), bytes(1)) and bus == serial + backend.pending_fifo,
             'Unexpected serial samples or pending FIFO data')
        sides = {}
        for slot, (addr, side) in enumerate(((LEFT, 'left'), (RIGHT, 'right'))):
            (first, enabled), (last, muted) = hw.bus.amps[addr].gates
            samples = hw.amp_samples[addr]
            need(enabled and not muted and 0 < first < 9600 and last >= 49920 and len(samples) == last - first,
                 'Amplifier did not cover both test tones: ' + side)
            selected = (hw.bus.amps[addr].reg[4] >> 3) & 3
            need(selected == slot + 1, 'Wrong TFA slot: ' + side)
            tone_start = 9600 if slot == 0 else 34560
            for i, (index, value) in enumerate(samples, first):
                need(index == i and value == struct.unpack_from('<h', serial, i * 4 + slot * 2)[0], 'TFA input differs: ' + side)
                need(value == 0 or tone_start <= i < tone_start + 15360, 'Tone in wrong channel or gap: ' + side)
            sides[side] = dict(i2c_address=hex(addr), slot=selected, first_frame=first, end_frame_exclusive=last,
                               nonzero_samples=sum(value != 0 for _, value in samples),
                               sha256=wave.digest(b''.join(struct.pack('<h', value) for _, value in samples)))
        need(all(row['nonzero_samples'] for row in sides.values()), 'A speaker input was silent for both tones')
        need(backend.periods > 0 and (h.irq_count, h.dpc_count, h.signals) == (backend.periods,) * 3,
             'Period completion, notification and refill counts differ')
        return dict(frames=len(pcm) // 4, pcm_sha256=wave.digest(pcm), driver_sha256=CLOSE, dsdt_sha256=DSDT_SHA,
                    irq=h.irq_count, dpc=h.dpc_count, signals=h.signals, banks_released=backend.periods, i2s_frames=len(hw.serial),
                    client=client, amplifier_inputs=sides, endpoint_state_on_tablet=None, channels_heard_on_tablet=None)


class RenderBuffer:
    """Model shared-mode buffering between the real client and the emulated WaveRT miniport."""
    capacity = wave.FRAMES

    def __init__(self, session, fmt):
        self.session, self.driver, self.fmt = session, session.machine, fmt
        self.submitted = bytearray()
        self.ring = self.copied = self.periods = self.played = 0
        self.running = self.stopped = False

    def initialize(self):
        need(not self.ring, 'Client initialized the same ring twice')
        self.ring = self.session.open_stream(self.fmt)
        wave.ok(wave.invoke(self.driver, self.session.stream, '?RegisterNotificationEvent@Stream@@', self.driver.notification))
        self.session.registered = True

    def position(self):
        cursor = self.session.position(stopped=not self.running)[0] // 4
        self.played += (cursor - self.played) % self.capacity
        need(self.played == len(self.driver.hw.serial), 'Unwrapped WaveRT play cursor differs from the serial output')
        return self.played

    def padding(self):
        return max(0, len(self.submitted) // 4 - self.position())

    def write(self, raw):
        need(self.ring and not self.stopped and raw and len(raw) % 4 == 0 and
             self.padding() + len(raw) // 4 <= self.capacity, 'Invalid client packet or buffer overrun')
        self.submitted.extend(raw)
        self.copy_available()

    def copy_available(self):
        # Keep client frames in order until the miniport releases their next DMA bank.
        limit = min(len(self.submitted), wave.RING + self.periods * wave.PERIOD)
        while self.copied < limit:
            offset = self.copied % wave.RING
            n = min(wave.RING - offset, limit - self.copied)
            self.driver.uc.mem_write(self.ring + offset, bytes(self.submitted[self.copied:self.copied + n]))
            self.copied += n

    def start(self):
        need(self.copied == wave.RING and not self.running, 'Client started without the full prefill')
        for state in (1, 2, 3):
            self.session.state(state)
        self.running = True

    def step(self, ms):
        h = self.driver
        need(self.running and 0 < ms <= 100, 'Unexpected client sleep while rendering')
        for _ in range(ms):
            h.advance(1000)
            h.deliver()
            h.step_monitor()
            if h.signals != self.periods:
                need(h.signals == len(h.hw.finished) == self.periods + 1, 'Skipped or spurious WaveRT notification')
                offset = (self.periods % wave.PERIODS) * wave.PERIOD
                need(h.hw.finished[self.periods] == DMA_BUS + offset, 'Wrong DMA bank released to the client')
                # Silence beyond the final client packet, including a partial last bank.
                h.uc.mem_write(self.ring + offset, bytes(wave.PERIOD))
                self.periods += 1
                self.copy_available()

    def ticks_ms(self):
        return self.driver.us // 1000

    def stop(self):
        need(self.running and not self.stopped, 'Client stopped outside RUN')
        self.session.state(2)
        self.pending_fifo = wave.frame_bytes(self.driver.hw.fifo)
        self.session.state(0)
        self.running, self.stopped = False, True


def discover(host, session, fields, graph, cache, parts, public_id):
    def route(fmt):
        return TAG_ROUTE.TagRoute(host.mm, host.crt, host.dos, session, fields, fmt, graph)

    # The public COM local ID and connector attributes were visible on Dec 4.
    # Windows still sends KS pin zero to this driver's live property handler.
    with patch.object(TAG_ROUTE, '_TagPath', PHOTO['public_path'](parts, public_id)):
        row = PHOTO['loop']['TagLoop'](host.builder, host.crt, route, host.short, cache).run_loop()
    pcm, *others = row['attempts']
    need(all(attempt['helper_hresult'] == '0x80070490' and attempt['returned'] is None for attempt in others),
         'Unexpected non-PCM host selection')
    if graph == 'connected':
        need(pcm['route']['format_bool'] == 1 and pcm['part_calls'] == [
            ['GetPart', 0, 'Wave0'], ['GetLocalId', 'Wave0', public_id],
            ['GetTopologyObject', 'Wave0', 'Wave'], ['GetDeviceId', 'Wave', WAVE_ID]], 'Wrong public playback part')
        local_writes = [op for op in pcm['store_calls'] if op['call'] == 'set' and op['key'] == 'local']
        op, = local_writes
        need((op['vt'], op['value'], op['hresult']) ==
             ('VT_UI4', public_id, '0x80030005' if cache == 'empty-readonly' else '0x00000000'),
             'Mandatory public part ID cache write differs')
    else:
        need(all(attempt['route']['field_callback'] is None for attempt in row['attempts']),
             'A disconnected route queried the playback pin')
    return row, pcm


def measure(folder):
    from field_tone import capture_field_audio
    samples, libraries, checker = capture_field_audio(OsAudio.library_names)
    host = OsAudio(lambda name: Image(name, libraries[name]))
    obs = json.loads(checked(PHOTO['OBS'], PHOTO['OBS_SHA']))
    parts = dict(zip(PHOTO['NAMES'], obs['upstream_parts'], strict=True))
    public_id = int(parts['Wave0']['local'], 16)
    need(obs['path_result'] == 'FORMAT_PAIR_SAMPLED' and public_id == 0x10000 and
         obs['render_endpoint']['topology_verified_media'] == r'ACPI\MOCH0002\0', 'Wrong public graph observation')
    controls = {}
    cases = (('missing_bridge', 'no-bridge-peer', 'empty', 48000),
             ('readonly_cache', 'connected', 'empty-readonly', 48000),
             ('unsupported_rate', 'connected', 'empty', 44100),
             ('playback', 'connected', 'empty', 48000))
    for case, graph, cache, rate in cases:
        session = SpeakerSession(folder)
        try:
            fields = session.pin_fields()
            decision, pcm = discover(host, session, fields, graph, cache, parts, public_id)
            fmt = query = None
            if decision['retained_part'] is not None:
                need(decision['retained_part'] == {'name': 'Wave0', 'tag': 1} and
                     session.wave == session.machine.methods[session.machine.ports['Wave']], 'Unexpected selected host pin')
                fmt, query = host.full_query(session, rate)
            observed = dict(session.counters(), irq=session.machine.irq_count, dpc=session.machine.dpc_count)
            need(not any((observed['new_stream_calls'], observed['irq'], observed['dpc'], observed['signal_count'],
                          observed['serial_frames'], *observed['amp_samples'].values())), 'Stream opened during discovery')
            if case in ('missing_bridge', 'readonly_cache'):
                expected = '0x80030005' if case == 'readonly_cache' else '0x80070490'
                need(query is None and pcm['helper_hresult'] == expected and decision['cleanup_hresult'] == '0x80070490',
                     'Unusable host retained after the format search')
                controls[case] = dict(pcm_hresult=expected, cleanup_hresult=decision['cleanup_hresult'],
                                      pcm_cache_operations=pcm['store_calls'], **observed)
            elif case == 'unsupported_rate':
                need(query and query['hresult'] == '0x00000000' and not query['supported'] and
                     query['callback']['ntstatus'] == '0xc0000272', 'Unsupported rate accepted or wrong rejection')
                controls[case] = dict(driver_status=query['callback']['ntstatus'], **observed)
            else:
                need(query and query['hresult'] == '0x00000000' and query['supported'], '48 kHz render pin unavailable')
                playback = session.render(fmt, samples, checker)
                dispatch, = session.machine.stream_dispatches
                route = dict(registered_filters=fields, registered_bridge=session.machine.bridge,
                             public_part_local_id=public_id, public_graph_observation_sha256=PHOTO['OBS_SHA'],
                             selected_ks_pin=dispatch['pin'], retained_part=decision['retained_part'],
                             builder_successor=decision['successor'], pcm_cache_operations=pcm['store_calls'])
        finally:
            session.close()
    return dict(field_wim_sha256='2c1094ebb5de29f41d0a6f1c9472d25c914c5819ba89236897bf7b7aab768100',
                host_libraries=host.libraries, route=route, controls=controls, playback=playback,
                scope='Dec 9 field libraries and checker, Dec 4 public part data, modeled topology and cache. '
                      'The Builder loop stops at its next search. The field client runs play_sequence on a supplied '
                      'WASAPI interface backed by the selected WaveRT pin. The digital model ends at the two TFA inputs.')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('build', type=Path, help='private verified stream-close ARMNT build')
    cli.add_argument('--verify', action='store_true', help='compare the entire replay with the recorded run')
    args = cli.parse_args()
    output = json.dumps(measure(args.build), sort_keys=True, indent=2, allow_nan=False) + '\n'
    if args.verify:
        need((HERE / 'speaker-tones.json').read_bytes() == output.encode('ascii'), 'Stored speaker replay differs')
        print('Verified field PCM at both modeled amplifier inputs and three rejected paths.')
    else:
        print(output, end='')


if __name__ == '__main__':
    main()
