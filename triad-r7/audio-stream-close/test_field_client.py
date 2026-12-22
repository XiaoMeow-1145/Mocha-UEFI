"""Offline client-boundary tests with an independent, 100-frame-quantized transport."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import unittest
from uuid import UUID

from field_client import run_client
from field_tone import field_pcm, PCM_SHA


SOURCE = Path(__file__).resolve().parents[2] / 'av-pe-r6/audio-details/regression.py'
# Same 40-byte WAVEFORMATEXTENSIBLE as the KS PCM16 fixture, independently encoded.
MIX = struct.pack('<HHIIHHHHI', 0xfffe, 2, 48_000, 192_000, 4, 16, 22, 16, 3)
MIX += UUID('00000001-0000-0010-8000-00aa00389b71').bytes_le
CLOCK_BASE = (1 << 33) - 256


class Transport:
    capacity = 12_288

    def __init__(self, frozen=False):
        self.frozen = frozen
        self.pcm = bytearray()
        self.consumed = self.elapsed = 0
        self.events = []

    def initialize(self):
        self.events.append('initialize')

    def padding(self):
        return len(self.pcm) // 4 - self.consumed

    def write(self, raw):
        if len(raw) % 4 or self.padding() + len(raw) // 4 > self.capacity:
            raise ValueError('Transport capacity exceeded')
        self.pcm.extend(raw)

    def start(self):
        self.events.append('start')

    def step(self, ms):
        self.elapsed += ms
        due = self.elapsed * 48 // 100 * 100
        self.consumed = min(due, len(self.pcm) // 4)

    def ticks_ms(self):
        return (1 << 32) - 32 + self.elapsed

    def position(self):
        return CLOCK_BASE if self.frozen else CLOCK_BASE + self.consumed

    def stop(self):
        self.events.append('stop')


class FieldClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = spec_from_file_location('field_client_regression', SOURCE)
        cls.replay = module_from_spec(spec)
        spec.loader.exec_module(cls.replay)

    def test_advancing_and_frozen_clocks(self):
        reference = field_pcm()
        for frozen in (False, True):
            with self.subTest(frozen=frozen):
                backend = Transport(frozen=frozen)
                got = run_client(self.replay, backend, MIX)
                self.assertEqual(json.loads(json.dumps(got)), got)
                self.assertEqual(got['exit_code'], 17 if frozen else 0)
                self.assertEqual((got['submitted_frames'], got['submitted_bytes']), (59_520, 238_080))
                self.assertEqual(backend.pcm, reference)
                self.assertEqual(got['pcm_sha256'], PCM_SHA)
                writes = got['release_frames']
                self.assertEqual(writes[0], backend.capacity)
                self.assertEqual(set(writes[1:-1]), {100, 200})
                self.assertIn(writes[-1], (32, 132))
                self.assertEqual(got['calls']['render.GetBuffer'], got['calls']['render.ReleaseBuffer'])
                self.assertEqual(got['calls']['render.ReleaseBuffer'], len(writes))
                self.assertEqual(sum(writes), 59_520)
                self.assertEqual(got['padding_frames'][0], backend.capacity)
                self.assertEqual(got['padding_frames'][-1], 0)
                self.assertEqual(got['releases'], dict(clock=1, render=1, format=1, client=1))
                self.assertEqual(backend.events, ['initialize', 'start', 'stop'])
                if frozen:
                    self.assertEqual(backend.elapsed, 6000)
                    self.assertGreater(len(got['clock_positions']), 2)
                    self.assertEqual(set(got['clock_positions']), {CLOCK_BASE})
                    self.assertEqual(got['log'], ['audio did not drain with advancing clock'])
                else:
                    self.assertEqual(got['clock_positions'], [CLOCK_BASE, CLOCK_BASE + 59_520])
                    self.assertIn('played_frames=59520', got['log'][0])

    def test_failed_calls_release_owned_interfaces(self):
        all_releases = dict(clock=1, render=1, format=1, client=1)
        for method, call, label, frames, events, releases in (
                ('endpoint.Activate', 1, 'open bound WASAPI client', 0, [], {}),
                ('client.GetMixFormat', 1, 'GetMixFormat', 0, [], dict(client=1)),
                ('client.GetService', 2, 'clock service', 0, ['initialize'], dict(render=1, format=1, client=1)),
                ('render.GetBuffer', 2, 'submit', 12_288, ['initialize', 'start', 'stop'], all_releases),
                ('render.ReleaseBuffer', 2, 'submit', 12_288, ['initialize', 'start', 'stop'], all_releases),
                ('clock.GetPosition', 2, 'played clock', 59_520, ['initialize', 'start', 'stop'], all_releases),
                ('client.Stop', 1, 'Stop', 59_520, ['initialize', 'start'], all_releases)):
            with self.subTest(method=method):
                backend = Transport()
                got = run_client(self.replay, backend, MIX, fault=(method, call, 0x88890004))
                self.assertEqual(got['exit_code'], 15)
                self.assertEqual(got['calls'][method], call)
                self.assertEqual(got['submitted_frames'], frames)
                self.assertEqual(backend.pcm, field_pcm()[:frames * 4])
                self.assertEqual(backend.events, events)
                self.assertEqual(got['stopped'], 'stop' in events)
                self.assertEqual(got['calls'].get('client.Stop', 0), int('start' in events))
                self.assertEqual(got['releases'], releases)
                self.assertEqual(got['log'], [f'{label} hr=0x88890004'])

    def test_wrong_subformat(self):
        backend = Transport()
        got = run_client(self.replay, backend, MIX[:-1] + bytes([MIX[-1] ^ 1]))
        self.assertEqual((got['exit_code'], got['submitted_frames'], got['initialized']), (15, 0, False))
        self.assertEqual(got['releases'], dict(format=1, client=1))
        self.assertEqual(got['log'], ['no supported 48000 Hz stereo mix; no audio submitted'])
        self.assertEqual(backend.events, [])

    def test_unusable_capacity(self):
        for invalid in (0, 96_001):
            with self.subTest(capacity=invalid):
                backend = Transport()
                backend.capacity = invalid
                got = run_client(self.replay, backend, MIX)
                self.assertEqual((got['exit_code'], got['capacity_frames'], got['submitted_frames']), (15, invalid, 0))
                self.assertEqual(backend.events, ['initialize'])
                self.assertEqual(got['log'], ['unusable audio buffer'])
                self.assertEqual(got['releases'], dict(format=1, client=1))


if __name__ == '__main__':
    unittest.main()
