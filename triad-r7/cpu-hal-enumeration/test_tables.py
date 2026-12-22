"""Original-input checks. Run: python3 -B test_tables.py (little-endian host, cc)."""
import ctypes
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import tables

ROOT = tables.ROOT


def receipt(name):
    return json.loads((ROOT / name).read_bytes())


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ArchivedTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = tables.load_cases()

    def test_field_observation_and_image_identities(self):
        observation = receipt(tables.FIELD_PHOTO_RECORD)['cpu']
        self.assertEqual([observation[k] for k in ('madt_gicc_count', 'madt_enabled', 'windows_active_logical')],
                         [1, 1, 1])
        self.assertIs(observation['cpu0_schedule_ok'], True)
        mp = receipt('triad-r7/cpu-mp-topology/receipt.json')
        self.assertEqual(self.cases['field_single'].data, bytes.fromhex(mp['host_madt']['madt_hex']))
        self.assertIsNone(mp['field_dec7']['device_parking_physical_address'])
        self.assertIsNone(mp['field_dec7']['windows_per_core_scheduling'])
        # Static file hashes only. Neither the field nor the held image is executed.
        for name in (tables.FIELD_AUDIT, tables.HELD_AUDIT):
            r = receipt(name)
            image = (ROOT / name).with_name(r['image'])
            sha = hashlib.sha256()
            with image.open('rb') as stream:
                for chunk in iter(lambda: stream.read(1 << 20), b''):
                    sha.update(chunk)
            self.assertEqual((image.stat().st_size, sha.hexdigest()), (r['bytes'], r['sha256']))

    def test_conventional_disabled_control(self):
        for name, count in [('field_single', 1), ('candidate_four', 4), ('host_four', 4), ('disabled_secondaries', 4)]:
            with self.subTest(name=name):
                table = self.cases[name]
                data = table.data
                self.assertEqual((data[:4], struct.unpack_from('<I', data, 4)[0], sum(data) % 256, digest(data)),
                                 (b'APIC', len(data), 0, table.sha256))
                for uid in range(count):
                    offset = 44 + 76 * uid
                    flags = int(name != 'disabled_secondaries' or uid == 0)
                    self.assertEqual(struct.unpack_from('<4I', data, offset + 4), (uid, uid, flags, 1))
        original = self.cases['candidate_four'].data
        control = self.cases['disabled_secondaries'].data
        self.assertEqual(len(original), len(control))
        self.assertEqual([i for i in range(len(original)) if original[i] != control[i]], [9, 132, 208, 284])

    def test_host_composer(self):
        # Build *only* the freestanding byte composer as a native shared library.
        # The uint32_t records are the archived schema, not a new AP/VM execution.
        base = self.cases['field_single'].data
        fields = ('aff0 gicc_interface target_mask mpidr midr entry_cpsr entry_sctlr gicc_ctlr '
                  'wait_attempts sgis_acknowledged last_intack ack_lo ack_hi retained_id os_entry_marker '
                  'page fw_entry model_os_entry').split()
        rows = receipt(tables.HOST_WITNESSES)['rows']
        records = b''.join(struct.pack('<18I', *(r[k] for k in fields)) for r in rows)
        cfg = struct.pack('<7I', len(base), 372, len(rows), *receipt(tables.HOST_AUDIT)['pmu_gsiv_by_uid'])
        with tempfile.TemporaryDirectory() as temp:
            so = Path(temp) / 'composer.so'
            subprocess.run(['cc', '-std=c11', '-O2', '-fPIC', '-shared', ROOT / 'cpu-r6/topology/model_madt.c',
                            '-o', so], check=True, timeout=20)
            compose = ctypes.CDLL(str(so)).mocha_model_madt
            compose.argtypes = [ctypes.c_void_p] * 4
            compose.restype = ctypes.c_uint
            out = ctypes.create_string_buffer(372)
            self.assertEqual(compose(out, base, records, cfg), len(out))
            self.assertEqual(out.raw, self.cases['host_four'].data)

    def test_held_formatter(self):
        # Restore the exact generated PE1 publisher source from the archived DSDT
        # and build overlay. host_gates.fill() extracts only its table formatter.
        board_dir = ROOT / 'triad-r7/board'
        store = (ROOT / tables.BOARD_AUDIT).parent
        r = receipt(tables.BOARD_AUDIT)
        with patch.object(sys, 'path', [str(board_dir), *sys.path]):
            import build as board
            import host_gates
        branch = r['tables']['branches']['1']
        dsdt = (store / 'dsdt-1cpu.aml').read_bytes()
        self.assertEqual(digest(dsdt), branch['dsdt_sha256'])
        boundary = branch['control_bytes']
        base, audio = dsdt[36:boundary], dsdt[boundary:]
        declaration = 'static const u8 cpu_aml[] = {\n' + ','.join(map(hex, base)) + '\n};'
        plain, n = re.subn(r'^static const u8 cpu_aml\[\] = \{\n[^{}]*\n\};$', lambda _: declaration,
                           board.PUBLISHER.read_text(), flags=re.M)
        self.assertEqual(n, 1)
        plain = plain.replace('"MOCHAWPE"', '"MOCHASD3"')
        self.assertEqual(digest(plain.encode()), r['control']['generated_c'])
        text = board.overlay(plain, base, audio)
        self.assertEqual(digest(text.encode()), r['generated_c_sha256'])
        with tempfile.TemporaryDirectory() as temp:
            out = host_gates.fill(Path(temp), 'table-formatter', text)
        for n in (1, 4):
            self.assertEqual(out[n]['DSDT'], (store / f'dsdt-{n}cpu.aml').read_bytes())
            self.assertEqual(digest(out[n]['APIC']), r['tables']['branches'][str(n)]['madt_fixture_sha256'])
        self.assertEqual(out[4]['APIC'], self.cases['candidate_four'].data)


if __name__ == '__main__':
    unittest.main()
