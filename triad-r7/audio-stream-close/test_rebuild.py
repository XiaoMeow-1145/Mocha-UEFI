#!/usr/bin/python3 -B
"""Check the bounded producer against a real rejected MSVC MAP; use only scratch outputs."""
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import tempfile
import unittest

import rebuild


class Relink(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        b = rebuild.frozen
        cls.compare = rebuild.load('relink_test_compare', b.HERE.parent / 'audio-car-split/compare_build.py')
        cls.image = (b.FROZEN / cls.compare.SYS).read_bytes()
        cls.good = (b.FROZEN / cls.compare.MAP).read_bytes()
        cls.bad = (b.BUILDS / 'split-map-evidence-lkswh6mm/rebuilt-MochaAud.map').read_bytes()
        cls.image_sha = b.FROZEN_FILES[cls.compare.SYS]
        cls.map_sha = b.digest(b.canonical_map(cls.compare, cls.good, cls.image))

    def simulate(self, maps, image=None, change_object=False):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        inputs = {self.root / p.name: p.read_bytes()
                  for p in (rebuild.frozen.FROZEN / 'objects').glob('*.obj')}
        for path, data in inputs.items():
            path.write_bytes(data)
        obj = self.root / 'adapter.obj'
        self.calls = 0

        def invoke():
            raw = maps[self.calls]
            self.calls += 1
            (self.root / 'MochaAud.sys').write_bytes(self.image if image is None else image)
            (self.root / 'MochaAud.map').write_bytes(raw)
            if change_object:
                obj.write_bytes(b'changed input')
            return self.calls

        with redirect_stderr(StringIO()):
            return rebuild.checked_link(invoke, self.compare, 'original', self.root, inputs,
                                        self.image_sha, self.map_sha)

    def test_historical_raw_rejected_and_fresh_raw_accepted(self):
        with self.assertRaisesRegex(ValueError, 'Unwind target does not match named function'):
            rebuild.frozen.canonical_map(self.compare, self.bad, self.image)
        self.assertEqual(self.simulate([self.bad, self.good]), 2)
        self.assertEqual((self.root / 'MochaAud.map').read_bytes(), self.good)
        self.assertEqual(self.simulate([self.good]), 1)

    def test_stale_prefix_into_filter_object(self):
        # These are the 17 final offsets found in an actual link whose stale
        # prefix covered all of adapter.obj and SupportedFormat in filters.obj.
        offsets = (0xe8, 0xb8, 0x90, 0xe0, 0xd8, 0xa8, 0xa0, 0xb0, 0xf8,
                   0xd0, 0xc0, 0x100, 0xf0, 0x98, 0xc8, 0x108, 0x128)
        rows = self.good.splitlines(keepends=True)
        for i, row in enumerate(rows):
            match = rebuild.UNWIND_ROW.fullmatch(row)
            if match and int(match[1], 16) in offsets:
                offset = 8 * offsets.index(int(match[1], 16))
                rows[i] = (b' 0004:%08x' % offset + match[2] + b'%08x' % (0x409000 + offset) + match[6])
        self.assertEqual(self.simulate([b''.join(rows), self.good]), 2)

    def test_exhaustion_never_accepts_bad_map(self):
        with self.assertRaisesRegex(ValueError, 'exhausted'):
            self.simulate([self.bad] * rebuild.MAX_LINKS)
        self.assertEqual(self.calls, rebuild.MAX_LINKS)
        self.assertEqual((self.root / 'MochaAud.map').read_bytes(), self.bad)

    def test_other_differences_fail_without_relink(self):
        gate = next(r for r in self.bad.splitlines(keepends=True) if b'$pdata1$?Gate@Adapter' in r)
        corrected_gate = next(r for r in self.good.splitlines(keepends=True) if b'$pdata1$?Gate@Adapter' in r)
        for change in (self.bad.replace(gate, corrected_gate),  # gap in the stale prefix
                       self.bad.replace(gate, gate.replace(b'00409008', b'00409018')),
                       self.bad.replace(gate, gate.replace(b'adapter.obj', b'other.obj')),
                       self.bad.replace(gate, gate + gate), self.bad.replace(b'.xdata ', b'.wrong '),
                       self.bad + b'!', self.good + b'!'):
            with self.subTest(change=rebuild.frozen.digest(change)), self.assertRaises(ValueError):
                self.simulate([change])
            self.assertEqual(self.calls, 1)

    def test_changed_pe_and_objects_fail_without_relink(self):
        for kwargs, error in (({'image': self.image + b'!'}, 'PE identity'),
                              ({'change_object': True}, 'object changed')):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                self.simulate([self.bad], **kwargs)
            self.assertEqual(self.calls, 1)

    def test_all_frozen_coff_objects_match_the_control_identity(self):
        inputs = {p: p.read_bytes() for p in (rebuild.frozen.FROZEN / 'objects').glob('*.obj')}
        self.assertEqual(rebuild.object_digest(self.compare, inputs), rebuild.OBJECT_SHA['original'])
        adapter = next(p for p in inputs if p.name == 'adapter.obj')
        corrupt = bytearray(inputs[adapter])
        corrupt[-2] ^= 1  # COFF string table
        self.assertNotEqual(rebuild.object_digest(self.compare, {**inputs, adapter: corrupt}),
                            rebuild.OBJECT_SHA['original'])


if __name__ == '__main__':
    unittest.main()
