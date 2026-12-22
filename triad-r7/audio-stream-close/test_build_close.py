#!/usr/bin/python3 -B
"""Fast builder guard tests; the full WDK reproduction is a separate operation."""
from pathlib import Path
import tempfile
import unittest

import build_close as build


class ScratchBuilder(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tree = self.root / 'src'
        (self.tree / 'audio-windows').mkdir(parents=True)
        self.cpp = self.tree / 'audio-windows/adapter.cpp'
        self.cpp.write_bytes(b'original\n')

    def patch(self, name):
        return (f'--- a/{name}\n+++ b/{name}\n@@ -1 +1 @@\n-original\n+changed\n').encode('ascii')

    def test_patch_source_inventory(self):
        name = 'audio-windows/adapter.cpp'
        after, changed = build.apply_close(self.tree, self.patch(name))
        self.assertEqual(changed, [name])
        self.assertEqual(after, {name: build.digest(b'changed\n')})
        self.assertEqual(self.cpp.read_bytes(), b'changed\n')

    def test_unapproved_second_path_fails_before_any_edit(self):
        disallowed = self.tree / 'audio-windows/filters.cpp'
        disallowed.write_bytes(b'original\n')
        with self.assertRaisesRegex(ValueError, 'Forbidden patch paths'):
            build.apply_close(self.tree, self.patch('audio-windows/adapter.cpp') +
                              self.patch('audio-windows/filters.cpp'))
        self.assertEqual(self.cpp.read_bytes(), b'original\n')
        self.assertEqual(disallowed.read_bytes(), b'original\n')

    def test_no_existing_or_dangling_output(self):
        output = self.root / 'result'
        self.assertEqual(build.new_path(output), output)
        link = self.root / 'dangling'
        link.symlink_to(output)
        for existing in (self.tree, self.cpp, link):
            with self.subTest(path=existing), self.assertRaisesRegex(ValueError, 'NEW folder'):
                build.build(existing)
        with self.assertRaisesRegex(ValueError, 'outside the project'):
            build.new_path(build.FROZEN / 'future-driver')

    def test_not_a_private_source(self):
        outside = self.root / 'outside'
        outside.write_bytes(b'original\n')
        (self.tree / 'audio-windows/board.h').symlink_to(outside)
        with self.assertRaisesRegex(ValueError, 'Not a private source file'):
            build.apply_close(self.tree, self.patch('audio-windows/board.h'))
        self.assertEqual(outside.read_bytes(), b'original\n')


class UnwindIdentity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        path = build.HERE.parent / 'audio-car-split/compare_build.py'
        spec = importlib.util.spec_from_file_location('close_map_tests', path)
        cls.compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.compare)
        cls.image = (build.FROZEN / cls.compare.SYS).read_bytes()
        cls.raw = (build.FROZEN / cls.compare.MAP).read_bytes()

    def test_permute_unwind_rows_with_correct_addresses(self):
        rows = self.raw.splitlines(keepends=True)
        i = next(i for i, row in enumerate(rows) if b' $pdata' in row)
        rows[i], rows[i+1] = rows[i+1], rows[i]
        self.assertEqual(build.canonical_map(self.compare, b''.join(rows), self.image),
                         build.canonical_map(self.compare, self.raw, self.image))

    def test_reject_correctly_formatted_but_wrong_unwind_address(self):
        rows = self.raw.splitlines(keepends=True)
        i, = [i for i, r in enumerate(rows) if b'$pdata1$?Gate@Adapter@@' in r]
        rows[i] = rows[i].replace(b'0004:000000b8', b'0004:00000008').replace(b'004090b8', b'00409008')
        with self.assertRaisesRegex(ValueError, 'Unwind target does not match named function'):
            build.canonical_map(self.compare, b''.join(rows), self.image)


if __name__ == '__main__':
    unittest.main()
