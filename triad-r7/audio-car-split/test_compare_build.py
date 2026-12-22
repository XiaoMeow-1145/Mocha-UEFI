#!/usr/bin/python3 -B
"""Immutable inputs: compare synthetic map controls and mutate real artifacts in memory."""
from pathlib import Path
import unittest

import compare_build as check

FROZEN = Path(__file__).resolve().parents[2] / 'build/windows-triad-r7/audio-car-split-1'


def row(symbol, *, offset=b'00000010', va=b'00401010', flags=b'f i', owner=b'board.obj'):
    return b' 0001:' + offset + b'       ' + symbol + b' ' + va + b' ' + flags + b'   ' + owner + b'\r\n'


A, B = row(b'alpha'), row(b'beta', flags=b'f')
NEXT = row(b'gamma', offset=b'00000018', va=b'00401018')
S, T = row(b'static1'), row(b'static2', flags=b'')
TRANSITION = b'\r\n entry point at        0001:00000000\r\n\r\n' + check.STATIC + b'\r\n\r\n'


def fixture(public=A+B+NEXT, static=S+T):
    return b' Link output\r\n 0001:00000000 00000080H .text CODE\r\n' + check.PUBLIC + b'\r\n\r\n' + public + TRANSITION + static


class MapControls(unittest.TestCase):
    def test_permutations(self):
        base = fixture()
        self.assertTrue(check.compare_maps(base, base)['raw_equal'])
        comparison = check.compare_maps(base, fixture(B+A+NEXT, T+S))
        self.assertFalse(comparison['raw_equal'])
        self.assertEqual([r['block'] for r in comparison['permuted_runs']], ['public', 'static'])

    def test_rejected_maps(self):
        base = fixture()
        for what, changed in {
            'symbol': base.replace(b'alpha ', b'wrong ', 1),
            'owner': base.replace(b'board.obj', b'other.obj', 1),
            'flags': base.replace(b'f i', b'f  ', 1),
            'section': base.replace(b'0001:00000010', b'0002:00000010', 1),
            'offset': base.replace(b'0001:00000010', b'0001:00000020', 1),
            'va': base.replace(b'00401010', b'00401020', 1),
            'rows': fixture(A+NEXT),
            'duplicate': fixture(A+A+NEXT),
            'address-order': fixture(NEXT+B+A),
            'public-static': fixture(S+B+NEXT, A+T),
            'blank': base.replace(b'\r\n\r\n', b'\r\n', 1),
            'line-ending': base.replace(b'\r\n', b'\n', 1),
            'section-table': base.replace(b'.text CODE', b'.text DATA'),
            'entry': base.replace(b'at        0001:00000000', b'at        0001:00000008'),
            'header': base.replace(b'Link output', b'Other build'),
            'trailing-data': base + b' ',
        }.items():
            with self.subTest(what=what), self.assertRaises(ValueError):
                check.compare_maps(base, changed)
        for barrier in (b'\r\n', NEXT, b'  unparsed linker note\r\n'):
            with self.subTest(barrier=barrier), self.assertRaises(ValueError):
                check.compare_maps(fixture(A+barrier+B), fixture(B+barrier+A))


class RealArtifactControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = check.read_files(FROZEN)

    def test_own_raw_digests(self):
        files = self.files
        check.checked_manifest(files)
        for key in (check.SYS, check.MAP, check.FILTER, check.PROBE):
            with self.subTest(stale=key), self.assertRaisesRegex(ValueError, 'does not match its own manifest'):
                check.checked_manifest({**files, key: files[key] + b'!'})

    def test_binary_manifest_protections(self):
        import build_split as build
        import pefile
        for name, flag in [(check.SYS, 0x4000), (check.PROBE, 0x100)]:
            with pefile.PE(data=self.files[name]) as pe:
                build.check_protections(pe, flag, name)
                pe.OPTIONAL_HEADER.DllCharacteristics &= ~flag
                with self.assertRaisesRegex(ValueError, 'PE protections'):
                    build.check_protections(pe, flag, name)
                pe.OPTIONAL_HEADER.DllCharacteristics |= flag
                pe.sections[0].Characteristics |= 0xa0000000
                with self.assertRaisesRegex(ValueError, 'writable executable'):
                    build.check_protections(pe, flag, name)
        data = self.files[check.BUILD]
        self.assertIn(b'ARMNT 15035', data)
        _, a = check.checked_manifest(self.files)
        _, b = check.checked_manifest({**self.files, check.BUILD: data.replace(b'ARMNT 15035', b'ARMNT 99999')})
        with self.assertRaisesRegex(ValueError, 'differs at byte'):
            check.identical(a, b, 'manifest')

    def test_object(self):
        obj = self.files[check.FILTER]
        check.compare_object(obj, obj, 'filters.obj')
        different = bytearray(obj)
        different[4] ^= 1
        check.compare_object(obj, different, 'filters.obj')
        different[-1] ^= 1  # Outside all permitted COFF metadata fields.
        with self.assertRaisesRegex(ValueError, 'beyond permitted COFF metadata'):
            check.compare_object(obj, different, 'filters.obj')

    def test_actual_pdata_address_mutation(self):
        original = self.files[check.MAP]
        rows = original.splitlines(keepends=True)
        i, = [i for i, r in enumerate(rows) if b'$pdata1$?Gate@Adapter@@' in r]
        self.assertTrue(rows[i].startswith(b' 0004:000000b8 '))
        rows[i] = rows[i].replace(b'0004:000000b8', b'0004:00000008').replace(b'004090b8', b'00409008')
        with self.assertRaisesRegex(ValueError, 'non-permutation map differences'):
            check.compare_maps(original, b''.join(rows))


if __name__ == '__main__':
    unittest.main()
