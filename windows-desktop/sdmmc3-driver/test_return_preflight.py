#!/usr/bin/env python3
"""Offline controls using the v1 review ZIP, flat unsigned v2 driver and 15035 WIM."""
import contextlib
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

import return_preflight as pre
from package_review import ARCHIVE, CANDIDATE, HERE, ROOT
from catalog_trial import der_fields

sys.path.insert(0, str(HERE.parent))
from deploy_media import run

WIM = ROOT / '.deps/windows-media/15035-arm32/sources/install.wim'
ORIG_CAT = 'servicing/Packages/Microsoft-OneCore-SD-Package~31bf3856ad364e35~arm~~10.0.15035.0.cat'
ORIG_HASH = '195bb81793805d9cc6be6d2f765b9dc2b6a0323e284892c4416a0940eb366d40'
LEAF = 'aa7a675277fdc8092647737c1b60771d0182808c8048a59dc9d399f09566c2f5'
CTL_DIGEST = 'd7b28dae69e2d5d52e4c93dfc6aa2fa4c91ea1e9541fbfd077413f489f85ec45'
MEMBERS = {'sdbus.inf': '58179b7cc1c7c38fc96cfa9acab86c723f728b038ec4222884b91f4cc236f8fa',
           'sdbus.sys': '25dad92a841400225395150bad77fa92efe7b932356b4b8fafd3c5375e5b07c4',
           'sdstor.inf': 'c1aac6f7a47392e88f698633de17dde701e99aa0bcf721f36ab631574ad1f965',
           'sdstor.sys': 'dfdfc390842fbdc4ce872fdb8e806d63856a2d6919eb6f214abed0694b7e474b'}


def extract(path):
    return run('wimlib-imagex', 'extract', WIM, '1', 'Windows/' + path, '--to-stdout').stdout


def flip(data, i):
    copy = bytearray(data)
    copy[i] ^= 1
    return bytes(copy)


class ReturnChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = extract(ORIG_CAT)
        if hashlib.sha256(cls.cat).hexdigest() != ORIG_HASH:
            raise AssertionError('unexpected 15035 catalog')
        cls.files = {}
        for stem, revision in [('sdbus', '46b7ef2ef789b29b'), ('sdstor', '291713b70dbf6d45')]:
            for ext in ('.inf', '.sys'):
                name = stem + ext
                cls.files[name] = extract('System32/DriverStore/FileRepository/' + stem + '.inf_arm_' + revision + '/' + name)
        cls.specs = pre.member_specs(cls.files)
        with zipfile.ZipFile(ARCHIVE) as z:
            cls.boards = {'v1': {n: z.read('driver/' + n) for n in (pre.INF, pre.SYS, pre.CAT)}}
        cls.boards['v2'] = pre.flat_files(CANDIDATE / 'cmd-policy-v2/driver')

    @contextlib.contextmanager
    def board_dir(self, changes=None, *, revision='v1'):
        with tempfile.TemporaryDirectory(prefix='sd3-return-test-') as tmp:
            d = Path(tmp)
            for n, data in (self.boards[revision] | (changes or {})).items():
                (d/n).write_bytes(data)
            yield d

    def test_original_contents_and_signer(self):
        result = pre.verify_catalog(self.cat, self.specs)
        self.assertEqual(result['member_sha256'], MEMBERS)
        self.assertEqual(result['ctl_content_sha256'], CTL_DIGEST)
        self.assertEqual([s['certificate_sha256'] for s in result['primary_signers']], [LEAF])

    def test_original_signature_corruption(self):
        outer, = der_fields(self.cat, [0x30]); _, wrapper = der_fields(outer, [6, 0xa0])
        sd, = der_fields(wrapper, [0x30]); signer, = der_fields(der_fields(sd)[-1][1], [0x30])
        signature = der_fields(signer)[5][1]
        self.assertEqual(self.cat.count(signature), 1)
        with self.assertRaisesRegex(ValueError, 'OpenSSL smime failed'):
            pre.verify_catalog(flip(self.cat, self.cat.index(signature)), self.specs)

    def test_original_signed_content_corruption(self):
        expected = self.specs['sdbus.sys'][0]
        self.assertIn(expected, self.cat)
        with self.assertRaisesRegex(ValueError, 'signed attributes do not match'):
            pre.verify_catalog(flip(self.cat, self.cat.index(expected)), self.specs)

    def test_wrong_member_type(self):
        wrong = {'sdbus.sys': (self.specs['sdbus.sys'][0], pre.INF_SIP)}
        with self.assertRaisesRegex(ValueError, 'incorrect SHA-256 indirect digest or type'):
            pre.verify_catalog(self.cat, wrong)

    def assert_cli_rejects(self, fixture, revision, reason):
        with self.board_dir(revision=fixture) as d:
            cmd = [sys.executable, '-B', str(HERE/'return_preflight.py'), str(d)]
            if revision is not None:
                cmd.extend(('--revision', revision))
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report['status'], 'preflight_not_accepted')
            self.assertEqual(report['reviewed_revision'], 'v1' if revision is None else revision)
            self.assertIn(reason, report['reason'])
            self.assertIs(report['deployment_authorized'], False)
            self.assertEqual(report['target_policy_trust'], 'not_tested')
            self.assertEqual({p.name: p.read_bytes() for p in d.iterdir()}, self.boards[fixture])

    def test_unsigned_board_cli_and_unchanged_inputs(self):
        for fixture, revision in [('v1', None), ('v2', 'v2')]:
            with self.subTest(fixture=fixture, revision=revision):
                self.assert_cli_rejects(fixture, revision, 'no primary signer')

    def test_revision_mismatch_and_no_autodetection(self):
        for fixture, revision in [('v1', 'v2'), ('v2', 'v1'), ('v2', None)]:
            with self.subTest(fixture=fixture, revision=revision):
                self.assert_cli_rejects(fixture, revision, 'INF differs')

    def test_unknown_revision(self):
        with self.board_dir() as d:
            with self.assertRaisesRegex(ValueError, 'unknown reviewed revision'):
                pre.check(d, revision='v3')
        self.assert_cli_rejects('v1', 'v3', 'unknown reviewed revision')

    def test_signed_but_unrelated_catalog(self):
        for revision in self.boards:
            changes = {pre.CAT: self.cat}
            with self.subTest(revision=revision), self.board_dir(changes, revision=revision) as d:
                with self.assertRaisesRegex(ValueError, 'missing signed SHA-256 members: mochasd3.inf, mochasd3.sys'):
                    pre.check(d, revision=revision)
                self.assertEqual({p.name: p.read_bytes() for p in d.iterdir()}, self.boards[revision] | changes)

    def test_changed_board_inf(self):
        with self.board_dir({pre.INF: flip(self.boards['v1'][pre.INF], -3)}) as d:
            with self.assertRaisesRegex(ValueError, 'INF differs'):
                pre.check(d)

    def test_changed_board_image(self):
        with self.board_dir({pre.SYS: flip(self.boards['v1'][pre.SYS], -1)}) as d:
            with self.assertRaisesRegex(ValueError, 'SYS image digest differs'):
                pre.check(d)

    def test_pe_checksum_is_not_the_code_digest(self):
        original = self.boards['v1'][pre.SYS]
        pe = struct.unpack_from('<I', original, 60)[0]
        changed = flip(original, pe + 24 + 64)
        self.assertNotEqual(hashlib.sha256(changed).digest(), hashlib.sha256(original).digest())
        self.assertEqual(pre.member_specs({pre.SYS: changed}), pre.member_specs({pre.SYS: original}))
        with self.board_dir({pre.SYS: changed}) as d:
            with self.assertRaisesRegex(ValueError, 'no primary signer'):
                pre.check(d)

    def test_extra_file_or_missing_member(self):
        with self.board_dir({'extra.txt': b'not part of the return'}) as d:
            with self.assertRaisesRegex(ValueError, 'expected only'):
                pre.check(d)
        with self.board_dir() as d:
            (d/pre.CAT).unlink()
            with self.assertRaisesRegex(ValueError, 'expected only'):
                pre.check(d)

    def test_symlink_and_size_limit(self):
        with self.board_dir() as d:
            (d/pre.CAT).unlink(); (d/pre.CAT).symlink_to(d/pre.INF)
            with self.assertRaisesRegex(ValueError, 'regular file'):
                pre.check(d)
        with self.board_dir() as d:
            with (d/pre.CAT).open('r+b') as f:
                f.truncate(pre.MAX_SIZE[pre.CAT] + 1)
            with self.assertRaisesRegex(ValueError, 'unexpected size'):
                pre.check(d)


if __name__ == '__main__':
    unittest.main(verbosity=2)
