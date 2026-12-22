#!/usr/bin/env python3
"""Check the two real unsigned review ZIPs; create negative controls only in temp dirs."""
import hashlib
import json
from pathlib import Path
import re
import tempfile
import unittest
import warnings
import zipfile

import package_review as review


INF = 'driver/mochasd3.inf'
CAT = 'driver/mochasd3.cat'
CAT_RECORD = 'review/catalog.json'
LOADER = 'review/sdport-policy-15035.json'
V2_EVIDENCE = {LOADER, 'review/build-v1.json', 'review/wp-replay-15035.json',
               'review/policy-sources.json'}
ARCHIVE_PATHS = {
    'v1': review.CANDIDATE / 'mochasd3-15035-ARM32-UNSIGNED-review.zip',
    'v2': review.CANDIDATE / 'cmd-policy-v2/mochasd3-15035-ARM32-v2-UNSIGNED-review.zip',
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def entries(revision):
    with zipfile.ZipFile(review.ARCHIVES[revision], 'r') as src:
        return {name: src.read(name) for name in src.namelist()}


class PackageRevisionChecks(unittest.TestCase):
    def repack(self, revision, entries_, *, duplicate=None):
        """Keep the expected basename, regular ZIP members and a valid outer manifest."""
        temp = tempfile.TemporaryDirectory(prefix='sd3-archive-control-')
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / ARCHIVE_PATHS[revision].name
        data = dict(entries_)
        data['SHA256SUMS'] = review.sums(data)
        with zipfile.ZipFile(path, 'x', zipfile.ZIP_DEFLATED) as z:
            for name in sorted(data):
                z.writestr(name, data[name])
            if duplicate is not None:
                # Identical bytes: a dict-only checker would see entirely valid sums.
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore', UserWarning)
                    z.writestr(duplicate, data[duplicate])
        return path

    def test_originals_and_unmodified_repack(self):
        for revision, expected_path in ARCHIVE_PATHS.items():
            with self.subTest(revision=revision):
                self.assertEqual(review.ARCHIVES[revision], expected_path)
                data = entries(revision)
                self.assertEqual(data['SHA256SUMS'], review.sums(data))
                self.assertIn('SIGNING_REVIEW.md', data)
                record = review.check(expected_path, revision=revision)
                if revision == 'v1':
                    self.assertEqual(review.check(expected_path), record)
                    self.assertTrue(V2_EVIDENCE.isdisjoint(data))
                else:
                    self.assertTrue(V2_EVIDENCE.issubset(data))
                # Rule out a false positive in the negatives from simply repacking
                # or placing a copy under a different parent directory.
                self.assertEqual(review.check(self.repack(revision, data), revision=revision), record)

    def test_v2_signing_guide_links_resolve_in_archive(self):
        data = entries('v2')
        guide = data['SIGNING_REVIEW.md'].decode('utf-8')
        targets = re.findall(r'\]\((<[^>]+>|[^)\s]+)\)', guide)
        local = {t.strip('<>') for t in targets if not t.strip('<>').startswith(('http://', 'https://'))}
        self.assertTrue({INF, CAT, LOADER}.issubset(local))
        self.assertEqual(local.difference(data), set())

    def test_wrong_revision_and_no_autodetection(self):
        for actual, requested in [('v1', 'v2'), ('v2', 'v1')]:
            # Try the published basename AND the requested revision's basename.
            renamed = self.repack(requested, entries(actual))
            for path in (ARCHIVE_PATHS[actual], renamed):
                with self.subTest(actual=actual, requested=requested, filename=path.name):
                    with self.assertRaises(ValueError):
                        review.check(path, revision=requested)
                    if requested == 'v1':
                        with self.assertRaises(ValueError):
                            review.check(path)

    def test_foreign_catalog_with_correct_revision_inf(self):
        for revision, foreign in [('v2', 'v1'), ('v1', 'v2')]:
            with self.subTest(revision=revision, catalog=foreign):
                data, other = entries(revision), entries(foreign)
                self.assertNotEqual(data[INF], other[INF])
                self.assertNotEqual(data[CAT], other[CAT])
                # Keep the claimed raw CAT hash consistent, too. The authentic
                # foreign CTL still describes the other INF, not this INF.
                old_hash = sha256(data[CAT]).encode('ascii')
                self.assertIn(old_hash, data[CAT_RECORD])
                data[CAT] = other[CAT]
                data[CAT_RECORD] = data[CAT_RECORD].replace(old_hash, sha256(data[CAT]).encode('ascii'))
                path = self.repack(revision, data)
                with self.assertRaises(ValueError):
                    review.check(path, revision=revision)

    def test_changed_final_loader_write_protect_result(self):
        data = entries('v2')
        report = json.loads(data[LOADER])
        case = report['cases']['v2']
        self.assertEqual(case['ordinary_cached_wp_1']['24'], '0xC00000A2')
        unprotected = case['ordinary_cached_wp_0']['24']
        self.assertNotEqual(unprotected, '0xC00000A2')
        # Change just the protected CMD24 outcome; preserve all other report
        # bytes, including the original formatting and the other protected write.
        damaged, count = re.subn(rb'("24"\s*:\s*)"0xC00000A2"',
                                 lambda m: m[1] + json.dumps(unprotected).encode('ascii'),
                                 data[LOADER], count=1)
        self.assertEqual(count, 1)
        case['ordinary_cached_wp_1']['24'] = unprotected
        self.assertEqual(json.loads(damaged), report)
        data[LOADER] = damaged
        path = self.repack('v2', data)
        with self.assertRaises(ValueError):
            review.check(path, revision='v2')

    def test_extra_and_identical_duplicate_members(self):
        for revision in ARCHIVE_PATHS:
            data = entries(revision)
            extra = 'review/unexpected.txt'
            self.assertNotIn(extra, data)
            for kind, path in [('extra', self.repack(revision, data | {extra: b'unexpected'})),
                               ('duplicate', self.repack(revision, data, duplicate=INF))]:
                with self.subTest(revision=revision, kind=kind), self.assertRaises(ValueError):
                    review.check(path, revision=revision)


if __name__ == '__main__':
    unittest.main(verbosity=2)
