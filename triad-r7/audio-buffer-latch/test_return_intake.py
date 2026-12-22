#!/usr/bin/python3 -B
"""Host-only checks on existing release bytes; substitutions stay in memory."""
import inspect
import json
from pathlib import Path
import sys
import unittest
from zipfile import ZipFile

sys.dont_write_bytecode = True
from return_intake import review

HISTORY = Path(__file__).resolve().parent.parent / 'audio-release-intake'
sys.path.insert(0, str(HISTORY))
import intake
import inventory
from test_catalog_sig import target_fields

CAT, INF, SYS = intake.NAMES
INVENTORY_SHA = 'a4a6938b7d908671883c84a459dad951c621f9b0af73149ee9e479ec7de34e68'
LATCH_SHA = '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35'


class ReturnIntakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        field = intake.field
        raw = (HISTORY / 'inventory.json').read_bytes()
        intake.require(intake.sha(raw) == INVENTORY_SHA, 'unexpected release inventory')
        expected = [p['files'] for p in json.loads(raw)['packages']]

        intake.require(intake.file_sha(field.RELEASE) == field.RELEASE_SHA, 'unexpected field archive')
        with ZipFile(field.RELEASE) as archive:
            cls.field = {n: field.member(archive, 'drivers/audio/' + n) for n in intake.NAMES}
        cls.older = [intake.flat(path, strict=False) for path in inventory.LOOSE[:3]]
        cls.releases = [cls.field, *cls.older]
        hashes = [{n: intake.sha(b) for n, b in files.items()} for files in cls.releases]
        intake.require(hashes[0] == intake.PINS and len(expected) == len(hashes) == 4 and
                       all(h in hashes for h in expected), 'unexpected signed release fixtures')

        cls.guard = intake.guarded_reference()
        cls.latch = (intake.ROOT / 'build/windows-triad-r7/audio-buffer-latch-1/unsigned' / SYS).read_bytes()
        cls.control = (field.OUT / 'control' / SYS).read_bytes()
        cls.discovery = (field.OUT / 'candidate' / SYS).read_bytes()
        for data, pin in [(cls.latch, LATCH_SHA), (cls.control, field.LINKED), (cls.discovery, intake.CANDIDATE_SHA)]:
            intake.require(intake.sha(data) == pin, 'unexpected unsigned reference: ' + pin)

    def denied(self, files):
        result = review(files)
        self.assertIs(result['preflight_ok'], False)
        self.assertIs(result['guest_code_integrity_evaluated'], False)
        self.assertIs(result['ready_for_device'], False)
        return result

    def test_review_has_no_caller_selected_reference_or_anchor(self):
        self.assertEqual(list(inspect.signature(review).parameters), ['files'])

    def test_four_intact_releases_are_covered_but_none_is_either_repair(self):
        for files in self.releases:
            with self.subTest(signed_sys=intake.sha(files[SYS])):
                r = self.denied(files)
                self.assertIs(r['exact_latch_link'], False)
                self.assertIs(r['exact_retired_guard_link'], False)
                self.assertIs(r['catalog_covers_exact_named_pair'], True)
                self.assertIs(r['has_embedded_signature_table'], True)
                is_field = files is self.field
                self.assertIs(r['same_inf_as_field'], is_field)
                self.assertIs(r['same_audio_leaf_as_console'], is_field)
                if is_field:
                    self.assertEqual(r['field_anchor_offline_verification'],
                                     {'catalog': True, 'embedded_sys': True, 'catalog_for_sys': True})
                else:
                    self.assertIsNone(r['field_anchor_offline_verification'])

    def test_unsigned_link_identity_membership_and_signature_are_separate(self):
        # The unsigned field control still has the signed field SYS's catalog digest.
        for name, data, latch, guard, covered in (
            ('latch repair', self.latch, True, False, False),
            ('retired guard', self.guard, False, True, False),
            ('discovery only', self.discovery, False, False, False),
            ('unsigned field control', self.control, False, False, True),
        ):
            with self.subTest(link=name):
                r = self.denied(self.field | {SYS: data})
                self.assertIs(r['exact_latch_link'], latch)
                self.assertIs(r['exact_retired_guard_link'], guard)
                self.assertIs(r['same_inf_as_field'], True)
                self.assertIs(r['same_audio_leaf_as_console'], True)
                self.assertIs(r['catalog_covers_exact_named_pair'], covered)
                self.assertIs(r['has_embedded_signature_table'], False)
                self.assertIsNone(r['field_anchor_offline_verification'])

    def test_good_field_signatures_do_not_cover_an_older_inf(self):
        r = self.denied(self.field | {INF: self.older[0][INF]})
        self.assertIs(r['same_audio_leaf_as_console'], True)
        self.assertIs(r['has_embedded_signature_table'], True)
        self.assertIs(r['same_inf_as_field'], False)
        self.assertIs(r['catalog_covers_exact_named_pair'], False)
        self.assertIsNone(r['field_anchor_offline_verification'])

    def test_modified_catalog_content_or_signature_is_rejected(self):
        cat = self.field[CAT]
        _, ctl_id, signature = target_fields(cat)
        for name, part in [('CTL list ID', ctl_id), ('primary signature', signature)]:
            with self.subTest(changed=name):
                self.assertEqual(cat.count(part), 1)
                i = cat.index(part)
                changed = cat[:i] + bytes([cat[i] ^ 1]) + cat[i+1:]
                with self.assertRaisesRegex(ValueError, 'catalog primary signature: invalid:'):
                    review(self.field | {CAT: changed})


if __name__ == '__main__':
    unittest.main()
