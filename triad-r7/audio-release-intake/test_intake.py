"""Read-only release intake integration tests. Only directory-shape tests create dummy files."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import intake
from test_catalog_sig import target_fields

CAT, INF, SYS = intake.NAMES
OLD = intake.ROOT / 'build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/DISM/AVWiFi/packages/02'
GUARDED = intake.ROOT / 'build/windows-triad-r7/audio-host-proposal-1/candidate/unsigned/MochaAud.sys'
FIELD_HASHES = {CAT: 'c4062af6104a2d5475a626c6ce83bd78b415f6070c7c5f6ffe5567f802746cf9',
                INF: '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d',
                SYS: '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'}
FIELD_LEAF = 'd01c12e2fad150e85fe6c481fa55a37ee5bab5382ad11a2fc3fa73041e65f437'
OLD_LEAF = '5fea4c9747fb0e7efb5a758f91e5d25fbbaadffde75eb686cf90689446359116'


class HeldReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files, cls.der, cls.rows, cls.control, cls.field_fix = intake.baseline()
        cls.old = intake.flat(OLD)
        cls.guarded = GUARDED.read_bytes()
        if sha256(cls.guarded).hexdigest() != 'e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4':
            raise ValueError('unexpected held guarded candidate')

    def check_ineligible(self, files, reference):
        r = intake.review(files, self.der, self.control, reference)
        self.assertIs(r['eligible_for_separate_ram_review'], False)
        self.assertIs(r['guest_code_integrity_evaluated'], False)
        return r

    def test_intact_field_cryptography_is_positive_but_no_fix(self):
        self.assertEqual({n: sha256(b).hexdigest() for n, b in self.files.items()}, FIELD_HASHES)
        self.assertEqual(sha256(self.der).hexdigest(), FIELD_LEAF)
        self.assertEqual(sha256(self.control).hexdigest(), '23a7e2e286e152de054a95b70b67ea454c4497d6e7210f6691eafffd87c92acc')
        self.assertEqual(sha256(self.field_fix).hexdigest(), 'f2cdad6d897e9b78c3ba7151f429a148cadaba1fe3487a01587c1150e7a1fede')
        pins = {'Drivers/Audio/' + n: (1, h) for n, h in FIELD_HASHES.items()} | {'Trust/audio.cer': (11, FIELD_LEAF)}
        self.assertEqual({n: (r['group'], r['sha256']) for n, r in self.rows.items()}, pins)
        r = self.check_ineligible(self.files, self.guarded)
        self.assertIs(r['catalog_primary_signature_verified'], True)
        self.assertEqual(r['catalog_signer_sha256'], [FIELD_LEAF])
        self.assertIs(r['catalog_covers_exact_named_pair'], True)
        self.assertIs(r['same_inf_as_field'], True)
        self.assertIs(r['exact_field_link'], True)
        self.assertIs(r['exact_repaired_link'], False)
        self.assertEqual(r['field_anchor_offline_verification'], {'catalog': True, 'embedded_sys': True, 'catalog_for_sys': True})

    def test_genuine_old_release_is_covered_but_not_field_signer_or_fix(self):
        r = self.check_ineligible(self.old, self.guarded)
        self.assertIs(r['catalog_primary_signature_verified'], True)
        self.assertEqual(r['catalog_signer_sha256'], [OLD_LEAF])
        self.assertIs(r['catalog_covers_exact_named_pair'], True)
        self.assertIs(r['has_embedded_signature_table'], True)
        self.assertIs(r['same_audio_leaf_as_console'], False)
        self.assertIs(r['exact_field_link'], False)
        self.assertIs(r['exact_repaired_link'], False)
        self.assertIsNone(r['field_anchor_offline_verification'])

    def test_valid_field_signature_does_not_cover_mixed_inf(self):
        r = self.check_ineligible(self.files | {INF: self.old[INF]}, self.guarded)
        self.assertIs(r['catalog_primary_signature_verified'], True)
        self.assertEqual(r['catalog_signer_sha256'], [FIELD_LEAF])
        self.assertIs(r['catalog_covers_exact_named_pair'], False)
        self.assertIn(INF, r['coverage_error'])
        self.assertIs(r['same_inf_as_field'], False)
        self.assertIsNone(r['field_anchor_offline_verification'])

    def test_same_link_distinguishes_signed_control_and_two_repair_references(self):
        signed = self.files[SYS]
        self.assertTrue(intake.same_link(signed, self.control))
        self.assertFalse(intake.same_link(signed, self.field_fix))
        self.assertFalse(intake.same_link(signed, self.guarded))
        self.assertFalse(intake.same_link(self.field_fix, self.guarded))
        with self.assertRaisesRegex(ValueError, 'reference link must be unsigned'):
            intake.same_link(signed, signed)

    def test_unsigned_control_membership_and_exact_unsigned_repairs_are_insufficient(self):
        # The control has the same SIP digest as the signed field driver, but no embedded signature.
        for name, sys_bytes, reference, covered, is_fix in (
            ('control', self.control, self.guarded, True, False),
            ('field proposal', self.field_fix, self.field_fix, False, True),
            ('guarded proposal', self.guarded, self.guarded, False, True),
        ):
            with self.subTest(name=name):
                r = self.check_ineligible(self.files | {SYS: sys_bytes}, reference)
                self.assertIs(r['catalog_primary_signature_verified'], True)
                self.assertIs(r['exact_repaired_link'], is_fix)
                self.assertIs(r['catalog_covers_exact_named_pair'], covered)
                self.assertIs(r['has_embedded_signature_table'], False)
                self.assertIsNone(r['field_anchor_offline_verification'])
                if not covered:
                    self.assertIn(SYS, r['coverage_error'])

    def test_review_rejects_changed_ctl_or_primary_signature(self):
        raw = self.files[CAT]
        _, list_id, signature = target_fields(raw)
        for field, reason in [(list_id, 'messageDigest'), (signature, 'OpenSSL smime failed')]:
            with self.subTest(reason=reason):
                self.assertEqual(raw.count(field), 1)
                i = raw.index(field)
                changed = raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:]
                with self.assertRaisesRegex(ValueError, 'catalog primary signature: invalid: .*' + reason):
                    intake.review(self.files | {CAT: changed}, self.der, self.control, self.guarded)


class FlatInputTests(unittest.TestCase):
    def test_rejects_malformed_flat_inputs_before_any_review(self):
        reasons = {'missing': 'expected one of each', 'extra': 'only the three', 'symlink': 'bounded regular',
                   'over limit': 'bounded regular', 'case duplicate': 'expected one of each'}
        for case, reason in reasons.items():
            with self.subTest(case=case), TemporaryDirectory() as temp:
                base = Path(temp)
                folder = base / 'input'
                folder.mkdir()
                for n in intake.NAMES:
                    p = folder / n
                    if n == SYS and case == 'missing':
                        continue
                    if n == SYS and case == 'symlink':
                        target = base / 'placeholder.txt'
                        target.write_text('placeholder', encoding='ascii')
                        p.symlink_to(target)
                    elif n == SYS and case == 'over limit':
                        with p.open('xb') as f:
                            f.truncate(intake.CAP + 1)
                    else:
                        p.write_text('not a package member', encoding='ascii')
                if case == 'extra':
                    (folder / 'extra.txt').write_text('extra', encoding='ascii')
                if case == 'case duplicate':
                    (folder / CAT.swapcase()).write_text('duplicate', encoding='ascii')
                with self.assertRaisesRegex(ValueError, reason):
                    intake.flat(folder)

    def test_no_follow_on_input_directory_itself(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / 'input'
            folder.mkdir()
            link = root / 'link'
            link.symlink_to(folder, target_is_directory=True)
            with self.assertRaises(OSError):
                intake.flat(link)


if __name__ == '__main__':
    unittest.main()
