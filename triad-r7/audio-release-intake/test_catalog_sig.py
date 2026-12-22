"""Read-only checks against the four real CAT byte streams. No test signs anything."""
from hashlib import sha256
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from catalog_sig import MAX_CATALOG_BYTES, der_fields, verify_catalog_signature

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / 'build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip'
OLD = ROOT / 'build/windows-avwifi-15035'
LOOSE = OLD / 'audio-windows/package'
RELEASED = OLD / 'package/releases/avwifi-ca4aa5e3-r2b/DISM/AVWiFi/packages/02/MochaAud.cat'
# (path or zip member name, complete CAT SHA-256, embedded signing leaf DER SHA-256)
FIXTURES = [
    ('drivers/audio/MochaAud.cat', 'c4062af6104a2d5475a626c6ce83bd78b415f6070c7c5f6ffe5567f802746cf9',
     'd01c12e2fad150e85fe6c481fa55a37ee5bab5382ad11a2fc3fa73041e65f437'),
    ('rollback/audio/MochaAud.cat', '65de4a575e0458ba919f5ad0bceda598580c5f448ef1734efcd21ac84a83720f',
     '5fea4c9747fb0e7efb5a758f91e5d25fbbaadffde75eb686cf90689446359116'),
    (LOOSE / '821845ab4453146472564777de07a76e1a0b5b3cc816797cd54ef7e6eaedd646/MochaAud.cat',
     '0c1f507362d1ef82af68ec3cb25b0af3ce0dbb1275cc7bd7a2a745674d24a737',
     '08429166ec2bb84c68f5faaaf7879daf40d7ad54b248532679a699bc7773a32d'),
    (LOOSE / 'de44116696bb114cdc7467a10e065f545ca0a6199ed92ee4c15b38f72f848b03/MochaAud.cat',
     '8699c5db6d5c78010c336c9cc7413347c231dfabe6465c0aeea18a82058ff279',
     '9ee51d6c98c78ce6485e91cb94a1c0e506da7f5f2ba7d58c689b181a910836f2'),
]


def target_fields(raw):
    """Locate precise existing fields so flips cannot hit a length, certificate or unrelated byte."""
    outer, = der_fields(raw, [0x30])
    _, wrapper = der_fields(outer, [6, 0xa0])
    signed, = der_fields(wrapper, [0x30])
    _, _, encap, _, signers = der_fields(signed, [2, 0x31, 0x30, 0xa0, 0x31])
    _, wrapped_ctl = der_fields(encap, [6, 0xa0])
    ctl, = der_fields(wrapped_ctl, [0x30])
    (_, _), (tag, ctl_id), *_ = der_fields(ctl)
    if tag != 4 or len(ctl_id) != 16:
        raise ValueError('fixture does not contain the expected CTL list identifier')
    signer, = der_fields(signers, [0x30])
    _, _, _, _, _, signature = der_fields(signer, [2, 0x30, 0x30, 0xa0, 0x30, 4])
    return wrapped_ctl, ctl_id, signature


class CatalogSignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = []
        with ZipFile(ARCHIVE) as archive:
            for source, expected_cat, leaf in FIXTURES:
                if isinstance(source, Path):
                    raw = source.read_bytes()
                else:
                    member = archive.getinfo(source)
                    if not 0 < member.file_size <= MAX_CATALOG_BYTES:
                        raise ValueError('unexpected test CAT size')
                    raw = archive.read(member)  # only the public CAT, no extraction
                if sha256(raw).hexdigest() != expected_cat:
                    raise ValueError('unexpected CAT fixture: ' + str(source))
                cls.cases.append((source, raw, leaf))

    def flip(self, raw, field):
        self.assertGreater(len(field), 0)
        self.assertEqual(raw.count(field), 1)
        index = raw.index(field)
        return raw[:index] + bytes([raw[index] ^ 1]) + raw[index + 1:]

    def test_positive_paths_and_bytes(self):
        for source, raw, leaf in self.cases:
            with self.subTest(source=source):
                is_path = isinstance(source, Path)
                r = verify_catalog_signature(source if is_path else raw)
                self.assertEqual(r['status'], 'verified', r['reason'])
                self.assertIs(r['cms_signature_valid'], True)
                self.assertIs(r['content_digest_matches'], True)
                self.assertEqual(r['input_type'], 'path' if is_path else 'bytes')
                self.assertEqual(r['catalog_sha256'], sha256(raw).hexdigest())
                self.assertEqual(r['claimed_signer']['embedded_certificate_sha256'], leaf)
                self.assertEqual([s['certificate_sha256'] for s in r['verified_signers']], [leaf])
                self.assertIs(r['member_bytes_evaluated'], False)
                self.assertIs(r['guest_trust_evaluated'], False)
        self.assertEqual(RELEASED.read_bytes(), self.cases[1][1])

    def test_content_bit_changes_digest_not_signature_octets(self):
        for source, raw, _ in self.cases:
            with self.subTest(source=source):
                _, ctl_id, signature = target_fields(raw)
                changed = self.flip(raw, ctl_id)
                self.assertEqual(target_fields(changed)[2], signature)
                r = verify_catalog_signature(changed)
                self.assertEqual(r['status'], 'invalid')
                self.assertIs(r['content_digest_matches'], False)
                self.assertIs(r['cms_signature_valid'], False)
                self.assertIn('messageDigest', r['reason'])
                self.assertEqual(r['verified_signers'], [])

    def test_signature_only_bit_preserves_claim_and_digest_but_fails_openssl(self):
        for source, raw, _ in self.cases:
            with self.subTest(source=source):
                wrapped_ctl, _, signature = target_fields(raw)
                changed = self.flip(raw, signature)
                self.assertEqual(target_fields(changed)[0], wrapped_ctl)
                before = verify_catalog_signature(raw)
                after = verify_catalog_signature(changed)
                self.assertEqual(after['claimed_signer'], before['claimed_signer'])
                self.assertEqual(after['ctl_content_sha256'], before['ctl_content_sha256'])
                self.assertIs(after['content_digest_matches'], True)
                self.assertEqual(after['status'], 'invalid')
                self.assertIs(after['cms_signature_valid'], False)
                self.assertIn('OpenSSL smime failed', after['reason'])
                self.assertEqual(after['verified_signers'], [])

    def test_other_encapsulation_declined(self):
        raw = self.cases[0][1]
        wrapped, _, _ = target_fields(raw)
        self.assertEqual(raw.count(wrapped), 1)
        # Change only the SEQUENCE tag to an OCTET STRING; not the native CAT profile.
        result = verify_catalog_signature(raw.replace(wrapped, b'\x04' + wrapped[1:]))
        self.assertEqual(result['status'], 'unsupported')
        self.assertIsNone(result['cms_signature_valid'])
        self.assertEqual(result['verified_signers'], [])

    def test_truncation_and_missing_verifier_fail_closed(self):
        raw = self.cases[0][1]
        self.assertEqual(verify_catalog_signature(raw[:-1])['status'], 'invalid')
        with patch.dict(os.environ, PATH=''):
            r = verify_catalog_signature(raw)
        self.assertEqual(r['status'], 'error')
        self.assertIsNone(r['cms_signature_valid'])
        self.assertEqual(r['verified_signers'], [])


if __name__ == '__main__':
    unittest.main()
