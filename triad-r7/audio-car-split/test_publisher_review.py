#!/usr/bin/python3 -B
"""Host-only tests for the audio CAR-split publisher review archive."""
import json
import sys
import unittest
from pathlib import Path
from io import BytesIO
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import publisher_review as pr

OUT_SHA = '7db9fd5cfbbee4648cb5c713b512f35050ecbb50e1c935df4dc6c031193fb6bc'
MEMBER_HASHES = {
    'MochaAud.inf.reference.bin': '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d',
    'MochaAud.sys.unsigned.bin': 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05',
    'REVIEW.txt': '05cc43497772361acd6be428ead3acbf8d025e683412cdbee71635bf81c8186d',
    'manifest.json': 'b736e7979ea8fa9616137b6e09bab18a910eb6193493e4ce754e1c787df3066e',
    'table-pair.json': 'cf32d81da97602397b9d489e96f550da9ede4b5dc92510c99488a266152716b4',
    'verification.json': '618841a27916e91b5b00f4940778b5f813cfbc1409ae34ed06c9d880817e4f25',
}

class PublisherReviewArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.members = pr.inputs()
        cls.raw = pr.OUT.read_bytes()

    def test_archive_is_canonical_and_matches_outfile(self):
        self.assertEqual(pr.digest(self.raw), OUT_SHA)
        pr.verify(self.raw, self.members)
        self.assertEqual(pr.archive(self.members), self.raw)

    def test_manifest_pins_split_references_and_evidence(self):
        manifest = json.loads(self.members['manifest.json'])
        self.assertEqual(manifest['schema'], 'mocha-15035-speaker-car-split-publisher-review-v1')
        self.assertEqual(manifest['payloads']['MochaAud.sys.unsigned.bin']['sha256'], pr.SPLIT_SHA)
        self.assertEqual(manifest['unsigned_program_sip_sha256'], pr.SPLIT_SIP)
        self.assertEqual(manifest['model_evidence_sha256'], pr.EVIDENCE)
        self.assertEqual(manifest['repair_contract']['gpu_gap'], '[0x280, 0x298)')
        self.assertEqual(manifest['current_intake_profile']['signed_return_names'],
                         ['MochaAud.cat', 'MochaAud.inf', 'MochaAud.sys'])

    def test_payloads_are_exact_unsigned_split_and_field_inf(self):
        self.assertEqual(pr.digest(self.members[pr.SYS_BLOB]), pr.SPLIT_SHA)
        self.assertEqual(pr.digest(self.members[pr.INF_BLOB]), MEMBER_HASHES[pr.INF_BLOB])
        import intake
        self.assertEqual(pr.digest(self.members[pr.INF_BLOB]), intake.PINS[intake.INF])
        self.assertNotEqual(pr.digest(self.members[pr.SYS_BLOB]), '4079747d84bb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35')

    def test_evidence_files_are_in_archive_and_pinned(self):
        with ZipFile(BytesIO(self.raw)) as z:
            self.assertEqual(z.namelist(), sorted(self.members))
        for name, pin in pr.EVIDENCE.items():
            self.assertEqual(pr.digest(self.members[name]), pin)

    def test_notice_disclaims_signature_authority_and_device_use(self):
        notice = self.members['REVIEW.txt'].decode('utf-8')
        self.assertIn('NOT a signed driver package', notice)
        self.assertIn('Do not place these unsigned bytes on the tablet', notice)
        self.assertIn('cannot supply signing authority', notice)
        self.assertIn('CAR', notice)

    def test_modified_payload_or_manifest_is_rejected(self):
        for name in self.members:
            with self.subTest(member=name):
                data = self.members[name]
                changed = data[:-1] + bytes([data[-1] ^ 1])
                with self.assertRaisesRegex(ValueError, 'review archive bytes do not match'):
                    pr.verify(self.raw, self.members | {name: changed})

if __name__ == '__main__':
    unittest.main()
