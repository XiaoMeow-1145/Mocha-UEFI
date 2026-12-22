#!/usr/bin/python3 -B
"""Host-only tests for the buffer-latch publisher review archive. No network, no device."""
import json
import sys
import unittest
from pathlib import Path
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

import publisher_review as pr
import return_intake as ri
from test_return_intake import LATCH_SHA

OUT_SHA = '25ed710834c2b52b7a8dc7f413a3a6c22c5690ec9f4e386c3b591bf2cd122883'
MEMBER_HASHES = {
    'MochaAud.inf.reference.bin': '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d',
    'MochaAud.sys.unsigned.bin': LATCH_SHA,
    'REVIEW.txt': '0dcef7317b4a41e232ac87c7eaa8c76ff136cc0d4bb4b05ec87f39173f2cac51',
    'manifest.json': '8a3dece9f83adb5f5deae703ef50e0eacdab6a84356bd03719a394d4278c51d5',
}


class PublisherReviewArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.members = pr.inputs()
        cls.raw = pr.OUT.read_bytes()

    def test_archive_is_canonical_and_matches_outfile(self):
        self.assertEqual(pr.digest(cls_raw := self.raw), OUT_SHA)
        pr.verify(self.raw, self.members)
        self.assertEqual(pr.archive(self.members), self.raw)

    def test_manifest_pins_latch_references_and_intake_profile(self):
        manifest = json.loads(self.members['manifest.json'])
        self.assertEqual(manifest['schema'], 'mocha-15035-speaker-buffer-latch-publisher-review-v1')
        self.assertEqual(manifest['payloads']['MochaAud.sys.unsigned.bin']['sha256'], LATCH_SHA)
        self.assertEqual(manifest['unsigned_program_sip_sha256'], pr.LATCH_SIP)
        self.assertEqual(manifest['model_evidence_sha256'], pr.EVIDENCE)
        self.assertEqual(manifest['current_intake_profile']['signed_return_names'],
                         ["MochaAud.cat", "MochaAud.inf", "MochaAud.sys"])
        self.assertEqual(manifest['target']['hardware_id'], 'ACPI\\MOCH0002')

    def test_payloads_are_exact_unsigned_latch_and_field_inf(self):
        sys_blob = self.members[pr.SYS_BLOB]
        inf_blob = self.members[pr.INF_BLOB]
        self.assertEqual(pr.digest(sys_blob), LATCH_SHA)
        self.assertEqual(pr.digest(inf_blob), MEMBER_HASHES[pr.INF_BLOB])
        # The latch program must differ from the retired guard reference.
        refs = ri._references()
        self.assertNotEqual(pr.digest(sys_blob), refs[1]['sys_sha256'] if isinstance(refs, dict) else None)
        # The INF is the pinned field INF.
        import intake as history
        self.assertEqual(pr.digest(inf_blob), history.PINS[history.INF])

    def test_notice_disclaims_signature_authority_and_device_use(self):
        notice = self.members['REVIEW.txt'].decode('utf-8')
        self.assertIn('NOT a signed driver package', notice)
        self.assertIn('Do not place these unsigned bytes on the tablet', notice)
        self.assertIn('This archive cannot supply signing authority', notice)
        self.assertIn('buffer-latch', notice)

    def test_modified_payload_or_manifest_is_rejected(self):
        for name in self.members:
            with self.subTest(member=name):
                data = self.members[name]
                changed = data[:-1] + bytes([data[-1] ^ 1])
                with self.assertRaisesRegex(ValueError, 'review archive bytes do not match'):
                    pr.verify(self.raw, self.members | {name: changed})


if __name__ == '__main__':
    unittest.main()
