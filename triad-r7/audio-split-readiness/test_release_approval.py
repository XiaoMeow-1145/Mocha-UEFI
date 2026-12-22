"""Read-only checks of the published audio approval; never call the issuer."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


ROOT = Path(__file__).resolve().parents[2]
TRIAD = ROOT / 'build/windows-triad-r7'
FIELD = 'r6-avwifi-8e2ed51f-r1'
ARCHIVE_SHA = 'c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886'
SPLIT_SHA = 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05'
LEAF_SHA = 'd01c12e2fad150e85fe6c481fa55a37ee5bab5382ad11a2fc3fa73041e65f437'
INF, SYS = 'MochaAud.inf', 'MochaAud.sys'


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


class SpeakerRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT / 'windows-desktop/avwifi-package/r6-update/release.py'
        spec = importlib.util.spec_from_file_location('mocha_audio_delta_readonly', path)
        cls.recipe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.recipe)

    def setUp(self):
        r = self.recipe
        path = r.NEW_RELEASES / FIELD / r.ARCHIVE
        self.assertEqual(r.filehash(path), ARCHIVE_SHA)
        self.assertEqual(r.filehash(r.BASE), r.BASE_PIN)
        self.field = self.enterContext(ZipFile(path))
        self.prior = self.enterContext(ZipFile(r.BASE))
        self.update = json.loads(self.field.read('UPDATE.json'))

    def test_public_keys_differ_between_issues(self):
        previous = self.prior.read(self.recipe.pkg.CERT)
        self.assertEqual(self.field.read('rollback.cer'), previous)
        current = self.field.read('release.cer')
        self.assertEqual(digest(current), LEAF_SHA)
        keys = []
        for role, der in [('old_leaf', previous), ('new_leaf', current)]:
            self.assertEqual(digest(der), self.update[role]['der_sha256'])
            leaf = x509.load_der_x509_certificate(der)
            leaf.verify_directly_issued_by(leaf)
            keys.append(leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
        self.assertNotEqual(*keys)

    def test_original_approval_selects_only_field_link(self):
        r = self.recipe
        approval = r.validate_approval(self.field.read('APPROVAL.json'), self.update['approval_sha256'])['drivers']['audio']
        baseline = json.loads(self.prior.read('RELEASE.json'))['packages'][r.ORDER['audio'][1]]
        previous = r.prev_data(self.prior, baseline)
        for name, data in previous.items():
            self.assertEqual(self.field.read('rollback/audio/' + name), data)
        split_dir = TRIAD / 'audio-car-split-1/unsigned'
        inf = self.field.read('drivers/audio/' + INF)
        self.assertEqual(digest(inf), approval['inf_sha256'])
        self.assertEqual(inf, (split_dir / INF).read_bytes())
        field = (TRIAD / 'audio-field-proposal-1/control' / SYS).read_bytes()
        split = (split_dir / SYS).read_bytes()
        self.assertEqual(digest(field), approval['sys_sha256'])
        self.assertEqual(digest(split), SPLIT_SHA)
        self.assertNotEqual(digest(split), approval['sys_sha256'])
        # Exclude the other reasons covered by the historical routine's shared error.
        for image in [field, split]:
            pe = r.pkg.check_sys(SYS, image)
            self.assertEqual(pe.FILE_HEADER.Machine, 0x1c4)
            self.assertTrue(pe.OPTIONAL_HEADER.AddressOfEntryPoint & 1)
            self.assertEqual(pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size, 0)
            self.assertNotEqual(digest(image), baseline['input_sha256'][SYS])
        r.pair('audio', {INF: inf, SYS: field}, baseline, previous, approval)
        with self.assertRaises(ValueError) as error:
            r.pair('audio', {INF: inf, SYS: split}, baseline, previous, approval)
        self.assertEqual(str(error.exception), 'Wrong, unchanged or already signed candidate: audio')


if __name__ == '__main__':
    unittest.main()
