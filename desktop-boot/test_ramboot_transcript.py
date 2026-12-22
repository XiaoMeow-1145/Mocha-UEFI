"""Hardware-free replay of the receipt formats seen on the Mocha host."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import ramboot


KNOWN_OK = ramboot.BOARD_PE_RELEASE / 'physical-ramboot-20261126T163451.746Z.json'
KNOWN_ERROR = ramboot.READONLY_V4_RELEASE / 'physical-ramboot-20261127T072037.056511Z.json'
SERIAL = 'fixture'
RECORD = {'image_bytes': 24, 'image_sha256': '0' * 64}


def done(stdout='', stderr='', code=0):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class TranscriptTests(unittest.TestCase):
    def test_both_retained_real_transcripts(self):
        for path in (KNOWN_OK, KNOWN_ERROR):
            with self.subTest(path=path.name):
                receipt = json.loads(path.read_text())
                status = ramboot.transfer_status(receipt['transfer'])
                self.assertEqual(status['acknowledged'], receipt['accepted'])

    def test_acknowledgements(self):
        cases = [
            ("downloading 'boot.img'...\nOKAY [0.4s]\nbooting...\nOKAY [0.1s]\n", True),
            ("Sending 'boot.img'        OKAY [0.4s]\nBooting       OKAY [0.1s]\n", True),
            ("Booting OKAY\n", False),
            ("Booting OKAY\nSending 'boot.img' OKAY\n", False),
            ("Sending 'boot.img' OKAY\nBooting FAILED\n", False),
            ("Sending 'boot.img' OKAY\nBooting OKAY\nfastboot: error: transport lost\n", False),
        ]
        for transcript, expected in cases:
            with self.subTest(transcript=transcript):
                self.assertEqual(ramboot.transfer_status(transcript)['acknowledged'], expected)

    def test_device_reports_timeout_with_exit_zero(self):
        replies = [done(SERIAL + '\tfastboot\n'), done(stderr="getvar:product FAILED (remote: '(Timeout)')\n")]
        with patch.object(ramboot.subprocess, 'run', side_effect=replies) as invoke:
            with self.assertRaisesRegex(RuntimeError, 'Timeout'):
                ramboot.boot(RECORD, SERIAL)
        self.assertEqual([c.args[0][-1] for c in invoke.call_args_list], ['devices', 'product'])

    def test_timeout_preserves_partial_download_reply(self):
        download_reply = b"Sending 'boot.img'   OKAY [0.4s]\nBooting  "
        replies = [done(SERIAL + '\tfastboot\n'), done(stderr='product: Mocha\n'),
                   done(stderr='max-download-size: 0x200\n'),
                   subprocess.TimeoutExpired(['fastboot'], 90, output=download_reply)]
        with tempfile.TemporaryDirectory() as folder, patch.object(ramboot.subprocess, 'run', side_effect=replies), \
             contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(RuntimeError, '超时'):
            try:
                ramboot.boot(RECORD, SERIAL, Path(folder), 'fixture.img')
            finally:
                receipt, = Path(folder).glob('physical-ramboot-*.json')
                doc = json.loads(receipt.read_text())
                self.assertTrue(doc['sending_okay'] and doc['timed_out'])
                self.assertFalse(doc['booting_okay'])
                self.assertIsNone(doc['accepted'])
                self.assertEqual(doc['transfer'], download_reply.decode())


if __name__ == '__main__':
    unittest.main()
