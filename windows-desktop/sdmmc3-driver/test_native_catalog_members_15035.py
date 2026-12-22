#!/usr/bin/python3
"""Replay the published 15035 guest log, including fail-closed perturbations in memory only."""
import copy
from datetime import timedelta
import json
from pathlib import Path
import tempfile
import unittest

import run_native_catalog_members_15035 as m


class NativeCatalogMemberTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = m.ARCHIVES['v2'].parent/'native-catalog-members-15035.json'
        cls.report = json.loads(cls.evidence.read_bytes())

    def parse(self, guest):
        return m.parse_guest(guest, self.report['host_member_sha256'])

    def changed(self, pair, prefix, replace):
        guest = copy.deepcopy(self.report['guest'])
        lines = guest['probe_output']
        start = 0 if pair is None else lines.index('pair='+pair)+1
        stop = next((i for i in range(start, len(lines)) if lines[i].startswith('pair=')), len(lines))
        matches = [i for i in range(start, stop) if lines[i].startswith(prefix)]
        self.assertEqual(len(matches), 1, (pair, prefix))
        i = matches[0]
        lines[i:i+1] = replace(lines[i])
        return guest

    def test_recorded_outcome_replays_exactly(self):
        w, pairs, t = self.parse(self.report['guest'])
        obs, ok = m.assess(w, pairs, t, None, None, 450, historical=True)
        self.assertTrue(ok)
        self.assertEqual(obs, self.report['observations'])
        self.assertEqual(len(pairs), 7)
        self.assertEqual(sum(len(p['winverifytrust']) for p in pairs.values()), 14)
        self.assertEqual(self.report['inputs']['probe_sha256'], m.MEMBER_EXE_SHA)
        self.assertEqual(self.report['status'], 'observed_expected_controls')
        self.assertTrue(self.report['samples_unchanged'])
        self.assertFalse(self.report['deployment_authorized'])
        self.assertEqual(self.report['target_client_kernel_trust'], 'not_tested')

    def test_missing_or_duplicated_pair(self):
        for replacement in ([], ['pair=sd_sys', 'pair=sd_sys']):
            guest = copy.deepcopy(self.report['guest'])
            lines = guest['probe_output']
            i = lines.index('pair=sd_sys')
            lines[i:i+1] = replacement
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                self.parse(guest)

    def test_incomplete_or_wrong_verification_action(self):
        for prefix, replace in (
                ('action=DRIVER_ACTION_VERIFY', lambda s: []),
                ('action=GENERIC_VERIFY_V2', lambda s: [s, s]),
                ('action=GENERIC_VERIFY_V2', lambda s: [s.split('=0x')[0]+'=NOT_RUN']),
                ('step=verify_driver', lambda s: [s.replace('dwUnionChoice=0x00000002','dwUnionChoice=0x00000001')]),
                ('step=verify_generic', lambda s: [s.replace('0x00001010','0x00000000')]),
                ('pair_exit=', lambda s: ['pair_exit=3'])):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                self.parse(self.changed('sd_inf', prefix, replace))

    def test_wrong_file_tag_hash_or_drive(self):
        for prefix, replace in (('catalog=', lambda s: [s.replace('MOCHASD3.CAT','SDORIG.CAT')]),
                                ('member=', lambda s: [s.replace('MOCHASD3.INF','MOCHASD3.SYS')]),
                                ('member=', lambda s: [s.replace('C:', 'Q:')]),
                                ('member_tag=', lambda s: ['member_tag='+'0'*64]),
                                ('member_sha256=', lambda s: ['member_sha256='+'0'*64])):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                self.parse(self.changed('board_inf', prefix, replace))

    def test_content_and_trust_are_both_required(self):
        for pair, prefix, replace in (
                ('board_sys', 'step=catalog_record', lambda s: ['step=catalog_record status=api_unavailable']),
                ('unrelated_signed_sys', 'step=catalog_record', lambda s: ['step=catalog_record status=matched']),
                ('unrelated_signed_sys', 'action=DRIVER_ACTION_VERIFY', lambda s: [s.replace('0x80096002', m.ZERO)])):
            with self.subTest(pair=pair, prefix=prefix), self.assertRaises(ValueError):
                self.parse(self.changed(pair, prefix, replace))
        w, pairs, _ = self.parse(self.report['guest'])
        self.assertEqual(tuple(w['by_file_role']['ms_sys:file'].values()), (m.ZERO, m.ZERO))
        self.assertEqual(tuple(pairs['unrelated_signed_sys']['winverifytrust'].values()), ('0x80096002','0x800B0100'))
        self.assertEqual(tuple(pairs['board_sys']['winverifytrust'].values()), ('0x800B0100','0x800B0100'))

    def test_wrong_control_file_build_or_policy(self):
        for prefix, replace in (('role=ms_sys:file', lambda s: [s.replace('DISK.SYS','SDBUS.SYS')]),
                                ('RtlGetVersion', lambda s: [s.replace('15035','17763')]),
                                ('SystemCodeIntegrityInformation', lambda s: [s.replace('0x00000301','0x00000303')])):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                self.parse(self.changed(None, prefix, replace))
        guest = copy.deepcopy(self.report['guest'])
        guest['bcd_comparison']['changed_element_values'] = ['unexpected change']
        with self.assertRaises(ValueError):
            self.parse(guest)

    def test_other_denial_is_not_the_recorded_control(self):
        g = self.changed('other_inf', 'action=DRIVER_ACTION_VERIFY', lambda s: [s.replace('0x80096002','0x800B0100')])
        w, pairs, t = self.parse(g)
        obs, ok = m.assess(w, pairs, t, None, None, 450, historical=True)
        self.assertTrue(obs['all_cross_pairs_refused'])
        self.assertFalse(ok)

    def test_historical_clock_cannot_qualify_a_return(self):
        w, pairs, t = self.parse(self.report['guest'])
        future = t+timedelta(days=365)
        obs, ok = m.assess(w, pairs, t, future, future, 450, historical=False)
        self.assertFalse(obs['clock_checked'])
        self.assertFalse(ok)
        obs, ok = m.assess(w, pairs, t, t, t, 450, historical=False)
        self.assertTrue(obs['clock_checked'])
        self.assertFalse(obs['both_board_members_admitted'])
        self.assertFalse(ok)

    def test_original_unsigned_folder_is_refused_as_a_return(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(ValueError, 'no primary signer'):
            m.snapshot_return(m.ARCHIVES['v2'].parent/'driver', Path(tmp))


if __name__ == '__main__':
    unittest.main()
