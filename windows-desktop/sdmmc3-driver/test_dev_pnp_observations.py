import hashlib
import unittest

from dev_pnp_observations import inventory, package_files, setup_logs


class PnpEvidence(unittest.TestCase):
    def devices(self):
        return ['inventory=1 machine=ARMNT',
                r'device index=0 instance_state=ok instance=USBSTOR\DISK\1 hardware_state=ok hardware_ids=USBSTOR\Disk target=0 service_state=ok service=disk service_match=0 usb=0 usbstor=1 hub=0',
                r'device index=1 instance_state=ok instance=ACPI%005CMOCH0003X%005C0 hardware_state=ok hardware_ids=ACPI%005CMOCH0003X target=0 service_state=missing service=NA service_match=0 usb=0 usbstor=0 hub=0',
                'summary total=2 target_matches=0 service_matches=0 usb_controls=0 usbstor_controls=1 hub_controls=0 control_matches=1 enum_end=0x00000103 errors=0',
                'inventory=complete']

    def test_full_hardware_id_and_positive_control_are_required(self):
        lines = self.devices()
        self.assertEqual(inventory(lines)['target_matches'], 0)
        for a,b in [('MOCH0003X','MOCH0003'), ('hardware_state=ok','hardware_state=error'),
                    ('enum_end=0x00000103','enum_end=0x00000005'), ('control_matches=1','control_matches=0')]:
            with self.subTest(change=b), self.assertRaises(ValueError):
                inventory([l.replace(a,b) for l in lines])

    def test_hub_control_needs_matching_instance_or_hub_service(self):
        rows = self.devices()
        rows[2] = rows[2].replace('hub=0', 'hub=1')
        rows[3] = rows[3].replace('hub_controls=0', 'hub_controls=1').replace('control_matches=1', 'control_matches=2')
        with self.assertRaises(ValueError):
            inventory(rows)
        rows[2] = rows[2].replace('service_state=missing service=NA', 'service_state=ok service=USBHUB3')
        self.assertEqual(inventory(rows)['control_matches'], 2)

    def test_target_service_and_selected_inf_are_separate(self):
        lines = self.devices()
        lines[2] = lines[2].replace('MOCH0003X','MOCH0003').replace('target=0','target=1')
        lines[3] = lines[3].replace('target_matches=0','target_matches=1')
        lines.insert(3,r'target index=1 instance=ACPI%005CMOCH0003%005C0 service=NA inf_state=missing inf=NA cm_state=ok cm_ret=0x00000000 status=0x00000400 problem=0x0000001C')
        out = inventory(lines)
        self.assertEqual(out['target_matches'], 1)
        self.assertEqual(out['service_matches'], 0)
        self.assertIsNone(out['target_instances'][0]['selected_inf'])

    def packages(self):
        data = {'PUB.INF': b'pinned INF'}
        base = r'X:\Windows\System32\DriverStore\FileRepository\mochasd3.inf_arm_example'
        hashes = {}
        rows = ['POST_SCAN_RC=0','POST_OEM_TOTAL=1','POST_OEM_MATCH=1','POST_STORE_COUNT=1']
        for ext in ('INF','CAT','SYS'):
            raw = ('pinned '+ext).encode()
            data['STORE.'+ext] = data['POST/S1.'+ext] = raw
            hashes['MOCHASD3.'+ext] = hashlib.sha256(raw).hexdigest()
        data['POST/O1.INF'] = data['PUB.INF']
        n = len(data['PUB.INF'])
        rows.extend([rf'oem phase=POST index=1 path="X:\Windows\Inf\oem0.inf" file=POST\O1.INF bytes={n} saved_bytes={n} copy_rc=0 sha256={hashes["MOCHASD3.INF"]} exact=1',
                     f'store phase=POST index=1 path="{base}" dir_rc=0'])
        for ext in ('INF','CAT','SYS'):
            n = len(data['STORE.'+ext])
            rows += ['POST_STORE_'+ext+'_COUNT=1',
                     rf'store_file phase=POST index=1 kind={ext} path="{base}\mochasd3.{ext}" file=POST\S1.{ext} present=1 bytes={n} saved_bytes={n} copy_rc=0']
        rows += [r'named_inf phase=POST path="X:\Windows\INF\mochasd3.inf" file=POST\NAMED.INF present=0 bytes=NA saved_bytes=NA copy_rc=NA',
                 r'live_sys phase=POST path="X:\Windows\System32\drivers\mochasd3.sys" file=POST\LIVE.SYS present=0 bytes=NA saved_bytes=NA copy_rc=NA']
        return rows, data, hashes

    def test_one_exact_publication_and_three_store_members(self):
        rows, data, hashes = self.packages()
        files = package_files(rows, 'POST', data, hashes)
        self.assertEqual(files['exact_published_inf'], [r'x:\windows\inf\oem0.inf'])
        self.assertEqual(files['exact_store_directories'], files['store_directories'])
        self.assertIsNone(files['live_sys_sha256'])
        data['POST/S1.CAT'] = data['STORE.CAT'] = b'wrong! CAT'
        self.assertEqual(len(data['STORE.CAT']), len(b'pinned CAT'))
        wrong = package_files(rows, 'POST', data, hashes)
        self.assertEqual(wrong['exact_store_directories'], [])
        self.assertTrue(wrong['exact_published_inf'])

    def test_corrupt_copy_and_incomplete_scan_are_detected(self):
        rows, data, hashes = self.packages()
        for original, altered in [('POST_SCAN_RC=0','POST_SCAN_RC=1'), ('POST_OEM_MATCH=1','POST_OEM_MATCH=0'),
                                  ('POST_STORE_SYS_COUNT=1','POST_STORE_SYS_COUNT=0'), ('OEM','FAKE')]:
            with self.subTest(marker=original), self.assertRaises(ValueError):
                package_files([l.replace(original,altered) for l in rows], 'POST', data, hashes)
        data['POST/O1.INF'] = b'wrong! INF'
        with self.assertRaises(ValueError):
            package_files(rows, 'POST', data, hashes)

    def test_compare_only_new_setupapi_lines_in_original_encoding(self):
        data = {'DEV0.LOG': 'old mochasd3 mention\r\n'.encode('utf-16'),
                'DEV1.LOG': 'old mochasd3 mention\r\nnew mochasd3 line\r\n'.encode('utf-16')}
        rows = []
        for idx, phase in enumerate(('PRE','POST')):
            for kind in ('DEV','OFF','APP'):
                f = kind+str(idx)+'.LOG'
                n = len(data[f]) if f in data else 'NA'
                rows.append(f'log phase={phase} kind={kind} file={f} present={int(f in data)} bytes={n} saved_bytes={n} copy_rc={0 if f in data else "NA"}')
        result = setup_logs(rows, data)
        self.assertEqual(result['DEV']['candidate_mentions'], 1)
        self.assertEqual(result['DEV']['excerpt'][0]['line'], 2)
        self.assertEqual(result['OFF']['change'], 'not_captured_after')


if __name__ == '__main__':
    unittest.main()
