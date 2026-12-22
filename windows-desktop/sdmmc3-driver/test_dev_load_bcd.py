"""Check the paired-boot guard with synthetic parsed values; never write a boot store."""
import unittest
from unittest.mock import patch

import run_native_trust_15035 as base


class PrivateBcdGuard(unittest.TestCase):
    original = base.MEDIA/'efi/microsoft/boot/bcd'
    trial = 'opaque second snapshot'
    default = {'count_objects':8, 'default_loader':base.SETUP}
    good_key = (base.SETUP, '16000049', 'Element')
    existing_key = (base.BOOTMGR, '1600007e', 'Element')
    true = (3, bytes([1]))

    def guard(self, old, new, *, initial=None, after=None, sha=base.BCD_SHA):
        states = [(self.default if initial is None else initial, old),
                  (self.default if after is None else after, new)]
        with patch.object(base, 'hash_file', return_value=sha), patch.object(base, 'bcd_state', side_effect=states),              patch.object(base, 'compare_bcd', return_value='checked') as compare:
            result = base.check_private_test_bcd(self.original, self.trial)
            compare.assert_called_once_with(self.original, self.trial)
            return result

    def test_single_new_loader_test_option_only(self):
        old = {self.existing_key:self.true}
        for key in (self.good_key, (base.SETUP, '26000027', 'Element')):
            with self.subTest(key=key):
                self.assertEqual(self.guard(old, {**old, key:self.true}), 'checked')

    def test_original_store_and_loader_identity(self):
        new = {self.good_key:self.true}
        for kwargs in ({'sha':'0'*64}, {'after':{**self.default, 'count_objects':7}},
                       {'initial':{**self.default, 'count_objects':9}},
                       {'after':{**self.default, 'default_loader':base.BOOTMGR}},
                       {'initial':{**self.default, 'default_loader':None}}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.guard({}, new, **kwargs)

    def test_unrelated_or_multiple_values(self):
        old = {self.existing_key:self.true}
        for new in (dict(old), {}, {self.good_key:self.true},
                    {**old, self.good_key:self.true, (base.SETUP, 'unrelated', 'Element'):self.true},
                    {**old, self.good_key:self.true, self.existing_key:(3, b'')},
                    {**old, (base.SETUP,'unrelated','Element'):self.true}):
            with self.subTest(new=new), self.assertRaises(ValueError):
                self.guard(old, new)

    def test_option_must_be_new_typed_binary_true_on_correct_object(self):
        for key, value in (((base.BOOTMGR, '16000049', 'Element'), self.true),
                           ((base.SETUP, '16000049', 'Other'), self.true),
                           (self.good_key, (4, bytes([1]))), (self.good_key, (3, bytes([0]))),
                           (self.good_key, (3, bytes([1,0])))):
            with self.subTest(key=key,value=value), self.assertRaises(ValueError):
                self.guard({}, {key:value})
        with self.assertRaises(ValueError):
            self.guard({self.good_key:(3, bytes([0]))}, {self.good_key:self.true})


if __name__ == '__main__':
    unittest.main()
