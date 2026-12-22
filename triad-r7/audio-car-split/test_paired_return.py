#!/usr/bin/python3 -B
"""Offline paired return tests. No fixture here is a signed split package."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

sys.dont_write_bytecode = True
import table_pair as aml
from paired_return import review

HERE = Path(__file__).resolve().parent
HISTORY = HERE.parent / 'audio-release-intake'
sys.path.insert(0, str(HISTORY))
import intake

CAT, INF, SYS = intake.NAMES
PAIR_SHA = 'cf32d81da97602397b9d489e96f550da9ede4b5dc92510c99488a266152716b4'
INVENTORY_SHA = 'a4a6938b7d908671883c84a459dad951c621f9b0af73149ee9e479ec7de34e68'


def compiled_tables(receipt):
    """Reproduce the measured full tables once, without replaying the driver."""
    aml.pinned(HERE / 'table_pair.py', receipt['verifier_sha256'])
    source = aml.pinned(*aml.PINS['asl'])
    field_dsdt = aml.pinned(*aml.PINS['dsdt'])
    compiler, compiler_pin = aml.PINS['iasl']
    aml.pinned(compiler, compiler_pin)
    aml.need(source.count(aml.OLD) == 1, 'original CAR declaration is not unique')
    declarations = {
        'original': aml.OLD,
        'split': aml.LOW + b'\n' + aml.HIGH,
        'low_claims_one_gpu_word': aml.LOW.replace(b'0x00000280)', b'0x00000284)') + b'\n' + aml.HIGH,
        'missing_high': aml.LOW,
    }
    with TemporaryDirectory(prefix='mocha-paired-return-test-') as d:
        ssdt = {name: aml.compile_audio(Path(d), name, source.replace(aml.OLD, decl), compiler)
                for name, decl in declarations.items()}
    control = aml.body(ssdt['original'], b'SSDT')
    old_body = aml.body(field_dsdt, b'DSDT')
    aml.need(old_body.endswith(control) and old_body.count(control) == 1, 'unanchored audio body')
    prefix = old_body[:-len(control)]
    tables = {name: aml.dsdt_fixture(field_dsdt, prefix, audio) for name, audio in ssdt.items()}
    aml.need(tables['original'] == field_dsdt, 'field DSDT did not reproduce')
    for name, full in tables.items():
        row = receipt['tables'][name]
        aml.need((len(full), aml.digest(full)) ==
                 (row['reference_dsdt_fixture_bytes'], row['reference_dsdt_fixture_sha256']),
                 'compiled DSDT differs from receipt: ' + name)
    return tables, ssdt['split']


def release_fixtures():
    """Read one representative per distinct pinned triplet, not all 11 copies per test."""
    receipt = json.loads(aml.pinned(HISTORY / 'inventory.json', INVENTORY_SHA))
    field = intake.field
    aml.need(intake.file_sha(field.RELEASE) == field.RELEASE_SHA, 'changed field archive')
    with ZipFile(field.RELEASE) as z:
        current = {n: field.member(z, 'drivers/audio/' + n) for n in intake.NAMES}
    aml.need({n: intake.sha(b) for n, b in current.items()} == intake.PINS, 'changed field triplet')
    packages = {intake.sha(current[CAT]): current}
    for src in receipt['sources']:
        if src['kind'] == 'loose' and src['catalog_sha256'] not in packages:
            files = intake.flat(intake.ROOT / src['path'], strict=False)
            aml.need(intake.sha(files[CAT]) == src['catalog_sha256'], 'changed loose catalog')
            packages[src['catalog_sha256']] = files
    expected = {tuple(row['files'][n] for n in intake.NAMES) for row in receipt['packages']}
    actual = {tuple(intake.sha(files[n]) for n in intake.NAMES) for files in packages.values()}
    aml.need(actual == expected and len(actual) == 4, 'unexpected signed triplet inventory')
    return current, packages


class PairedReturnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pair = json.loads(aml.pinned(HERE / 'table-pair.json', PAIR_SHA))
        cls.tables, cls.split_ssdt = compiled_tables(pair)
        cls.field, cls.releases = release_fixtures()
        pins = json.loads(aml.pinned(HERE / 'verification.json', pair['input_sha256']['driver_receipt']))
        def link(arm, directory):
            name = 'unsigned/' + SYS
            return aml.pinned(aml.BUILDS / directory / name, pins['driver_artifacts'][arm][name])
        cls.split = link('split', 'audio-car-split-1')
        cls.latch = link('latch', 'audio-buffer-latch-1')
        cls.control = aml.pinned(intake.field.OUT / 'control' / SYS, intake.field.LINKED)

    def denied(self, files, dsdt, kind, *, split=False, latch=False):
        r = review(files, dsdt)
        self.assertEqual(r['board']['kind'], kind)
        self.assertIs(r['board']['matches_split'], kind == 'split')
        self.assertIs(r['exact_split_link'], split)
        self.assertIs(r['exact_latch_link'], latch)
        self.assertIs(r['package_checks']['matches_split_repair'], split)
        for key in ('package_preflight_ok', 'paired_preflight_ok',
                    'guest_code_integrity_evaluated', 'ready_for_device'):
            self.assertIs(r[key], False, key)
        return r['package_checks']

    def assert_checks(self, checks, **expected):
        for key, value in expected.items():
            self.assertIs(checks[key], value, key)

    def test_intact_catalogs_cover_their_own_release_but_not_the_exact_split(self):
        for catalog, files in self.releases.items():
            is_field = files is self.field
            with self.subTest(cat=catalog, sys='published'):
                checks = self.denied(files, self.tables['split'], 'split')
                self.assert_checks(checks, field_inf=is_field, target_arm_model=True, verified_catalog=True,
                                   field_leaf=is_field, named_inf_and_sys=True, embedded_sys=True,
                                   public_anchor_checks=is_field)
                named = intake.field.named_audio_members(files[CAT])
                self.assertEqual(named, {INF: intake.sha(files[INF]), SYS: intake.field.pe_info(files[SYS])['sip']})
            with self.subTest(cat=catalog, sys='unsigned split'):
                # Retain this catalog's own INF, so membership must fail specifically on the SYS.
                checks = self.denied(files | {SYS: self.split}, self.tables['split'], 'split', split=True)
                self.assert_checks(checks, field_inf=is_field, target_arm_model=True, verified_catalog=True,
                                   field_leaf=is_field, named_inf_and_sys=False, embedded_sys=False,
                                   public_anchor_checks=False)
                with self.assertRaises(ValueError) as ctx:
                    intake.field.ctl.catalog_members(files[CAT], {INF: files[INF], SYS: self.split}, local_names=True)
                self.assertEqual(str(ctx.exception), 'CAT does not cover final bytes: ' + SYS)

    def test_exact_unsigned_split_against_compiled_wrong_boards(self):
        for kind in ('original', 'low_claims_one_gpu_word', 'missing_high'):
            with self.subTest(kind=kind):
                self.denied(self.field | {SYS: self.split}, self.tables[kind], kind, split=True)

    def test_valid_unrecognized_table_and_invalid_inputs_are_distinct(self):
        full = self.tables['split']
        other = bytearray(full)
        other[10:16] = b'OTHER '  # OEM ID only; the entire known split AML body remains intact.
        other[9] = 0
        other[9] = -sum(other) & 255
        other = bytes(other)
        self.assertNotEqual(other, full)
        self.assertEqual(aml.body(other, b'DSDT'), aml.body(full, b'DSDT'))
        bad_sum = full[:9] + bytes([full[9] ^ 1]) + full[10:]
        for label, data, kind in (
            ('different OEM', other, 'unknown'), ('bad checksum', bad_sum, 'invalid'),
            ('bad declared length', full + b'\0', 'invalid'), ('audio SSDT alone', self.split_ssdt, 'invalid'),
            ('digest in lieu of table', aml.digest(full).encode('ascii'), 'invalid'),
        ):
            with self.subTest(input=label):
                self.denied(self.field | {SYS: self.split}, data, kind, split=True)

    def test_retired_latch_and_unsigned_field_control(self):
        for kind in ('original', 'split'):
            with self.subTest(latch_board=kind):
                checks = self.denied(self.field | {SYS: self.latch}, self.tables[kind], kind, latch=True)
                self.assert_checks(checks, named_inf_and_sys=False, embedded_sys=False, public_anchor_checks=False)
        # The unsigned field control has the field catalog's SYS digest, but no embedded signature.
        checks = self.denied(self.field | {SYS: self.control}, self.tables['split'], 'split')
        self.assert_checks(checks, named_inf_and_sys=True, verified_catalog=True, field_leaf=True,
                           field_inf=True, embedded_sys=False, public_anchor_checks=False)

    def test_rejects_unbound_inf_and_non_triplets(self):
        older_inf = next(f[INF] for f in self.releases.values() if f[INF] != self.field[INF])
        checks = self.denied(self.field | {INF: older_inf}, self.tables['split'], 'split')
        self.assert_checks(checks, field_inf=False, verified_catalog=True, field_leaf=True,
                           named_inf_and_sys=False, embedded_sys=True, public_anchor_checks=False)
        for label, files in (
            ('missing catalog', {INF: self.field[INF], SYS: self.split}),
            ('extra board member', self.field | {'dsdt.aml': self.tables['split']}),
            ('not bytes', self.field | {SYS: self.split.hex()}),
        ):
            with self.subTest(package=label), self.assertRaises(ValueError):
                review(files, self.tables['split'])


if __name__ == '__main__':
    unittest.main()
