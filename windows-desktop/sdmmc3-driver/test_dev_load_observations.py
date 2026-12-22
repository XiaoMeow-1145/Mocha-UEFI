"""Synthetic replays only: no VM, services, files, certificates or trust changes."""
import unittest

from dev_load_observations import observe


SHA = '0123456789abcdef' * 4
HASH_LINE = '  '+' '.join(SHA[i:i+2].upper() for i in range(0, 64, 2))+'  '
SIZE = 32768
TPATH = r'\SystemRoot\System32\drivers\mochasd3.sys'
KPATH = r'\SystemRoot\System32\ntoskrnl.exe'
TARGET = 'module role=target basename=mochasd3.sys size_of_image=32768 path_pct='+TPATH
KERNEL = 'module role=control basename=ntoskrnl.exe size_of_image=16777216 path_pct='+KPATH
RCS = ('PRE_OBS_RC', 'POST_OBS_RC', 'SC_PRE_RC', 'DEST_PREEXIST', 'ROOT_RC', 'PUBLISHER_RC',
       'ROOT_LOOKUP_RC', 'PUBLISHER_LOOKUP_RC', 'COPY_RC', 'HASH_RC', 'SC_CREATE_RC',
       'SC_START_RC', 'SC_QUERY_RC', 'WITNESS_RC')


def snapshot(targets=(), *, controls=(KERNEL,), total=None, flags='0x00000303'):
    if total is None:
        total = 80+len(targets)
    return ['observer=1 machine=ARMNT', 'os ntstatus=0x00000000 version=10.0.15035',
            'ci class=103 ntstatus=0x00000000 flags='+flags,
            'modules class=11 ntstatus=0x00000000 valid=1 reason=ok', *controls, *targets,
            f'summary total={total} target_matches={len(targets)} control_matches={len(controls)}',
            'observer=complete']


def report(*, before=None, after=None, start=0, hashes=(HASH_LINE,)):
    return ['Verifying witness', 'BEGIN_BEFORE', *(snapshot() if before is None else before),
            'END_BEFORE', 'PRE_OBS_RC=0', 'SC_PRE_RC=1060', 'DEST_PREEXIST=0',
            'ROOT_RC=0', 'PUBLISHER_RC=0', 'ROOT_LOOKUP_RC=0', 'PUBLISHER_LOOKUP_RC=0',
            'COPY_RC=0', 'BEGIN_HASH', 'SHA256 hash of the staged input:', *hashes,
            'CertUtil: command completed.', 'END_HASH', 'HASH_RC=0', 'BEGIN_WITNESS',
            'probe=complete (see individual trust results)', 'END_WITNESS', 'WITNESS_RC=0',
            'SC_CREATE_RC=0', '[SC] this free-form diagnostic is not a witness field',
            f'SC_START_RC={start}', 'BEGIN_AFTER', *(snapshot([TARGET]) if after is None else after),
            'END_AFTER', 'POST_OBS_RC=0', 'SC_QUERY_RC=0']


def parse(lines, *, sha=SHA, size=SIZE):
    return observe(lines, sys_sha256=sha, size_of_image=size)


class DevLoadObservationsTests(unittest.TestCase):
    def test_complete_packet_and_text_input(self):
        want = {'ci_options': '0x00000303', 'target_before': 0, 'target_after': 1,
                'sc_start_rc': 0, 'verdict': 'loaded'}
        self.assertEqual(parse(report()), want)
        self.assertEqual(parse('\r\n'.join(report())+'\r\n', sha=SHA.upper()), want)
        self.assertEqual(parse((s+'\n' for s in report(hashes=(SHA,)))), want)
        # Spaces from CMD echo/redirection aren't observer payload bytes.
        lines = [s+'  ' if s=='BEGIN_BEFORE' or s.startswith('PRE_OBS_RC=') else s for s in report()]
        self.assertEqual(parse(lines), want)
        self.assertEqual(parse(report(before=snapshot(total=79), after=snapshot([TARGET], total=83))), want)

    def test_transition_matrix(self):
        for b in (0, 1, 2):
            for a in (0, 1, 2):
                for rc in (0, 577, 5, 193, 1058, 1275):
                    with self.subTest(before=b, after=a, rc=rc):
                        result = parse(report(before=snapshot([TARGET]*b), after=snapshot([TARGET]*a), start=rc))
                        if (b, a, rc) == (0, 1, 0):
                            want = 'loaded'
                        elif (b, a) == (0, 0) and rc:
                            want = 'signature_refused' if rc == 577 else 'not_resident_other_error'
                        else:
                            want = 'inconclusive'
                        self.assertEqual((result['target_before'], result['target_after'],
                                          result['sc_start_rc'], result['verdict']), (b, a, rc, want))

    def test_rooted_target_allowlist(self):
        # Tokens below are the actual C wire representation, not decoded paths.
        for path in (TPATH, r'x:\Windows\SYSTEM32\drivers\MOCHASD3.SYS',
                     r'\%3F%3F\X:\Windows\System32\drivers\mochasd3.sys',
                     r'\\%3F\X:\WINDOWS\system32\drivers\MOCHASD3.sys',
                     r'\DosDevices\X:\Windows\System32\drivers\mochasd3.sys'):
            with self.subTest(path=path):
                self.assertEqual(parse(report(after=snapshot([TARGET.replace(TPATH, path)])))['verdict'], 'loaded')

    def test_suffix_and_path_lookalikes_never_prove_residency_or_absence(self):
        for path in (r'C:\Windows\System32\drivers\mochasd3.sys',
                     r'X:\Fake\Windows\System32\drivers\mochasd3.sys',
                     r'\SystemRoot-old\System32\drivers\mochasd3.sys',
                     r'\SystemRoot\System32\bad\..\drivers\mochasd3.sys',
                     r'\SystemRoot\System32\\drivers\mochasd3.sys',
                     r'\\server\X$\Windows\System32\drivers\mochasd3.sys'.replace('$', '%24'),
                     r'\%3F%3F\Y:\Windows\System32\drivers\mochasd3.sys',
                     r'\SystemRoot\System32\drivers%20\mochasd3.sys',
                     r'\SystemRoot\System32\drivers%0D%0A\mochasd3.sys'):
            for rc in (0, 577, 2):
                with self.subTest(path=path, rc=rc):
                    result = parse(report(after=snapshot([TARGET.replace(TPATH, path)]), start=rc))
                    self.assertEqual((result['target_after'], result['verdict']), (1, 'inconclusive'))

    def test_actual_path_role_and_percent_wire_encoding(self):
        for wrong in ('mochasd3.sys', r'\SystemRoot\System32\drivers\mochasd3.sys.bak',
                      'C:mochasd3.sys', TPATH+'%00', TPATH+'%', TPATH+'%QZ',
                      TPATH.replace('S', '%53', 1), TPATH.replace('S', '%f0', 1),
                      TPATH.replace('System32', 'a'*255), TPATH.replace('Root', 'Róot')):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                parse(report(after=snapshot([TARGET.replace(TPATH, wrong)])))
        for row in (TARGET.replace('role=target', 'role=control'),
                    TARGET.replace('basename=mochasd3.sys', 'basename=ntoskrnl.exe')):
            with self.subTest(row=row), self.assertRaises(ValueError):
                parse(report(after=snapshot([row])))

    def test_exact_image_size_and_host_input(self):
        for n in ('NA', '32769'):
            with self.subTest(n=n):
                r = parse(report(after=snapshot([TARGET.replace('size_of_image=32768', 'size_of_image='+n)])))
                self.assertEqual((r['target_after'], r['verdict']), (1, 'inconclusive'))
        for n in ('0', '-1', '4294967296', '0x8000'):
            with self.subTest(n=n), self.assertRaises(ValueError):
                parse(report(after=snapshot([TARGET.replace('size_of_image=32768', 'size_of_image='+n)])))
        for n in (0, -2, True, 2**32, '32768', None):
            with self.subTest(n=n), self.assertRaises(ValueError):
                parse(report(), size=n)
        for digest in ('x'*64, '', SHA[:-1], SHA+' ', SHA.encode(), None):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                parse(report(), sha=digest)

    def test_status_fields_required_once_outside_blocks(self):
        for name in RCS:
            idx = next(i for i,s in enumerate(report()) if s.startswith(name+'='))
            original = report()[idx]
            for replacement in ([], [original, original], [name+'='], [name+'=+0'],
                                [name+'=0x0'], [name+'=4294967296'], [name+' =0']):
                with self.subTest(name=name, replacement=replacement), self.assertRaises(ValueError):
                    lines = report(); lines[idx:idx+1] = replacement; parse(lines)
            for section in ('BEFORE', 'HASH', 'WITNESS', 'AFTER'):
                with self.subTest(name=name, section=section), self.assertRaises(ValueError):
                    lines = report(); lines.pop(idx); lines.insert(lines.index('END_'+section), original); parse(lines)
            if name != 'SC_START_RC':
                with self.subTest(failed=name), self.assertRaises(ValueError):
                    lines = report(); lines[idx] = name+('=0' if name=='SC_PRE_RC' else '=1'); parse(lines)

    def test_optional_signing_witness_is_not_a_protocol_substitute(self):
        lines = report(); i, j = lines.index('BEGIN_WITNESS'), lines.index('END_WITNESS')
        self.assertEqual(parse(lines[:i]+lines[j+1:])['verdict'], 'loaded')
        for marker in ('BEGIN_WITNESS', 'END_WITNESS'):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                mutated = lines[:]; mutated.remove(marker); parse(mutated)
        lines = report(hashes=()); lines.insert(lines.index('END_WITNESS'), SHA)
        with self.assertRaises(ValueError):
            parse(lines)

    def test_delimiters_order_completeness_and_scoping(self):
        for marker in ('BEGIN_BEFORE', 'END_BEFORE', 'BEGIN_AFTER', 'END_AFTER', 'BEGIN_HASH', 'END_HASH'):
            for mutated in ([], [marker, marker], [marker+' trailing']):
                with self.subTest(marker=marker, mutated=mutated), self.assertRaises(ValueError):
                    lines = report(); i = lines.index(marker); lines[i:i+1] = mutated; parse(lines)
        for tail in ('observer=complete', 'summary total=1 target_matches=0 control_matches=1', TARGET):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                parse(report()+[tail])
        lines = report(); i = lines.index('BEGIN_BEFORE'); lines.insert(i+1, 'BEGIN_HASH')
        with self.assertRaises(ValueError):
            parse(lines)
        lines = [s.replace('BEFORE', 'TEMP').replace('AFTER', 'BEFORE').replace('TEMP', 'AFTER') for s in report()]
        with self.assertRaises(ValueError):
            parse(lines)
        for injected in ('X\rWITNESS_RC=0', 'X\nWITNESS_RC=0', 'X\0Y'):
            with self.subTest(injected=injected), self.assertRaises(ValueError):
                parse(report()+[injected])

    def test_hash_is_a_unique_whole_line_within_hash_block(self):
        for hashes in ((), ('0'*64,), ('Hash: '+SHA,), (SHA+' done',), (SHA[:-1],),
                       (SHA, HASH_LINE), (SHA, '0'*64), (SHA[:20]+'%20'+SHA[20:],)):
            with self.subTest(hashes=hashes), self.assertRaises(ValueError):
                parse(report(hashes=hashes)+[SHA])

    def test_native_version_ci_inventory_and_completion(self):
        for idx, row in ((0, 'observer=1 machine=AMD64'), (1, 'os ntstatus=0x00000000 version=10.0.19041'),
                         (1, 'os ntstatus=0xC0000022 version=10.0.15035'),
                         (2, 'ci class=103 ntstatus=0x00000000 flags=0x00000302'),
                         (2, 'ci class=103 ntstatus=0xC0000022 flags=0x00000303'),
                         (2, 'ci class=103 ntstatus=0x00000000 flags=NA'),
                         (3, 'modules class=11 ntstatus=0xC0000022 valid=0 reason=query_failed'),
                         (-1, 'observer=incomplete')):
            for phase in ('before', 'after'):
                with self.subTest(idx=idx, phase=phase, row=row), self.assertRaises(ValueError):
                    block = snapshot(); block[idx] = row; parse(report(**{phase: block}))
        with self.assertRaisesRegex(ValueError, 'CI flags changed'):
            parse(report(after=snapshot([TARGET], flags='0x00000301')))
        self.assertEqual(parse(report(before=snapshot(flags='0xABCD0001'),
                               after=snapshot([TARGET], flags='0xABCD0001')))['ci_options'], '0xABCD0001')

    def test_control_and_module_counts(self):
        for controls in ((), (KERNEL, KERNEL), (KERNEL.replace('16777216','NA'),),
                         (KERNEL.replace('System32', 'other'),), (KERNEL.replace('16777216','16777217'),),
                         (KERNEL.replace(KPATH, r'X:\Windows\System32\ntoskrnl.exe'),)):
            with self.subTest(controls=controls), self.assertRaises(ValueError):
                parse(report(after=snapshot([TARGET], controls=controls)))
        for total in (0, 1, 4097):
            with self.subTest(total=total), self.assertRaises(ValueError):
                parse(report(after=snapshot([TARGET], total=total)))
        self.assertEqual(parse(report(after=snapshot([TARGET], total=4096)))['verdict'], 'loaded')
        for line in ('summary total=81 target_matches=0 control_matches=1',
                     'summary total=81 target_matches=2 control_matches=1',
                     'summary total=NA target_matches=NA control_matches=NA'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                block = snapshot([TARGET]); block[-2] = line; parse(report(after=block))
        for extra in (KERNEL, TARGET, 'unexpected decoration', 'observer=complete'):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                block = snapshot([TARGET]); block.insert(-2, extra); parse(report(after=block))


if __name__ == '__main__':
    unittest.main()
