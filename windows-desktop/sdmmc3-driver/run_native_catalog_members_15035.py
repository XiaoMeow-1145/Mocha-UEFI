#!/usr/bin/python3
"""Verify named SHA-256 catalog members using stock ARM32 15035 WinTrust, without installing anything."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys
import tempfile
import zipfile
from zoneinfo import ZoneInfo

import run_native_trust_15035 as base
import return_preflight as pre
from package_review import ARCHIVES, INF, SYS, CAT, V2_INF_SHA256

HERE = Path(__file__).resolve().parent
ORIGINAL_INF = 'System32/DriverStore/FileRepository/sdbus.inf_arm_46b7ef2ef789b29b/sdbus.inf'
DISK_RAW = '5e67be044bfb3904c77fe2e3de5396ded6a902879f8bea0dbf8452bcefff367b'
DISK_MEMBER = 'e20d4e60465b9cdfe95deebb58edc39f48aa27fee193f25ef78d1d7f4e7af5be'
WHOLE_SHA = '7a6da8fd5867862b1aecc824a970bc723549b2cb38a9aa324f44325c4b787522'
MEMBER_EXE_SHA = 'aacc589b41bfae31bc2d5a947a591ed05cdcf9d806070f7cbaadd4e72cff3866'
CROSS_PAIRS = ('unrelated_signed_sys', 'other_inf', 'other_sys')
WHOLE_FILES = (('ms_sys:file','DISK.SYS'), ('ms_sd_servicing_cat:whole_catalog','SDORIG.CAT'),
               ('v2_cat:whole_catalog','MOCHASD3.CAT'), ('v2_sys:file','MOCHASD3.SYS'))
ACTIONS = ('DRIVER_ACTION_VERIFY', 'GENERIC_VERIFY_V2')
ZERO = '0x00000000'
PAIRS = (
    ('sd_inf', 'SDORIG.CAT', 'SDBUS.INF'), ('sd_sys', 'SDORIG.CAT', 'SDBUS.SYS'),
    ('unrelated_signed_sys', 'SDORIG.CAT', 'DISK.SYS'),
    ('other_inf', 'SDORIG.CAT', 'MOCHASD3.INF'), ('other_sys', 'SDORIG.CAT', 'MOCHASD3.SYS'),
    ('board_inf', 'MOCHASD3.CAT', 'MOCHASD3.INF'), ('board_sys', 'MOCHASD3.CAT', 'MOCHASD3.SYS'),
)


def snapshot_return(folder, work):
    # Verify precisely the bytes to be staged, even if someone changes the source directory.
    data = pre.flat_files(folder)
    copy = work/'receipt'
    copy.mkdir()
    for name, raw in data.items():
        (copy/name).write_bytes(raw)
    receipt = pre.check(copy, revision='v2')
    base.checked(receipt['raw_sha256'] == {n: base.sha(raw) for n, raw in data.items()}, 'receipt snapshot differs')
    return {n.upper(): v for n, v in data.items()}, receipt


def collect_samples(work, returned):
    receipt = None
    if returned is not None:
        board, receipt = snapshot_return(returned, work)  # fail before building or booting a guest
    else:
        with zipfile.ZipFile(ARCHIVES['v2']) as archive:
            board = {n.upper(): archive.read('driver/'+n) for n in (INF, SYS, CAT)}
        base.checked(base.hash_file(ARCHIVES['v2']) == base.ZIP_SHA, 'unsigned v2 archive changed')
        base.checked(base.sha(board['MOCHASD3.INF']) == V2_INF_SHA256, 'unsigned v2 INF changed')
    sdcat = base.extract(base.ORIG_CAT)
    files = {'SDORIG.CAT': sdcat, 'SDBUS.INF': base.extract(ORIGINAL_INF),
             'SDBUS.SYS': base.extract('System32/drivers/sdbus.sys'), 'DISK.SYS': base.extract('System32/drivers/disk.sys'), **board}
    base.checked(base.sha(sdcat) == base.ORIG_HASH and base.sha(files['DISK.SYS']) == DISK_RAW, 'reference samples changed')
    specs = pre.member_specs({k.lower(): v for k, v in files.items() if k.endswith(('.SYS', '.INF'))})
    originals = {n: specs[n] for n in ('sdbus.inf', 'sdbus.sys')}
    checked = pre.verify_catalog(sdcat, originals)
    base.checked(checked['member_sha256'] == {n: base.MEMBERS[n] for n in originals} and
                 [s['certificate_sha256'] for s in checked['primary_signers']] == [base.LEAF], 'invalid original pairing')
    base.checked(specs['disk.sys'][0].hex() == DISK_MEMBER, 'unexpected unpaired Windows image')
    for other in ('disk.sys', INF, SYS):
        try:
            pre.verify_catalog(sdcat, {other: specs[other]})
        except ValueError as exc:
            if str(exc) != 'missing signed SHA-256 members: '+other:
                raise
        else:
            raise ValueError('incorrect negative reference: '+other)
    return files, {n.upper(): h.hex() for n, (h, _) in specs.items()}, receipt


def guest_script():
    # Only constant DOS names from PAIRS enter the command interpreter. No returned file is executed.
    start = base.GUEST.split('PROBE.EXE ', 1)[0]
    body = ['set "FAIL=0"', 'WHOLE.EXE DISK.SYS SDORIG.CAT MOCHASD3.CAT MOCHASD3.SYS >NATIVE.TXT 2>&1',
            'if errorlevel 1 set "FAIL=1"']
    for tag, cat, member in PAIRS:
        body += ['>>NATIVE.TXT echo pair='+tag, 'PROBE.EXE '+cat+' '+member+' >>NATIVE.TXT 2>&1',
                 'set "RC=%ERRORLEVEL%"', '>>NATIVE.TXT echo pair_exit=%RC%', 'if not "%RC%"=="0" set "FAIL=1"']
    return start+'\n'.join(body)+'\n>PROBERC.TXT echo %FAIL%\necho PROBE-FINISHED>DONE.TXT\n:off\nwpeutil shutdown\n'


def parse_pair(lines, cat, member, digest, drive, listed):
    def single(prefix):
        found = [line[len(prefix):] for line in lines if line.startswith(prefix)]
        base.checked(len(found) == 1, 'missing or duplicate '+prefix+' for '+cat+' / '+member)
        return found[0]
    markers = [line for line in lines if line.startswith(('probe=', 'pair_exit='))]
    base.checked(markers == ['probe=catalog-member-v1', 'probe=complete', 'pair_exit=0'] and
                 lines[-2:] == markers[-2:] and not any(s.startswith('step=binding ') for s in lines), 'incomplete pair witness')
    for key, name in (('catalog', cat), ('member', member)):
        base.checked(single(key+'=').upper() == '"'+drive+'\\'+name+'"', 'wrong staged '+key)
    base.checked(single('step=CryptCATAdminCalcHashFromFileHandle2 ') == 'status=ok', 'missing live member hash')
    for key in ('member_sha256', 'member_tag'):
        value = single(key+'=')
        base.checked(re.fullmatch('[0-9A-F]{64}', value) and value.lower() == digest, 'live '+key+' differs for '+member)
    record = single('step=catalog_record ')
    base.checked(record == 'status=matched' if listed else re.fullmatch(r'status=lookup_failed Win32Error=0x[0-9A-F]{8}', record),
                 'catalog record disagrees with independently checked membership: '+cat+' / '+member)
    events = [line for line in lines if line.startswith(('step=verify_', 'action='))]
    base.checked(len(events) == 4, 'missing or duplicate verification step')
    result = {}
    for idx, (action, step, flags) in enumerate(zip(ACTIONS, ('driver','generic'), ('0x00001410','0x00001010'))):
        base.checked(events[2*idx] == 'step=verify_'+step+' status=begin dwUnionChoice=0x00000002 dwProvFlags='+flags,
                     'wrong catalog verification mode: '+action)
        rc = re.fullmatch('action='+action+r' WinVerifyTrust_LONG=(0x[0-9A-F]{8})', events[2*idx+1])
        base.checked(rc is not None, 'invalid or missing decision: '+action)
        result[action] = rc[1]
    base.checked(listed or ZERO not in result.values(), 'WinTrust zero for an unconfirmed catalog member')
    return result


def parse_guest(g, hashes):
    groups, whole, current = {}, [], None
    for line in g['probe_output']:
        if line.startswith('pair='):
            current = line[5:]
            base.checked(current not in groups, 'duplicated pair: '+current)
            groups[current] = []
        else:
            (whole if current is None else groups[current]).append(line)
    base.checked(list(groups) == [p[0] for p in PAIRS], 'missing, extra, or reordered pair')
    # Bind the embedded-signature control to DISK.SYS (not just the role name) and all pairs to the same volume.
    roles = [s for s in whole if s.startswith(('role=', '  path='))]
    drive_match = re.fullmatch(r'  path="([A-Z]:)\\DISK\.SYS"', roles[1]) if len(roles) >= 2 else None
    base.checked(drive_match is not None, 'wrong embedded-signature control file')
    drive = drive_match[1]
    expected = [s for role, name in WHOLE_FILES for s in ('role='+role+' argument="'+name+'"', '  path="'+drive+'\\'+name+'"')]
    base.checked(roles == expected and whole.count('RtlGetVersion NTSTATUS=0x00000000 NT=10.0.15035') == 1,
                 'wrong whole-file witness or guest build')
    witness = base.verify_observations({**g, 'probe_output': whole})
    base.checked(witness['complete'] and witness['ci_options'] == '0x00000301', 'incomplete whole-file/CI witness or different policy')
    base.checked(g['bcd_comparison']['same_checked_policy_and_loader'] and not g['bcd_comparison']['changed_element_values'],
                 'one or more original BCD element values changed')
    clock = [line.split('guest_utc=',1)[1] for line in whole if line.startswith('probe=1 machine=ARMNT guest_utc=')]
    base.checked(len(clock) == 1 and clock[0].endswith('Z'), 'missing native guest UTC')
    result = {key: {'catalog': cat, 'member': name, 'member_sha256': hashes[name],
                    'winverifytrust': parse_pair(groups[key], cat, name, hashes[name], drive, key not in CROSS_PAIRS)}
              for key, cat, name in PAIRS}
    return witness, result, datetime.fromisoformat(clock[0].replace('Z', '+00:00'))


def assess(witness, pairs, guest_utc, start, end, timeout, *, historical):
    def codes(actions): return tuple(actions[a] for a in ACTIONS)
    decisions = {key: codes(pair['winverifytrust']) for key, pair in pairs.items()}
    success, unsigned = (ZERO, ZERO), ('0x800B0100', '0x800B0100')
    positive = all(decisions[k] == success for k in ('sd_inf', 'sd_sys'))
    unrelated = all(ZERO not in decisions[k] for k in CROSS_PAIRS)
    board_ok = all(decisions[k] == success for k in ('board_inf', 'board_sys'))
    board_no = all(ZERO not in decisions[k] for k in ('board_inf', 'board_sys'))
    if historical:
        control_time = datetime.fromisoformat(base.CLOCK).replace(tzinfo=ZoneInfo('America/Los_Angeles')).astimezone(timezone.utc)
        clock_ok = control_time-timedelta(minutes=1) <= guest_utc <= control_time+timedelta(seconds=timeout+300)
        expected = (positive and all(decisions[k] == ('0x80096002', '0x800B0100') for k in CROSS_PAIRS) and
                    all(decisions[k] == unsigned for k in ('board_inf', 'board_sys')) and
                    all(codes(witness['by_file_role'][role]) == (success if role.startswith('ms_') else unsigned) for role, _ in WHOLE_FILES))
    else:
        # Historic reference certificates can expire; never qualify a return using the old control clock.
        clock_ok = start-timedelta(minutes=2) <= guest_utc <= end+timedelta(minutes=2)
        expected = board_ok and unrelated
    return {'ci_options': witness['ci_options'], 'whole_disk_sys': witness['by_file_role']['ms_sys:file'],
            'pairs': pairs, 'guest_utc': guest_utc.isoformat(), 'clock_checked': clock_ok,
            'reference_pair_admitted': positive, 'all_cross_pairs_refused': unrelated,
            'both_board_members_admitted': board_ok, 'both_board_members_refused': board_no}, clock_ok and expected


def measure(work, returned, timeout):
    files, hashes, receipt = collect_samples(work, returned)
    bcd, _ = base.bcd_state(base.MEDIA/'efi/microsoft/boot/bcd')
    base.checked(bcd['sha256'] == base.BCD_SHA and bcd['count_objects'] == 8 and bcd['default_loader'] == base.SETUP and
                 bcd['present'] == {base.BOOTMGR+'/1600007e':'01'}, 'not the pinned 15035 boot configuration')
    wholebuild, pairbuild = work/'whole', work/'pair'
    wholebuild.mkdir(); pairbuild.mkdir()
    whole = base.build_exe(wholebuild)
    base.checked(base.hash_file(whole) == WHOLE_SHA, 'whole-file/CI control changed')
    exe = base.build_exe(pairbuild, source=HERE/'native_catalog_member_probe.c')
    base.checked(base.hash_file(exe) == MEMBER_EXE_SHA, 'catalog-member probe changed')
    files['WHOLE.EXE'] = whole.read_bytes()
    image, inputs = base.prepare(work, exe, files, guest_script=guest_script())
    if returned is not None:
        inputs.pop('archive_sha256')  # the board samples were from the flat signed return, not the frozen ZIP
    start = datetime.now(timezone.utc)
    # 15035 Setup PE interprets the emulated RTC as Pacific local time. Check the actual UTC
    # observed inside Windows; never use the historical positive-control clock to judge a return.
    rtc = base.CLOCK if returned is None else start.astimezone(ZoneInfo('America/Los_Angeles')).strftime('%Y-%m-%dT%H:%M:%S')
    g = base.guest(work, image, rtc, timeout, None)
    end = datetime.now(timezone.utc)
    for name, expected in inputs['sample_sha256'].items():
        data = base.run('mcopy', '-i', str(image)+'@@1048576', '::/'+name, '-').stdout
        base.checked(base.sha(data) == expected, 'input changed in guest: '+name)
    # Retain all native output, even if a provider emits an unexpected action result or the parser fails.
    report = {'mode': 'historical_unsigned_control' if returned is None else 'current_utc_signed_return',
              'inputs': inputs, 'host_member_sha256': hashes, 'host_content_preflight': receipt,
              'guest': g, 'samples_unchanged': True, 'target_client_kernel_trust': 'not_tested', 'deployment_authorized': False,
              'scope': 'User-mode WTD_CHOICE_CATALOG, explicit local catalog and real file handle, SHA-256. No online revocation, driver installation, kernel load, physical device or NTFS writes.'}
    try:
        whole, pairs, guest_utc = parse_guest(g, hashes)
        report['observations'], ok = assess(whole, pairs, guest_utc, start, end, timeout, historical=returned is None)
        if returned is not None:
            report['runtime_utc_bounds'] = [start.isoformat(), end.isoformat()]
        report['status'] = 'observed_expected_controls' if returned is None and ok else ('members_accepted_by_this_pe' if ok else 'not_qualified')
    except ValueError as exc:
        report.update(status='incomplete_observation', reason=str(exc))
        ok = False
    return report, ok


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--returned-dir', type=Path, help='flat final v2 INF/SYS/CAT; requires signed-content preflight; current UTC only')
    p.add_argument('--output', type=Path, help='write the full JSON to a NEW file instead of stdout')
    p.add_argument('--timeout', type=int, default=450)
    a = p.parse_args()
    if not 0 < a.timeout <= 900: p.error('timeout must be 1..900 seconds')
    if a.output and (a.output.exists() or not a.output.parent.is_dir()): p.error('output must be a new file in an existing directory')
    if a.output and a.returned_dir and a.output.resolve().is_relative_to(a.returned_dir.resolve()): p.error('do not write inside a return')
    try:
        with tempfile.TemporaryDirectory(dir='/tmp', prefix='mocha-cat-member-') as tmp:
            report, ok = measure(Path(tmp), a.returned_dir, a.timeout)
    except (ValueError, OSError) as exc:
        report, ok = {'status':'not_qualified', 'reason':str(exc), 'target_client_kernel_trust':'not_tested', 'deployment_authorized':False}, False
    raw = json.dumps(report, indent=2)+'\n'
    if a.output:
        with a.output.open('x') as handle:
            handle.write(raw)
        print(json.dumps({k: report[k] for k in ('status', 'reason', 'observations') if k in report}, indent=2))
    else:
        sys.stdout.write(raw)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
