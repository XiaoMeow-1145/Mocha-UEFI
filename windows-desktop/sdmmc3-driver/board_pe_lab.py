#!/usr/bin/python3 -B
"""Native 15035 BCD preparation and private USB WinPE lab measurements."""
import argparse
import fcntl
import gzip
import hashlib
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile
from zoneinfo import ZoneInfo

sys.dont_write_bytecode = True

from cryptography import x509
import run_native_dev_load_15035 as dev
import run_native_trust_15035 as base
from run_native_catalog_members_15035 import WHOLE_SHA
from card_15035_image import gpt, table
from dev_load_observations import module_snapshot
from dev_pnp_observations import fields, inventory, log_text
from PIL import Image

OUT = dev.OUT / 'board-pe-lab'
UTC = timezone.utc
BCD_COMMAND = r'X:\Windows\System32\bcdedit.exe /store C:\ALT.BCD /set {default} testsigning on'
BCD_GUEST = r'''@echo off
setlocal EnableExtensions
if /i not "%SystemDrive%"=="X:" exit /b 2
if /i not "%SystemRoot%"=="X:\Windows" exit /b 2
wpeinit
if not exist C:\MOCHACI.TAG goto :off
if not exist C:\ALT.BCD goto :off
cd /d C:\
ver > PEINFO.TXT
echo SystemDrive=%SystemDrive% SystemRoot=%SystemRoot% >> PEINFO.TXT
call :measure > NATIVE.TXT 2>&1
set "R=%ERRORLEVEL%"
>PROBERC.TXT echo %R%
echo PROBE-FINISHED>DONE.TXT
:off
wpeutil shutdown
exit /b
:measure
C:\PROBE.EXE SDBUS.SYS SDORIG.CAT MOCHASD3.CAT MOCHASD3.SYS
set "R=%ERRORLEVEL%"
echo WITNESS_RC=%R%
if not "%R%"=="0" exit /b %R%
echo COMMAND=X:\Windows\System32\bcdedit.exe /store C:\ALT.BCD /set {default} testsigning on
X:\Windows\System32\bcdedit.exe /store C:\ALT.BCD /set {default} testsigning on
set "S=%ERRORLEVEL%"
echo BCD_REQUEST_RC=%S%
X:\Windows\System32\bcdedit.exe /store C:\ALT.BCD /enum {default}
set "R=%ERRORLEVEL%"
echo BCD_ENUM_RC=%R%
if not "%S%"=="0" exit /b %S%
exit /b %R%
'''


def utc_now():
    return datetime.now(UTC)


def rtc_at(instant):
    # The stock 15035 Setup image interprets the hardware clock as Pacific time.
    return instant.astimezone(ZoneInfo('America/Los_Angeles')).strftime('%Y-%m-%dT%H:%M:%S')


def evidence_dir(kind):
    OUT.mkdir(exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=kind + '-' + utc_now().strftime('%Y%m%dT%H%M%SZ-'), dir=OUT))


def save_json(path, data):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


def pio_inputs(archive, expected_sha256, *, replay_utc=None):
    base.checked((archive is None) == (expected_sha256 is None), 'supply both the PIO package and its expected SHA-256')
    if archive is None:
        return None
    base.checked(re.fullmatch('[0-9a-f]{64}', expected_sha256), 'invalid expected PIO ZIP SHA-256')
    from build_pio_1m_dev_package import BOARD, load_board_package, read_archive
    if replay_utc is None:
        return load_board_package(archive, expected_sha256)
    # The live boot verified the signatures. Reopen the same pinned bytes and check the measured time,
    # so replay of a recorded boot also works after its development certificate has expired.
    members = read_archive(archive, expected_sha256)
    files = {name: members[path] for path, name in BOARD.items()}
    validity = cert_window(files['DEV.CER'])
    base.checked(validity[0] <= replay_utc <= validity[1], 'recorded boot outside PIO certificate validity')
    return files, validity


def cert_window(der=None):
    if der is None:
        with ZipFile(dev.OUT / dev.ZIP_NAME) as archive:
            der = archive.read('Mocha-SDMMC3-LOCAL-DEV.cer')
        base.checked(base.sha(der) == dev.CERT_SHA, 'unexpected development certificate')
    cert = x509.load_der_x509_certificate(der)
    return cert.not_valid_before.replace(tzinfo=UTC), cert.not_valid_after.replace(tzinfo=UTC)


def measure_bcd(work, out, report, timeout):
    source = dev.SOURCE_BCD
    state, _ = base.bcd_state(source)
    base.checked(state['sha256'] == base.BCD_SHA and state['count_objects'] == 8 and
                 state['default_loader'] == base.SETUP and state['present'] == {base.BOOTMGR + '/1600007e': '01'},
                 'unexpected original Setup BCD')
    valid_from, valid_until = cert_window()
    exe = base.build_exe(work)
    base.checked(base.hash_file(exe) == WHOLE_SHA, 'unexpected native witness')
    files = base.samples()
    files['ALT.BCD'] = source.read_bytes()
    image, metadata = base.prepare(work, exe, files, guest_script=BCD_GUEST)
    original_tool = dev.image_file(base.MEDIA / 'sources/boot.wim', '2', 'bcdedit.exe')
    base.checked(original_tool == dev.image_file(work / 'boot.wim', '1', 'bcdedit.exe'), 'guest bcdedit differs from Microsoft source')
    base.checked(dev.pull(image, 'ALT.BCD') == dev.pull(image, 'EFI/Microsoft/Boot/BCD') == source.read_bytes(),
                 'BCD inputs do not match the original bytes')
    report.update(inputs=metadata, stock_bcd_sha256=base.BCD_SHA, bcdedit_sha256=base.sha(original_tool),
                  startup_sha256=base.sha(BCD_GUEST.replace('\n', '\r\n').encode('ascii')),
                  raw_before_boot_sha256=base.hash_file(image), cert_sha256=dev.CERT_SHA,
                  cert_valid_utc=[valid_from.isoformat(), valid_until.isoformat()])
    start = utc_now()
    base.checked(valid_from <= start <= valid_until, 'actual UTC outside development certificate validity')
    report['started_utc'] = start.isoformat()
    guest = base.guest(work, image, rtc_at(start), timeout, out)
    end = utc_now()
    report.update(guest=guest, ended_utc=end.isoformat())
    lines = guest['probe_output']
    rc = int(dev.single_field(lines, 'BCD_REQUEST_RC'))
    enum_rc = int(dev.single_field(lines, 'BCD_ENUM_RC'))
    times = [s.split('guest_utc=')[1] for s in lines if s.startswith('probe=1 machine=ARMNT guest_utc=')]
    base.checked(len(times) == 1 and times[0].endswith('Z'), 'missing unique native UTC')
    clock = datetime.fromisoformat(times[0].replace('Z', '+00:00'))
    obs = base.verify_observations(guest)
    report.update(native_set_rc=rc, native_enum_rc=enum_rc, native_utc=times[0], ci_options=obs['ci_options'])
    base.checked(valid_from <= clock <= valid_until and start - timedelta(minutes=2) <= clock <= end + timedelta(minutes=2),
                 'unexpected native clock')
    base.checked(obs['complete'] and obs['ci_options'] == '0x00000301' and dev.single_field(lines, 'WITNESS_RC') == '0',
                 'stock CI witness failed')
    base.checked(guest['bcd_comparison']['changed_element_values'] == [] and guest['bcd_comparison']['same_checked_policy_and_loader'],
                 'active boot BCD element or policy changed')
    base.checked(guest['probe_exit'] == rc == enum_rc == 0 and dev.single_field(lines, 'COMMAND') == BCD_COMMAND,
                 'native bcdedit did not complete successfully')
    candidate = work / 'requested.bcd'
    candidate.write_bytes(dev.pull(image, 'ALT.BCD'))
    report['validated_diff'] = base.check_private_test_bcd(source, candidate)
    base.checked(base.hash_file(source) == base.BCD_SHA, 'original media BCD changed')
    binary = out / 'testsigning.bcd'
    with binary.open('xb') as stream:
        stream.write(candidate.read_bytes())
    base.check_private_test_bcd(source, binary)
    report.update(status='validated', binary=str(binary), binary_sha256=base.hash_file(binary), binary_size=binary.stat().st_size)
    return binary


def request_bcd(*, timeout=450):
    """Return (validated BCD path, native receipt path), both under a new lab run directory."""
    base.checked(1 <= timeout <= 900, 'timeout must be 1..900 seconds')
    out = evidence_dir('bcd')
    receipt = out / 'receipt.json'
    report = {'kind': 'stock-15035-native-bcdedit', 'command': BCD_COMMAND}
    try:
        with tempfile.TemporaryDirectory(prefix='mocha-board-bcd-', dir='/tmp') as tmp:
            binary = measure_bcd(Path(tmp), out, report, timeout)
    except Exception as exc:
        report.update(status='failed', error=str(exc))
        print('Failure receipt ' + str(receipt), file=sys.stderr)
        raise
    finally:
        save_json(receipt, report)
    return binary, receipt


MAX_RAW = 256 << 20
MARKER = b'Mocha board PE private RAM media 60ce0975-393d-4803-b5a1-61972a00ce01\r\n'
ESP_TYPE = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
GPT_FILES = ('EFI/BOOT/BOOTARM.EFI', 'EFI/Microsoft/Boot/BCD', 'sources/boot.wim', 'MOCHAPE.TAG')


def clone_input(source, dst, expected, *, offset=0, length=None, image_sha256=None):
    base.checked(re.fullmatch('[0-9a-fA-F]{64}', expected) and offset >= 0, 'need expected raw SHA-256 and nonnegative offset')
    source = Path(source).absolute()
    base.checked(stat.S_ISREG(source.lstat().st_mode), 'input must be a regular file')
    with source.open('rb') as src, dst.open('xb') as target:
        size = os.fstat(src.fileno()).st_size
        source_hash = hashlib.file_digest(src, 'sha256').hexdigest()
        if image_sha256:
            base.checked(source_hash == image_sha256.lower(), 'source image SHA-256 mismatch')
        src.seek(offset)
        compressed = src.read(2) == bytes.fromhex('1f8b')
        src.seek(offset)
        if offset or length is not None:
            base.checked(not compressed and length and 0 < length <= MAX_RAW and offset + length <= size and image_sha256,
                         'embedded raw requires image SHA-256, offset and bounded raw length')
        if not compressed:
            length = length if length is not None else size
            base.checked(0 < length <= MAX_RAW, 'raw exceeds 256 MiB')
        reader = gzip.GzipFile(fileobj=src) if compressed else src
        total = 0
        try:
            while compressed or total < length:
                block = reader.read(min(1 << 20, MAX_RAW + 1 - total if compressed else length - total))
                if not block:
                    break
                total += len(block)
                base.checked(total <= MAX_RAW, 'expanded raw exceeds 256 MiB')
                target.write(block)
        finally:
            if compressed:
                reader.close()
    digest = base.hash_file(dst)
    base.checked(total > 0 and (compressed or total == length) and digest == expected.lower(), 'private raw SHA-256 or size mismatch')
    return dict(source=str(source), source_sha256=source_hash, source_bytes=size, offset=offset, gzip=compressed,
                raw_bytes=total, raw_sha256=digest)


def fat(image, offset, command, *args, check=True):
    return base.run(command, '-i', str(image) + '@@' + str(offset), *args, check=check)


def inspect_gpt(work, image):
    with image.open('rb') as stream:
        headers = gpt(stream.fileno(), image.stat().st_size)
    layout = table(image)
    parts = layout['partitions']
    base.checked(len(parts) == 1 and parts[0]['type'].lower() == ESP_TYPE and
                 headers['disk'] == layout['id'].lower() and headers['p1'] == parts[0]['uuid'].lower(), 'need one GPT ESP')
    offset = parts[0]['start'] * 512
    marker = fat(image, offset, 'mcopy', '::/MOCHAPE.TAG', '-').stdout
    base.checked(marker == MARKER, 'private FAT marker differs')
    files = {}
    for name in GPT_FILES:
        stage = work / Path(name).name
        fat(image, offset, 'mcopy', '::/' + name, stage)
        files[name] = base.hash_file(stage)
    delta = base.check_private_test_bcd(dev.SOURCE_BCD, work / 'BCD')
    return dict(headers=headers, layout=layout, offset=offset, files=files, bcd=delta)


def disk_topology(mon, session):
    blocks = mon.call('query-block')
    named = mon.call('query-named-block-nodes')
    nics = mon.call('query-rx-filter')
    base.checked(mon.call('query-name')['name'] == session['name'] and len(blocks) == 1 and not nics,
                 'QMP guest identity, block count or NIC count differs')
    one = blocks[0]
    base.checked(one['device'] == 'board' and one['inserted']['drv'] == 'raw' and
                 one['inserted']['file'] == session['disk'] and not one['inserted'].get('backing_file'),
                 'QMP disk is not the exact private raw')
    base.checked(sorted(n['drv'] for n in named) == ['file', 'raw'] and
                 all(n['file'] == session['disk'] and not n.get('backing_file') for n in named), 'unexpected block nodes')
    return dict(blocks=blocks, nodes=named, nics=nics)


def connect_qmp(session):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(15)
    try:
        sock.connect(session['socket'])
        return sock
    except BaseException:
        sock.close()
        raise


def framebuffer(mon, work, path):
    frame = work / (secrets.token_hex(8) + '.ppm')
    mon.call('screendump', filename=str(frame))
    with Image.open(frame) as img, path.open('xb') as dest:
        img.save(dest, format='PNG')
    frame.unlink()


def recovered_files(image, offset, out, folder):
    entry = fat(image, offset, 'mdir', '::/' + folder, check=False)
    if entry.returncode:
        return {}
    dest = out / 'MochaLog'
    fat(image, offset, 'mcopy', '-s', '::/' + folder, dest)
    return {p.relative_to(dest).as_posix(): {'bytes': p.stat().st_size, 'sha256': base.hash_file(p)}
            for p in sorted(dest.rglob('*')) if p.is_file()}


def run_vm(work, out, session, report, timeout, *, validity=None):
    image = Path(session['disk'])
    lib = base.ROOT / '.deps/qemu/sysroot/usr'
    qemu = base.ROOT / 'build/qemu-arm32-storage/qemu-system-arm'
    fw = base.ROOT / 'build/win15035-qemu/firmware-usb/u-boot.bin'
    expected = report['input']['raw_sha256']
    now = utc_now()
    lo, hi = validity if validity is not None else cert_window()
    base.checked(lo <= now <= hi, 'actual UTC outside certificate validity')
    args = [qemu, '-L', lib / 'share/qemu', '-name', session['name'], '-machine', 'virt,gic-version=2,highmem=off,secure=on',
            '-cpu', 'cortex-a15', '-accel', 'tcg', '-m', '2048', '-smp', '1', '-nodefaults', '-nic', 'none',
            '-display', 'none', '-monitor', 'none', '-no-reboot', '-rtc', 'base=' + rtc_at(now) + ',clock=vm', '-S',
            '-qmp', 'unix:ctl,server=on,wait=off', '-serial', 'file:' + str(out / 'serial.log'),
            '-device', 'bochs-display,romfile=,addr=1', '-device', 'usb-ehci,id=ehci,addr=2',
            '-device', 'usb-kbd,id=keyboard,bus=ehci.0,port=1,usb_version=2', '-drive',
            f'file={image},format=raw,id=board,if=none,cache=writethrough', '-device',
            'usb-storage,bus=ehci.0,port=3,id=boardusb,drive=board,serial=MOCHABOARD,removable=off', '-device',
            f'loader,file={fw},addr=0x40200000,cpu-num=0,force-raw=on']
    env = dict(os.environ, LD_LIBRARY_PATH=f'{lib}/lib/x86_64-linux-gnu:{lib}/lib', TMPDIR=str(work))
    report.update(started_utc=now.isoformat(), rtc_base=rtc_at(now), qemu_sha256=base.hash_file(qemu),
                  firmware_sha256=base.hash_file(fw), argv=list(map(str, args)))
    with (out / 'qemu.log').open('xb') as log:
        vm = subprocess.Popen(args, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            until = time.monotonic() + 20
            while not Path(session['socket']).is_socket():
                base.checked(vm.poll() is None and time.monotonic() < until, 'QEMU failed before QMP greeting')
                time.sleep(.1)
            with connect_qmp(session) as sock:
                mon = base.Monitor(sock)
                report['qmp_before_cont'] = disk_topology(mon, session)
                base.checked(not mon.call('query-status')['running'], 'guest already running')
                report['immediate_preboot_raw_sha256'] = base.hash_file(image)
                base.checked(report['immediate_preboot_raw_sha256'] == expected, 'disk changed before first instruction')
                save_json(out / 'preboot.json', report)
                mon.call('cont')
                mon.stream.close()
            requests = out / 'requests'
            requests.mkdir()
            save_json(out / 'active.json', session)
            print('QMP ready ' + str(out), flush=True)
            until = time.monotonic() + timeout
            while vm.poll() is None and time.monotonic() < until:
                for message in sorted(requests.glob('*.request')):
                    reply = message.with_suffix('.reply')
                    if reply.exists():
                        continue
                    try:
                        choice = json.loads(message.read_text())
                        capture = subprocess.run([sys.executable, '-B', __file__, 'control', str(out), choice['action'],
                                                  '--drive', choice['drive'], '--local'], capture_output=True, text=True)
                        base.checked(capture.returncode == 0, capture.stderr.strip())
                        result = {'result': capture.stdout.strip()}
                    except Exception as exc:
                        result = {'error': str(exc)}
                    save_json(reply, result)
                if vm.poll() is None:
                    time.sleep(.25)
            if vm.poll() is None:
                with connect_qmp(session) as sock:
                    mon = base.Monitor(sock)
                    mon.call('stop')
                    framebuffer(mon, work, out / 'timeout.png')
                    mon.stream.close()
                report['end'] = 'host timeout'
            else:
                report['end'] = 'QEMU exit'
        finally:
            base.stop(vm)
    report.update(qemu_exit=vm.returncode, ended_utc=utc_now().isoformat(), postboot_raw_sha256=base.hash_file(image))


def boot_board(source, raw_sha256, *, offset=0, length=None, image_sha256=None, timeout=1200,
               pio_package=None, package_sha256=None, wim_sha256=None, start_sha256=None, gpt_guid=None):
    """Cold boot one byte-exact GPT clone; control via the printed per-run evidence directory."""
    base.checked(1 <= timeout <= 3600, 'timeout must be 1..3600 seconds')
    package = pio_inputs(pio_package, package_sha256)
    out = evidence_dir('gpt-pio1m' if package else 'gpt')
    receipt = out / 'receipt.json'
    for action in ACTIONS:
        for line in key_commands(action, {'folder': 'Q123ABC'}, 'R'):
            base.checked(all(c.isascii() and (c.isalnum() or c in QKEY) for c in line), 'unmapped keyboard character in ' + action)
    report = {'kind': 'ARM32 15035 QEMU single USB GPT control', 'status': 'incomplete'}
    print('Run directory ' + str(out), flush=True)
    try:
        with tempfile.TemporaryDirectory(prefix='mocha-board-gpt-', dir='/tmp') as tmp:
            work = Path(tmp)
            disk = work / 'private.raw'
            report['input'] = clone_input(source, disk, raw_sha256, offset=offset, length=length, image_sha256=image_sha256)
            media = report['gpt'] = inspect_gpt(work, disk)
            if gpt_guid is not None:
                base.checked(media['headers']['disk'] == gpt_guid.lower(), 'sealed GPT disk GUID differs')
            if wim_sha256 is not None:
                base.checked(media['files']['sources/boot.wim'] == wim_sha256.lower(), 'sealed WIM SHA-256 differs')
            if package or start_sha256 is not None:
                expected = {name: base.sha(raw) for name, raw in package[0].items()} if package else {}
                if start_sha256 is not None:
                    expected['START.CMD'] = start_sha256.lower()
                members = {}
                for name, digest in expected.items():
                    content = base.run('wimlib-imagex', 'extract', work / 'boot.wim', '1', 'Mocha/' + name, '--to-stdout').stdout
                    members[name] = base.sha(content)
                    base.checked(members[name] == digest, 'sealed WIM payload differs: ' + name)
                report['wim_members_sha256'] = members
            if package:
                report['pio_package'] = {'path': str(Path(pio_package).resolve(strict=True)), 'sha256': package_sha256,
                                         'certificate_valid_utc': [t.isoformat() for t in package[1]]}
            token = secrets.token_hex(3).upper()
            session = dict(name='Mocha board PE ' + token, socket=str(work / 'ctl'), disk=str(disk), folder='Q' + token,
                           guid=report['gpt']['headers']['p1'], offset=report['gpt']['offset'])
            pre = fat(disk, session['offset'], 'mdir', '::/' + session['folder'], check=False)
            base.checked(pre.returncode != 0, 'test evidence destination already exists')
            run_vm(work, out, session, report, timeout, validity=package[1] if package else None)
            report['files'] = recovered_files(disk, session['offset'], out, session['folder'])
            serial = (out / 'serial.log').read_text(errors='replace')
            report['gpt_handoff'] = ('/hd(1,gpt,' + session['guid'] + ',') in serial.lower() and 'ExitBootServices = 0x0000000000000000' in serial
            report['source_after_sha256'] = base.hash_file(Path(source))
            base.checked(report['source_after_sha256'] == report['input']['source_sha256'], 'original input changed during run')
            report['status'] = 'logs_recovered' if report['gpt_handoff'] and report['files'] else 'partial'
    except Exception as exc:
        report['error'] = str(exc)
        raise
    finally:
        save_json(receipt, report)
    return receipt


QKEY = {' ': ('spc', False), '.': ('dot', False), ':': ('semicolon', True), '\\': ('backslash', False),
        '/': ('slash', False), '-': ('minus', False), '_': ('minus', True), '%': ('5', True),
        '=': ('equal', False), '|': ('backslash', True), '>': ('dot', True), '&': ('7', True),
        '"': ('apostrophe', True), "'": ('apostrophe', False), ',': ('comma', False),
        '@': ('2', True), '(': ('9', True), ')': ('0', True), '*': ('8', True), '\n': ('ret', False)}


def type_line(mon, command):
    for ch in command + '\n':
        key, shifted = (ch.lower(), ch.isupper()) if ch.isascii() and ch.isalnum() else QKEY[ch]
        chord = ['shift', key] if shifted else [key]
        for down, keys in ((True, chord), (False, reversed(chord))):
            events = [{'type': 'key', 'data': {'down': down, 'key': {'type': 'qcode', 'data': k}}} for k in keys]
            mon.call('input-send-event', events=events)
            time.sleep(.075)


def key_commands(action, session, drive):
    target = drive + ':'
    dest = target + chr(92) + session['folder']
    marker = target + r'\MOCHAPE.TAG'
    guest_hash = r'X:\Mocha\certutil.exe -hashfile ' + marker + ' SHA256'
    if action == 'source':
        return ['cls', r'echo system=%systemdrive% root=%systemroot%', r'dir /b X:\MochaLog']
    if action == 'photo':
        return ['cls', r'type X:\MochaLog\PHOTO.TXT']
    if action == 'volumes':
        return ['cls', 'mountvol']
    if action == 'mount':
        return [f'mountvol {target} /s', 'echo MOUNTVOL_RC=%errorlevel%', 'vol ' + target, 'type ' + marker]
    if action == 'target':
        return ['cls', r'echo system=%systemdrive% root=%systemroot% source=X:\MochaLog',
                r'if exist X:\MochaLog\. echo Source directory present', 'vol ' + target, 'type ' + marker, guest_hash]
    if action == 'utc':
        return ['cls', r'type X:\MochaLog\CLOCK-PRE.TXT', r'type X:\MochaLog\CLOCK-POST.TXT']
    if action == 'result':
        return ['cls', r'type X:\MochaLog\RESULT.TXT']
    if action == 'manifest':
        return [r'(for /r X:\MochaLog %f in (*) do @X:\Mocha\certutil.exe -hashfile "%f" SHA256)>X:\Qhash.txt']
    if action in ('copy', 'copy-manifest'):
        # Keep the source manifest in RAM. At both exports validate the private marker again in the guest.
        guard = ['set qok=', guest_hash + r' >X:\QTag.txt',
                 rf'for /f %h in (X:\QTag.txt) do @if /i "%h"=="{base.sha(MARKER)}" set qok=yes',
                 r'if /i not "%systemdrive%"=="X:" set qok=', r'if /i not "%systemroot%"=="X:\Windows" set qok=',
                 r'if not exist X:\MochaLog\RESULT.TXT set qok=']
        if action == 'copy':
            guard.append(f'if exist {dest} set qok=')
            command = rf'X:\Windows\System32\xcopy.exe X:\MochaLog\* {dest} /e /h /k /i /v /y'
        else:
            guard.extend([rf'if not exist {dest}\RESULT.TXT set qok=', rf'if exist {dest}\QHASH.TXT set qok='])
            command = rf'copy /b X:\Qhash.txt {dest}\QHASH.TXT'
        return guard + ['echo EXPORT_GUARD=%qok%', 'if "%qok%"=="yes" ' + command, 'echo EXPORT_RC=%errorlevel% GUARD=%qok%']
    if action == 'shutdown':
        return [r'X:\Windows\System32\wpeutil.exe shutdown']
    return []


ACTIONS = ('screen', 'cancel', 'reconnect-keyboard', 'source', 'photo', 'volumes', 'mount', 'target', 'utc', 'result', 'manifest', 'copy', 'copy-manifest', 'shutdown', 'finish')


def operate(run_dir, action, *, drive='R'):
    """Observe one owned live VM. Keyboard actions apply to the visually verified Windows /k shell."""
    out = Path(run_dir).resolve(strict=True)
    base.checked(out.parent == OUT.resolve(strict=True) and out.name.startswith('gpt-') and
                 not (out / 'receipt.json').exists(), 'need a live board lab measurement directory')
    drive = drive.upper()
    base.checked(action in ACTIONS and re.fullmatch('[C-WYZ]', drive), 'need a known action and a non-X drive letter')
    session = json.loads((out / 'active.json').read_text())
    work = Path(session['socket']).parent
    base.checked(work.parent == Path('/tmp') and work.name.startswith('mocha-board-gpt-') and
                 session['disk'] == str(work / 'private.raw') and Path(session['disk']).is_file(), 'invalid private session')
    stamp = utc_now().strftime('%Y%m%dT%H%M%S%fZ') + '-' + action
    photo = out / (stamp + '.png')
    observation = {'action': action, 'start_utc': utc_now().isoformat(), 'drive': drive if action in ('mount','target','copy') else None}
    with (out / '.control-lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with connect_qmp(session) as sock:
            mon = base.Monitor(sock)
            with mon.stream:
                observation['qmp'] = disk_topology(mon, session)
                if action != 'screen':
                    serial = (out / 'serial.log').read_text(errors='replace')
                    base.checked(('/hd(1,gpt,' + session['guid'] + ',') in serial.lower() and
                                 'ExitBootServices = 0x0000000000000000' in serial and mon.call('query-status')['running'],
                                 'expected Windows GPT handoff before keyboard input')
                if action == 'finish':
                    base.checked(any(out.glob('*-shutdown.json')), 'request guest shutdown first')
                    mon.call('stop')
                    framebuffer(mon, work, photo)
                    observation.update(screen=str(photo), end_utc=utc_now().isoformat(),
                                       host_action='QMP stop and quit after observed guest shutdown did not exit')
                    save_json(out / (stamp + '.json'), observation)
                    mon.call('quit')
                    return str(photo)
                if action == 'reconnect-keyboard':
                    mon.call('device_del', id='keyboard')
                    until = time.monotonic() + 15
                    while any(q['name'] == 'keyboard' for q in mon.call('qom-list', path='/machine/peripheral')):
                        base.checked(time.monotonic() < until, 'USB keyboard did not detach')
                        time.sleep(.1)
                    mon.call('device_add', driver='usb-kbd', id='keyboard', bus='ehci.0', port='1', usb_version=2)
                    observation['keyboard'] = 'Reconnected the same virtual USB keyboard on port 1'
                    observation['qmp_after'] = disk_topology(mon, session)
                if action == 'cancel':
                    mon.call('send-key', keys=[{'type': 'qcode', 'data': key} for key in ('ctrl', 'c')])
                    observation['chord'] = 'Ctrl+C'
                commands = key_commands(action, session, drive)
                observation['commands'] = commands
                for line in commands:
                    type_line(mon, line)
                    time.sleep(.4)
                if action != 'shutdown':
                    time.sleep(2 if commands else .05)
                    framebuffer(mon, work, photo)
                    observation['screen'] = str(photo)
                observation['end_utc'] = utc_now().isoformat()
                save_json(out / (stamp + '.json'), observation)
    return observation.get('screen') or observation['end_utc']


def control(run_dir, action, *, drive='R'):
    """Submit a fixed capture/keyboard action to the process that owns the private VM namespace."""
    out = Path(run_dir).resolve(strict=True)
    requests = out / 'requests'
    base.checked(out.parent == OUT.resolve(strict=True) and requests.is_dir() and not (out / 'receipt.json').exists(),
                 'need a running board measurement')
    base.checked(action in ACTIONS and re.fullmatch('[C-WYZ]', drive.upper()), 'unknown guest action or invalid drive')
    key = utc_now().strftime('%Y%m%dT%H%M%S%fZ-') + secrets.token_hex(4)
    pending = requests / (key + '.pending')
    save_json(pending, {'action': action, 'drive': drive.upper()})
    pending.rename(pending.with_suffix('.request'))
    reply = pending.with_suffix('.reply')
    end = time.monotonic() + 240
    while True:
        try:
            result = json.loads(reply.read_text())
            break
        except (FileNotFoundError, json.JSONDecodeError):
            base.checked(time.monotonic() < end and not (out / 'receipt.json').exists(), 'VM stopped before control reply')
            time.sleep(.2)
    base.checked('result' in result, result.get('error', 'invalid control reply'))
    return result['result']


def exported_logs(out, receipt):
    directory = out / 'MochaLog'
    data = {p.relative_to(directory).as_posix().upper(): p.read_bytes()
            for p in sorted(directory.rglob('*')) if p.is_file()}
    hashes = {name: base.sha(raw) for name, raw in data.items()}
    catalog = {name.upper(): item for name, item in receipt['files'].items()}
    base.checked(set(data) == set(catalog) and all(catalog[n] == {'bytes': len(data[n]), 'sha256': h}
                                                   for n, h in hashes.items()), 'exported files differ from host receipt')
    native = log_text(data['QHASH.TXT'])
    rows = {}
    for index, line in enumerate(native):
        header = re.fullmatch(r'SHA256 hash of file X:\\MochaLog\\(.+):', line, re.I)
        if header:
            name = header[1].replace(chr(92), '/').upper()
            base.checked(name not in rows and index + 2 < len(native) and
                         re.fullmatch('[0-9A-Fa-f]{64}', native[index+1]) and
                         native[index+2] == 'CertUtil: -hashfile command completed successfully.', 'invalid guest hash row ' + name)
            rows[name] = native[index+1].lower()
    expected = {name: digest for name, digest in hashes.items() if name != 'QHASH.TXT'}
    base.checked(all(expected.get(name) == digest for name, digest in rows.items()), 'X: source SHA-256 disagrees')
    # Build 15035 certutil can return ERROR_FILE_INVALID for empty inputs without naming them.
    # The separately hashed SIZES.TXT records the full source path and exact length in that case.
    base.checked('SIZES.TXT' in rows, 'missing native SHA-256 for byte-count report')
    missing = sorted(set(expected) - set(rows))
    zero_rows = {line.upper() for line in log_text(data['SIZES.TXT'])}
    for name in missing:
        size_row = 'PHASE=OUTPUT PATH="X:\\MOCHALOG\\' + name.replace('/', chr(92)) + '" BYTES=0'
        base.checked(data[name] == b'' and size_row in zero_rows, 'missing hash and zero-byte guest witness: ' + name)
    failures = [line for line in native if line.startswith('CertUtil: -hashfile command FAILED:')]
    base.checked(failures == ['CertUtil: -hashfile command FAILED: 0x800703ee (WIN32: 1006)'] * len(missing),
                 'unaccounted native hash errors')
    return data, {'guest_source_hash_matches': len(rows), 'guest_zero_byte_witnesses': missing,
                  'guest_certutil_1006_count': len(failures)}


def certificate_pins(data, *, files=None):
    if files is None:
        archive = dev.OUT / dev.ZIP_NAME
        base.checked(base.hash_file(archive) == dev.DEV_SHA, 'changed development archive')
        with ZipFile(archive) as z:
            files = {'MOCHASD3.' + ext: z.read('driver/mochasd3.' + ext.lower()) for ext in ('INF', 'CAT', 'SYS')}
            files['DEV.CER'] = z.read('Mocha-SDMMC3-LOCAL-DEV.cer')
        base.checked(base.sha(files['DEV.CER']) == dev.CERT_SHA and base.sha(files['MOCHASD3.SYS']) == dev.SYS_SHA,
                     'wrong signer or driver')
    der = files['DEV.CER']
    digests = {ext + '_SHA_OK': base.sha(files['MOCHASD3.' + ext]) for ext in ('INF', 'CAT', 'SYS')}
    digests.update(CERT_OK=base.sha(der), THUMB_OK=hashlib.sha1(der).hexdigest())
    for key, digest in digests.items():
        lines = log_text(data[key+'.TXT'])
        base.checked(sum(line.strip().lower() == digest for line in lines) == 1 and
                     'CertUtil: -hashfile command completed successfully.' in lines, 'native package pin disagrees: ' + key)
    for label, name in [('ROOT', 'Root'), ('PUB', 'TrustedPublisher')]:
        added = log_text(data[label+'-ADD.TXT'])
        lookup = log_text(data[label+'-GET.TXT'])
        base.checked(added[0].split()[0] == lookup[0].split()[0] == name and
                     'CertUtil: -addstore command completed successfully.' in added and
                     'CertUtil: -store command completed successfully.' in lookup and
                     ('Cert Hash(sha1): ' + digests['THUMB_OK']) in lookup,
                     'development certificate store verification failed: ' + name)
    return digests


def ordinary_tree(lines):
    # This replay covers the single-USB no-board control. Preserve all other trees in the raw export.
    base.checked(len(lines) == 4 and lines[2].startswith('board_summary ') and lines[3] == 'board_storage=complete',
                 'unexpected ordinary control tree')
    root = fields(lines[0])
    base.checked(root['v'] == root['walk'] == root['positive'] == '1' and int(root['nonroot']) > 0 and
                 0 <= int(root['acpi']) <= int(root['nonroot']) and lines[1].startswith('board_root instance='),
                 'incomplete ConfigMgr root and control')
    expected = ('targets', 'started', 'children', 'descendants', 'storage', 'errors')
    summary = {k: int(v) for k, v in fields(lines[2]).items()}
    base.checked(summary == dict.fromkeys(expected, 0), 'ordinary guest has an unexpected target or tree error')
    return {'root': lines[1].split('=', 1)[1], 'nonroot': int(root['nonroot']), 'acpi': int(root['acpi']), **summary}


def setupapi_evidence(data):
    sizes = log_text(data['SIZES.TXT'])
    saved = {}
    for phase in ('PRE', 'POST'):
        prefix = phase + '/'
        files = {name: b for name, b in data.items() if name.startswith(prefix)}
        expected = [fields(l) for l in sizes if l.startswith('phase='+phase+' setupapi_files=')]
        base.checked(len(expected) == 1 and int(expected[0]['setupapi_files']) == len(files), 'SetupAPI file count differs: '+phase)
        for name, raw in files.items():
            attempts = [fields(l) for l in sizes if l.startswith('phase='+phase+' file=')]
            rows = [r for r in attempts if r['file'].upper() == name[len(prefix):]]
            base.checked(rows and rows[-1]['copy_rc'] == '0' and all(int(rows[-1][key]) == len(raw)
                         for key in ('bytes', 'saved_bytes', 'bytes_after')), 'SetupAPI byte counts differ: '+name)
            saved[name] = {'bytes': len(raw), 'sha256': base.sha(raw)}
    post = log_text(data['POST/SETUPAPI.DEV.LOG'])
    prior = log_text(data.get('PRE/SETUPAPI.DEV.LOG', b''))
    appended = post[len(prior):] if post[:len(prior)] == prior else post
    mentions = [{'line': len(post)-len(appended)+i+1, 'text': text} for i, text in enumerate(appended)
                if 'mochasd3' in text.casefold()]
    flags = [line.strip() for line in appended if re.search(r'DRIVERSTORE IMPORT VALIDATE: exit|Signer Score =|Signer Name +='
             r'|Registered driver package .mochasd3|Installed catalog .mochasd3|Unable to set a catalog hint'
             r'|Published Inf Path:|Exit status:', line, re.I)]
    return {'files': saved, 'pre_dev_log_is_prefix': post[:len(prior)] == prior, 'new_driver_mentions': mentions,
            'package_validation_publication_and_warnings': flags}


def verify_phase(data, result, label, index):
    lines = log_text(data[label+'-OBS.TXT'])
    snap = module_snapshot(lines, label)
    inv = inventory(log_text(data[label+'-INV.TXT']))
    tree = ordinary_tree(log_text(data['TREE'+str(index)+'.TXT']))
    base.checked(result[label+'_OS'] == '10.0.15035' and int(result[label+'_CI'], 16) == snap.flags == 0x303,
                 'expected native test-signing CI with integrity enabled')
    base.checked(not snap.targets and result[label+'_TARGET_COUNT'] == '0' and result[label+'_TARGET_STATE'] == 'ABSENT'
                 and result[label+'_CONTROL_COUNT'] == '1', 'unexpected module result in ordinary control')
    base.checked(inv['target_matches'] == inv['service_matches'] == 0 and inv['usbstor_controls'] > 0,
                 'unexpected ordinary USB control inventory')
    return {'ci': hex(snap.flags), 'module_total': int(fields(lines[-2])['total']), 'target_modules': len(snap.targets),
            'kernel': {'path': snap.control.path.decode('ascii'), 'image_size': snap.control.size}, 'inventory': inv, 'tree': tree}


def guest_clocks(data, result, receipt, *, validity=None):
    lo, hi = validity if validity is not None else cert_window()
    claimed = [datetime.fromisoformat(result[k].replace('Z', '+00:00')) for k in ('CERT_NOT_BEFORE', 'CERT_NOT_AFTER')]
    base.checked(claimed == [lo, hi], 'certificate validity differs from pinned DER')
    clocks = {}
    for phase in ('PRE', 'POST'):
        key = 'CLOCK_'+phase
        raw = log_text(data['CLOCK-'+phase+'.TXT'])
        value = result[key+'_UTC']
        base.checked(raw == ['CLOCK_UTC='+value] and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z', value) and
                     data['CLOCK-'+phase+'-ERR.TXT'] == b'' and result[key+'_RC'] == '0' and result[key+'_AVAILABLE'] == '1',
                     'native UTC witness incomplete: '+phase)
        t = datetime.fromisoformat(value.replace('Z', '+00:00'))
        base.checked(lo <= t <= hi and datetime.fromisoformat(receipt['started_utc'])-timedelta(minutes=1) <= t <=
                     datetime.fromisoformat(receipt['ended_utc'])+timedelta(minutes=1), 'guest UTC outside real run or signer validity')
        clocks[phase] = value
    base.checked(clocks['PRE'] <= clocks['POST'], 'guest time moved backwards')
    return {'pre': clocks['PRE'], 'post': clocks['POST'], 'certificate_not_before': result['CERT_NOT_BEFORE'],
            'certificate_not_after': result['CERT_NOT_AFTER'], 'within_validity': True}


def replay(run_dir, *, pio_package=None, package_sha256=None):
    """Reconstruct the ordinary USB-only WinPE measurements from recovered guest files."""
    out = Path(run_dir)
    receipt = json.loads((out / 'receipt.json').read_bytes())
    base.checked(receipt['status'] == 'logs_recovered' and receipt['gpt_handoff'] and
                 receipt['immediate_preboot_raw_sha256'] == receipt['input']['raw_sha256'] and
                 receipt['source_after_sha256'] == receipt['input']['source_sha256'], 'incomplete private GPT boot receipt')
    package = pio_inputs(pio_package, package_sha256, replay_utc=datetime.fromisoformat(receipt['started_utc']))
    pin = receipt.get('pio_package')
    base.checked((package is None) == (pin is None), 'this receipt and the selected package profile differ')
    if package:
        base.checked(pin['sha256'] == package_sha256 and pin['certificate_valid_utc'] == [dt.isoformat() for dt in package[1]],
                     'explicit PIO ZIP or validity does not match the boot receipt')
        for name, raw in package[0].items():
            base.checked(receipt['wim_members_sha256'][name] == base.sha(raw), 'preboot WIM member differs: ' + name)
    qmp = receipt['qmp_before_cont']
    base.checked(len(qmp['blocks']) == 1 and not qmp['nics'] and sorted(x['drv'] for x in qmp['nodes']) == ['file', 'raw'],
                 'unexpected device topology')
    data, source_coverage = exported_logs(out, receipt)
    pairs = [line.split('=', 1) for line in log_text(data['RESULT.TXT']) if line]
    result = dict(pairs)
    base.checked(len(pairs) == len(result) and result['BOARD_PROTOCOL'] == '1' and result['GATE_REASON'] == 'pass',
                 'incomplete or duplicate board results')
    for key in ('WPEINIT_RC', 'ROOT_RC', 'PUBLISHER_RC', 'ROOT_LOOKUP_RC', 'PUBLISHER_LOOKUP_RC', 'DRVLOAD_RC', 'BOARD_RC',
                'PRE_OBS_RC', 'POST_OBS_RC', 'PRE_INVENT_RC', 'POST_INVENT_RC', 'PRE_TREE_RC', 'POST_TREE_RC', 'PRE_LOG_RC', 'POST_LOG_RC'):
        base.checked(result[key] == '0', 'native failure: ' + key)
    pins = certificate_pins(data, files=package[0] if package else None)
    base.checked(all(result[key] == '1' for key in pins) and result['DRVLOAD_ATTEMPTED'] == '1', 'package gate differs')
    phases = {label: verify_phase(data, result, label, i) for i, label in enumerate(('PRE', 'POST'))}
    base.checked(phases['PRE']['kernel'] == phases['POST']['kernel'], 'kernel module control changed')
    frame_hashes = {}
    for frame in sorted(out.glob('*.png')):
        frame_hashes[frame.name] = {'bytes': frame.stat().st_size, 'sha256': base.hash_file(frame)}
    provenance = {'pio_package_sha256': package_sha256, 'wim_members_sha256': receipt['wim_members_sha256']} if package else {}
    return {'kind': 'ordinary emulated ARM32 build 15035 USB control', 'raw_sha256': receipt['input']['raw_sha256'], **provenance,
            'screenshots': frame_hashes, 'receipt_sha256': base.hash_file(out / 'receipt.json'),
            'source_image_sha256': receipt['input']['source_sha256'], 'gpt_files': receipt['gpt']['files'],
            'gpt_handoff': receipt['gpt_handoff'], 'qmp_block_count': len(qmp['blocks']), 'qmp_nic_count': len(qmp['nics']),
            'exported_files': len(data), 'exported_bytes': sum(map(len, data.values())), **source_coverage,
            'guest_clock': guest_clocks(data, result, receipt, validity=package[1] if package else None),
            'result': result, 'native_pins': pins, 'phases': phases,
            'drvload_output': log_text(data['DRVLOAD.TXT']), 'setupapi': setupapi_evidence(data), 'photo': log_text(data['PHOTO.TXT'])}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    commands = p.add_subparsers(dest='command', required=True)
    bcd = commands.add_parser('bcd', help='ask stock Microsoft ARM32 bcdedit to edit a separate original BCD copy')
    bcd.add_argument('--timeout', type=int, default=450)
    boot = commands.add_parser('boot', help='cold boot a private GPT clone from raw, gzip, or an embedded raw extent')
    boot.add_argument('source', type=Path)
    boot.add_argument('--raw-sha256', required=True)
    boot.add_argument('--image-sha256')
    boot.add_argument('--offset', type=int, default=0)
    boot.add_argument('--length', type=int)
    boot.add_argument('--timeout', type=int, default=1200)
    boot.add_argument('--wim-sha256', help='expected digest of the WIM inside the GPT')
    boot.add_argument('--start-sha256', help='expected digest of Mocha/START.CMD inside WIM index 1')
    boot.add_argument('--gpt-guid', help='expected primary and backup disk GUID')
    op = commands.add_parser('control', help='capture QMP frames or issue a fixed collection step at the Windows prompt')
    op.add_argument('run_dir', type=Path)
    op.add_argument('action', choices=ACTIONS)
    op.add_argument('--drive', default='R')
    op.add_argument('--local', action='store_true', help=argparse.SUPPRESS)
    verify = commands.add_parser('replay', help='verify exported hashes and reconstruct the ordinary USB control')
    verify.add_argument('run_dir', type=Path)
    for sub in (boot, verify):
        sub.add_argument('--pio-package', type=Path, help='explicit 1 MiB PIO development ZIP')
        sub.add_argument('--package-sha256', help='independently supplied SHA-256 of the PIO ZIP')
    args = p.parse_args()
    if args.command == 'replay':
        report = replay(args.run_dir, pio_package=args.pio_package, package_sha256=args.package_sha256)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    if args.command == 'control':
        perform = operate if args.local else control
        print(perform(args.run_dir, args.action, drive=args.drive), flush=True)
        return
    if args.command == 'boot':
        print(boot_board(args.source, args.raw_sha256, offset=args.offset, length=args.length,
                         image_sha256=args.image_sha256, timeout=args.timeout, pio_package=args.pio_package,
                         package_sha256=args.package_sha256, wim_sha256=args.wim_sha256, start_sha256=args.start_sha256,
                         gpt_guid=args.gpt_guid), flush=True)
        return
    binary, receipt = request_bcd(timeout=args.timeout)
    print(json.dumps({'bcd': str(binary), 'sha256': base.hash_file(binary), 'receipt': str(receipt)}, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()
