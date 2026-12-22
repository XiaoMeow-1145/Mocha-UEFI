#!/usr/bin/python3
"""Boot the original ARM32 15035 PE in an offline VM and query four files. No card image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

import pefile
from package_review import ARCHIVES, ROOT
from return_preflight import member_specs, verify_catalog
from test_return_preflight import ORIG_CAT, ORIG_HASH, LEAF, MEMBERS, extract

sys.path.insert(0, str(ROOT/'windows-desktop'))
from deploy_media import hive_node, hivex_module, run
from deploy_bcd import value as bcd_value
sys.path.insert(0, str(ROOT))
from qemu_full_windows import Monitor, stop

HERE = Path(__file__).resolve().parent
MEDIA = ROOT/'.deps/windows-media/15035-arm32'
PE_SHA = '88648199847b7972591d6e16e5a8d267661c056ad83f077f1f7edde89083a8ec'
BCD_SHA = '8d847b9ae15582b14f307571d9509ad923127e02534f95b9ffcb6b21326e35b7'
ZIP_SHA = '39fb7da879efc90d232d050213ae1ca0afce97a48f90f6a2adb841380b9d8105'
BOOTMGR = '{9dea862c-5cdd-4e70-acc1-f32b344d4795}'
SETUP = '{7619dcc9-fafe-11d9-b411-000476eba25f}'
CLOCK = '2017-03-01T12:00:00'  # unchanged from the project's published 15035 PE runs
GUEST = r'''@echo off
setlocal EnableExtensions
wpeinit
set "D="
for %%d in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist %%d:\MOCHACI.TAG set "D=%%d:"
if not defined D goto :off
cd /d "%D%\"
ver > PEINFO.TXT
echo SystemDrive=%SystemDrive% SystemRoot=%SystemRoot% >> PEINFO.TXT
PROBE.EXE SDBUS.SYS SDORIG.CAT MOCHASD3.CAT MOCHASD3.SYS > NATIVE.TXT 2>&1
set "RC=%ERRORLEVEL%"
>PROBERC.TXT echo %RC%
echo PROBE-FINISHED>DONE.TXT
:off
wpeutil shutdown
'''


def checked(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hash_file(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for part in iter(lambda: f.read(1 << 20), b''):
            h.update(part)
    return h.hexdigest()


def bcd_state(path):
    hive = hivex_module().Hivex(str(path), write=False)
    objects = hive.node_children(hive_node(hive, 'Objects'))
    codes = {'12000030', '16000048', '16000049', '26000027', '1600007e'}
    policy, elements = {}, {}
    for obj in objects:
        oid = hive.node_name(obj).lower()
        folder = hive.node_get_child(obj, 'Elements')
        for item in hive.node_children(folder) if folder else []:
            code = hive.node_name(item).lower()
            for val in hive.node_values(item):
                name = hive.value_key(val)
                kind, raw = hive.value_value(val)
                elements[(oid, code, name)] = (kind, raw)
                if code in codes and name.lower() == 'element':
                    policy[oid+'/'+code] = raw.hex()
    state = {'sha256': hash_file(path), 'count_objects': len(objects),
             'default_loader': bcd_value(hive, BOOTMGR, '23000003'),
             'checked_codes': sorted(codes), 'present': policy}
    return state, elements


def compare_bcd(before, after):
    initial, old = bcd_state(before)
    final, new = bcd_state(after)
    changes = []
    for key in sorted(set(old) | set(new)):
        if old.get(key) != new.get(key):
            changes.append('/'.join(key))
    comparable = initial['default_loader'] == final['default_loader'] and initial['present'] == final['present']
    a, b = before.read_bytes(), after.read_bytes()
    delta = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return {'before': initial, 'after': final, 'same_checked_policy_and_loader': comparable,
            'changed_element_values': changes, 'sizes': [len(a), len(b)],
            'different_bytes_in_common_extent': len(delta), 'first_differing_offsets': delta[:12]}


def build_exe(work, *, source=HERE/'native_signing_probe.c'):
    usr = ROOT/'desktop/.build/tools/usr'
    link = usr/'lib/llvm-18/bin/lld-link'
    obj, exe = work/'probe.obj', work/'PROBE.EXE'
    # Keep the executable loadable even if an optional trust provider is unavailable.
    imports = ('GetStdHandle WriteFile ExitProcess GetCommandLineW GetFullPathNameW GetDriveTypeW '
               'CreateFileW CloseHandle GetFileInformationByHandle FileTimeToSystemTime GetSystemTime '
               'GetModuleHandleW GetProcAddress LoadLibraryExW GetLastError WideCharToMultiByte')
    definition, lib = work/'kernel32.def', work/'kernel32.lib'
    definition.write_text('LIBRARY kernel32.dll\nEXPORTS\n'+'\n'.join(imports.split())+'\n')
    subprocess.run([link, '/lib', '/machine:arm', '/def:'+str(definition), '/out:'+str(lib)], check=True)
    subprocess.run([usr/'bin/clang-18', '--target=armv7-pc-windows-msvc', '-mthumb', '-mcpu=cortex-a15',
                    '-Os', '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-mno-stack-arg-probe',
                    '-Wall', '-Wextra', '-Werror', '-c', source, '-o', obj], check=True)
    subprocess.run([link, '/machine:arm', '/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:console,6.02',
                    '/dynamicbase', '/nxcompat', '/timestamp:0', '/out:'+str(exe), obj, lib], check=True)
    return exe


def samples():
    archived = ARCHIVES['v2']
    checked(hash_file(archived) == ZIP_SHA, 'v2 archive changed')
    with zipfile.ZipFile(archived) as z:
        data = {n.upper(): z.read('driver/'+n) for n in ('mochasd3.cat', 'mochasd3.sys')}
    cat, driver = extract(ORIG_CAT), extract('System32/drivers/sdbus.sys')
    checked(sha(cat) == ORIG_HASH, 'not the reviewed original SD catalog')
    specs = member_specs({'sdbus.sys': driver})
    result = verify_catalog(cat, specs)
    checked(result['member_sha256']['sdbus.sys'] == MEMBERS['sdbus.sys'] and
            [s['certificate_sha256'] for s in result['primary_signers']] == [LEAF], 'wrong original SD reference')
    return {**data, 'SDBUS.SYS': driver, 'SDORIG.CAT': cat}


def prepare(work, exe, files, *, guest_script=GUEST):
    wim = MEDIA/'sources/boot.wim'
    checked(hash_file(wim) == PE_SHA, 'not the original 15035 PE')
    image = work/'private.raw'
    boot = work/'boot.wim'
    run('wimlib-imagex', 'export', wim, '2', boot, '--boot', '--threads=2')
    additions = {'sdtrust.cmd': guest_script.replace('\n', '\r\n').encode('ascii'),
                 'winpeshl.ini': b'[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /d /c X:\\Windows\\System32\\sdtrust.cmd\r\n'}
    for name, data in additions.items():
        (work/name).write_bytes(data)
    commands = ''.join(f'add "{work/name}" "/Windows/System32/{name}"\n' for name in additions)
    run('wimlib-imagex', 'update', boot, '1', input=commands.encode())
    def extract_pe(source, index, file):
        return run('wimlib-imagex', 'extract', source, index, '/Windows/System32/'+file, '--to-stdout').stdout
    for name, data in additions.items():
        checked(extract_pe(boot, '1', name) == data, 'PE startup script differs: '+name)
    binary = pefile.PE(str(exe)); checked(binary.FILE_HEADER.Machine == 0x1c4, 'probe is not ARMNT')
    imports = {d.dll.decode().lower(): [i.name.decode() for i in d.imports] for d in binary.DIRECTORY_ENTRY_IMPORT}
    identities = {}
    for name in sorted(set(imports) | {'ntoskrnl.exe', 'ci.dll', 'wintrust.dll', 'ntdll.dll', 'crypt32.dll'}):
        raw = extract_pe(wim, '2', name)
        checked(raw == extract_pe(boot, '1', name), 'modified PE binary: '+name)
        mod = pefile.PE(data=raw, fast_load=True)
        checked(mod.FILE_HEADER.Machine == 0x1c4, 'non-ARMNT PE component: '+name)
        identities[name] = sha(raw)
        if name in imports:
            mod.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
            exports = {s.name for s in mod.DIRECTORY_ENTRY_EXPORT.symbols}
            checked(all(i.encode() in exports for i in imports[name]), 'unavailable import in '+name)
    size, mib = 384 << 20, 1 << 20
    with image.open('xb') as f:
        f.truncate(size)
    run('sfdisk', '--quiet', '--no-reread', '--no-tell-kernel', image,
        input=b'label: dos\nlabel-id: 0x7823ba6c\nstart=2048, type=c, bootable\n')
    run('mkfs.fat', '-F', '32', '-s', '4', '-h', '2048', '-n', 'SDTRUST', '--offset', '2048', image, (size-mib)//1024)
    opts = ['-i', str(image)+'@@1048576']
    for folder in ('EFI','EFI/BOOT','EFI/Microsoft','EFI/Microsoft/Boot','Boot','sources'):
        run('mmd', *opts, '::/'+folder)
    for name in ('efi/boot/bootarm.efi','efi/microsoft/boot/bcd','boot/boot.sdi','bootmgr.efi'):
        run('mcopy', *opts, MEDIA/name, '::/'+name)
    run('mcopy', *opts, boot, '::/sources/boot.wim')
    run('mcopy', *opts, exe, '::/PROBE.EXE')
    for name, raw in files.items():
        (work/name).write_bytes(raw)
        run('mcopy', *opts, work/name, '::/'+name)
        checked(run('mcopy', *opts, '::/'+name, '-').stdout == raw, 'sample mismatch: '+name)
    (work/'MOCHACI.TAG').write_text('Private offline verification volume.\n')
    run('mcopy', *opts, work/'MOCHACI.TAG', '::/MOCHACI.TAG')
    return image, {'source_wim_sha256': PE_SHA, 'source_index': 2, 'probe_sha256': hash_file(exe),
                   'imports': imports, 'unchanged_pe_components_sha256': identities,
                   'sample_sha256': {n:sha(raw) for n,raw in files.items()}, 'archive_sha256': ZIP_SHA}


def check_private_test_bcd(before, after):
    """Only accept a new TRUE test-signing element on this original default PE loader."""
    checked(hash_file(before) == BCD_SHA, 'wrong original BCD for test-signing comparison')
    a, old = bcd_state(before)
    b, new = bcd_state(after)
    delta = [k for k in old.keys() | new.keys() if old.get(k) != new.get(k)]
    checked(a['count_objects'] == b['count_objects'] == 8 and a['default_loader'] == b['default_loader'] == SETUP
            and len(delta) == 1, 'test-signing request changed unrelated BCD state')
    key = delta[0]
    checked(key[0] == SETUP and key[1] in ('16000049', '26000027') and key[2].lower() == 'element'
            and key not in old and new.get(key) == (3, bytes([1])), 'not a single documented loader test-signing option')
    return compare_bcd(before, after)


def guest(work, image, rtc, timeout, diagnostics, *, initial_bcd=None):
    # Historical verification always defaults to the exact original BCD. A separate
    # paired dev-only caller supplies its previously validated private BCD snapshot.
    reference = initial_bcd if initial_bcd is not None else MEDIA/'efi/microsoft/boot/bcd'
    if initial_bcd is not None:
        check_private_test_bcd(MEDIA/'efi/microsoft/boot/bcd', initial_bcd)
    expected_hash = hash_file(reference) if initial_bcd is not None else BCD_SHA
    def back(name):
        r = run('mcopy', '-i', str(image)+'@@1048576', '::/'+name, '-', check=False)
        return r.stdout if r.returncode == 0 else b''

    checked(sha(back('EFI/Microsoft/Boot/BCD')) == expected_hash, 'private disk did not start with the expected BCD')
    lib = ROOT/'.deps/qemu/sysroot/usr'
    qemu = ROOT/'build/qemu-arm32-storage/qemu-system-arm'
    fw = ROOT/'build/win15035-qemu/firmware-usb/u-boot.bin'
    args = [qemu, '-L', lib/'share/qemu', '-name', 'Read-only ARM32 signature witness', '-machine',
            'virt,gic-version=2,highmem=off,secure=on', '-cpu', 'cortex-a15', '-accel', 'tcg', '-m', '2048',
            '-smp', '1', '-nodefaults', '-nic', 'none', '-monitor', 'none', '-display', 'none', '-no-reboot',
            '-rtc', 'base='+rtc+',clock=vm', '-S', '-qmp', 'unix:ctl,server=on,wait=off', '-serial', 'file:serial.log',
            '-device', 'bochs-display,romfile=,addr=1', '-device', 'usb-ehci,id=ehci,addr=2',
            '-device', 'usb-kbd,id=keyboard,bus=ehci.0,port=1,usb_version=2', '-drive',
            f'file={image},format=raw,id=ntpe,if=none,cache=writethrough', '-device',
            'usb-storage,bus=ehci.0,port=3,id=ntpeusb,drive=ntpe,serial=NTPELOG,removable=off', '-device',
            f'loader,file={fw},addr=0x40200000,cpu-num=0,force-raw=on']
    env = dict(os.environ, LD_LIBRARY_PATH=f'{lib}/lib/x86_64-linux-gnu:{lib}/lib', TMPDIR=str(work))
    end = 'guest exit'
    with (work/'qemu.log').open('wb') as log:
        vm = subprocess.Popen(args, cwd=work, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
        try:
            with socket.socket(socket.AF_UNIX) as sock:
                until = time.monotonic()+20
                while True:
                    try:
                        sock.connect(str(work/'ctl')); break
                    except (FileNotFoundError, ConnectionRefusedError):
                        if vm.poll() is not None or time.monotonic() >= until:
                            raise RuntimeError('QEMU failed to start: '+(work/'qemu.log').read_text()[-1500:])
                        time.sleep(.1)
                sock.settimeout(15)
                mon = Monitor(sock)
                disks = [d for d in mon.call('query-block') if d.get('inserted')]
                checked(len(disks) == 1 and disks[0]['device'] == 'ntpe' and
                        disks[0]['inserted']['file'] == str(image), 'unexpected attached medium')
                mon.call('cont')
                until = time.monotonic()+timeout
                while vm.poll() is None:
                    try:
                        vm.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        if back('DONE.TXT').strip() == b'PROBE-FINISHED' and back('NATIVE.TXT'):
                            end = 'guest completed and flushed results'
                        elif time.monotonic() >= until:
                            end = 'host timeout'
                        else:
                            continue
                        mon.call('stop')
                        if end == 'host timeout':
                            mon.call('screendump', filename=str(work/'last.ppm'))
                        try:
                            mon.call('quit')
                        except EOFError:
                            pass
                        vm.wait(timeout=15)
        finally:
            stop(vm)
    after = work/'BCD.after'
    after.write_bytes(back('EFI/Microsoft/Boot/BCD'))
    bcd = compare_bcd(reference, after)
    if back('DONE.TXT').strip() != b'PROBE-FINISHED':
        from PIL import Image
        details = {'end': end, 'bcd': bcd, 'qemu': (work/'qemu.log').read_text(errors='replace')[-1600:],
                   'serial': (work/'serial.log').read_text(errors='replace')[-2400:],
                   'early': back('PEINFO.TXT').decode(errors='replace'), 'probe': back('NATIVE.TXT').decode(errors='replace')}
        if (work/'last.ppm').exists() and diagnostics:
            output = Path(tempfile.mkdtemp(dir=diagnostics, prefix='native-signing-diagnostic-'))/'last.png'
            with Image.open(work/'last.ppm') as frame:
                frame.save(output)
            details['screen'] = str(output)
        raise RuntimeError('No guest completion marker. '+json.dumps(details))
    info = back('PEINFO.TXT').decode('ascii', errors='replace').strip().splitlines()
    checked(any('10.0.15035' in s for s in info) and any('SystemDrive=X:' in s for s in info), 'wrong guest OS')
    serial = (work/'serial.log').read_text(errors='replace')
    checked('/HD(1,MBR,0x7823ba6c,' in serial and 'ExitBootServices = 0x0000000000000000' in serial,
            'missing private PE boot handoff')
    return {'environment': info, 'rtc_base': rtc, 'end': end, 'qemu_exit': vm.returncode,
            'block_devices': ['private PE and results FAT only'], 'network': 'none',
            'bcd_comparison': bcd, 'probe_exit': int(back('PROBERC.TXT').strip()),
            'probe_output': back('NATIVE.TXT').decode('utf-8', errors='replace').splitlines()}


def verify_observations(guest):
    roles = ('ms_sys:file', 'ms_sd_servicing_cat:whole_catalog', 'v2_cat:whole_catalog', 'v2_sys:file')
    results = {role: {} for role in roles}
    ci, role = None, None
    for line in guest['probe_output']:
        if line.startswith('SystemCodeIntegrityInformation '):
            fields = dict(part.split('=', 1) for part in line.split()[1:] if '=' in part)
            if (fields.get('valid') == 'yes' and fields.get('NTSTATUS') == '0x00000000' and
                    all(fields.get(key) == '0x00000008' for key in ('Length', 'ReturnLength', 'BufferLength'))):
                ci = fields.get('flags_raw')
        elif line.startswith('role='):
            role = line.split()[0][5:]
        elif ' WinVerifyTrust_LONG=' in line and role in results:
            action = line.lstrip().split()[0]
            if action in results[role]:
                raise ValueError('duplicate trust action: '+role+' '+action)
            results[role][action] = line.split(' WinVerifyTrust_LONG=', 1)[1].split()[0]
    complete = (guest['probe_exit'] == 0 and ci is not None and guest['bcd_comparison']['same_checked_policy_and_loader'] and
                all(set(actions) == {'DRIVER_ACTION_VERIFY', 'GENERIC_VERIFY_V2'} for actions in results.values()))
    return {'complete': complete, 'ci_options': ci, 'by_file_role': results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timeout', type=int, default=450)
    parser.add_argument('--diagnostics', type=Path, help='existing directory to receive a framebuffer on failure')
    args = parser.parse_args()
    checked(0 < args.timeout <= 900, 'timeout must be 1..900 seconds')
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='mocha-sd-trust-') as tmp:
        work = Path(tmp)
        baseline, _ = bcd_state(MEDIA/'efi/microsoft/boot/bcd')
        checked(baseline['sha256'] == BCD_SHA and baseline['count_objects'] == 8 and
                baseline['default_loader'] == SETUP and baseline['present'] == {BOOTMGR+'/1600007e':'01'},
                'unexpected original PE BCD policy')
        exe = build_exe(work)
        image, inputs = prepare(work, exe, samples())
        evidence = guest(work, image, CLOCK, args.timeout, args.diagnostics)
        preserved = {name: sha(run('mcopy', '-i', str(image)+'@@1048576', '::/'+name, '-').stdout)
                     for name in inputs['sample_sha256']}
    observed = verify_observations(evidence)
    observed['samples_unchanged'] = preserved == inputs['sample_sha256']
    print(json.dumps({'scope': 'User-mode WinVerifyTrust on four files in Microsoft ARM32 PE. Catalogs are checked as whole files. The installed Client OS, driver load, PnP and physical boot are outside this measurement.',
                      'pe_bcd': baseline, 'inputs': inputs, 'guest': evidence, 'observations': observed}, indent=2))
    return 0 if observed['complete'] and observed['samples_unchanged'] else 1


if __name__ == '__main__':
    sys.exit(main())
