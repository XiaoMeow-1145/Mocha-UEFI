#!/usr/bin/python3 -B
"""Boot the Microsoft ARM32 15035 PE in QEMU with or without the Tegra timer HAL extension (host only).

Cases (run.py CASE [--smp N] [--ap-cntfrq-zero] [--timeout S]):
  ctl        firmware fw-ctl (GTDT published), PE unchanged except the startup script;
  csrt-noext firmware fw-csrt (CSRT, no GTDT), PE as in ctl: a negative control;
  csrt-ext   firmware fw-csrt, and the PE also gets System32\\HalExtTegra2.dll (the stock, signed Windows RT 8.0
             file, unmodified) and the OSExtensionDatabase key the RT 8.0 INF writes for it.
The machine is QEMU virt with the Tegra30 timer model at 0x60005000; nothing here is a Mocha board.
The guest writes INFO.TXT / DONE.TXT to its own private FAT volume. Output: runs/CASE[-smpN][-apz]/result.json.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'windows-desktop'))
sys.path.insert(0, str(ROOT))
from deploy_media import hive_node, hivex_module, run          # noqa: E402
from qemu_full_windows import Monitor, stop                    # noqa: E402

MEDIA = ROOT / '.deps/windows-media/15035-arm32'
PE_SHA = '88648199847b7972591d6e16e5a8d267661c056ad83f077f1f7edde89083a8ec'
EXT = ROOT / 'build/qemu-rt8-timer/reference/stock-HalExtTegra2.dll'
EXT_SHA = '9235e4b3886ee1ed0314274a622fe3e25f6991537da9f3b14abef06bc1cc7331'
KEY = 'VEN_NVDA&DEV_000A'
CLOCK = '2017-03-01T12:00:00'
GUEST = r'''@echo off
setlocal EnableExtensions
wpeinit
set "D="
for %%d in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist %%d:\MOCHACI.TAG set "D=%%d:"
if not defined D goto :off
cd /d "%D%\"
ver > INFO.TXT
echo NPROC=%NUMBER_OF_PROCESSORS% >> INFO.TXT
echo T0=%TIME% >> INFO.TXT
reg query "HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor" >> INFO.TXT 2>&1
reg query "HKLM\SYSTEM\CurrentControlSet\Control\OSExtensionDatabase" /s >> INFO.TXT 2>&1
dir X:\Windows\System32\HalExt*.dll >> INFO.TXT 2>&1
ping -n 11 127.0.0.1 > nul 2>&1
echo T1=%TIME% >> INFO.TXT
for %%m in (1 2 4 8) do start /wait /affinity %%m cmd /c "echo AFFINITY_%%m_RAN>> INFO.TXT"
echo T2=%TIME% >> INFO.TXT
echo FINISHED>DONE.TXT
:off
wpeutil shutdown
'''


def need(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for part in iter(lambda: f.read(1 << 20), b''):
            h.update(part)
    return h.hexdigest()


def add_extension(work, boot):
    """The file and the one registry value the RT 8.0 INF installs (NV_TEGRA_TIMERS_AddReg)."""
    need(sha(EXT) == EXT_SHA, 'not the stock HalExtTegra2.dll')
    hive_path = work / 'SYSTEM'
    hive_path.write_bytes(run('wimlib-imagex', 'extract', boot, '1', '/Windows/System32/config/SYSTEM',
                              '--to-stdout').stdout)
    before = sha(hive_path)
    hivex = hivex_module()
    hive = hivex.Hivex(str(hive_path), write=True)
    select = hive_node(hive, 'Select')
    current = [hive.value_value(v) for v in hive.node_values(select) if hive.value_key(v) == 'Current'][0]
    cs = 'ControlSet%03d' % int.from_bytes(current[1][:4], 'little')
    control = hive_node(hive, cs + '\\Control')
    need(control, 'no Control key')
    db = hive.node_get_child(control, 'OSExtensionDatabase') or hive.node_add_child(control, 'OSExtensionDatabase')
    existing = sorted(hive.node_name(n) for n in hive.node_children(db))
    need(hive.node_get_child(db, KEY) is None, 'extension key already present')
    node = hive.node_add_child(db, KEY)
    hive.node_set_value(node, dict(key='HALExtension', t=1, value='HalExtTegra2.dll\0'.encode('utf-16le')))
    hive.commit(str(hive_path))
    commands = (f'add "{EXT}" "/Windows/System32/HalExtTegra2.dll"\n'
                f'add "{hive_path}" "/Windows/System32/config/SYSTEM"\n')
    run('wimlib-imagex', 'update', boot, '1', input=commands.encode())
    back = run('wimlib-imagex', 'extract', boot, '1', '/Windows/System32/HalExtTegra2.dll', '--to-stdout').stdout
    need(hashlib.sha256(back).hexdigest() == EXT_SHA, 'extension differs inside the WIM')
    return dict(file='Windows/System32/HalExtTegra2.dll', sha256=EXT_SHA, control_set=cs,
                key=f'SYSTEM\\{cs}\\Control\\OSExtensionDatabase\\{KEY}', value='HALExtension = HalExtTegra2.dll',
                keys_already_in_database=existing, system_hive_sha256=dict(before=before, after=sha(hive_path)))


def prepare(work, with_ext):
    wim = MEDIA / 'sources/boot.wim'
    need(sha(wim) == PE_SHA, 'not the original 15035 PE')
    image, boot = work / 'private.raw', work / 'boot.wim'
    run('wimlib-imagex', 'export', wim, '2', boot, '--boot', '--threads=2')
    additions = {'mochatmr.cmd': GUEST.replace('\n', '\r\n').encode('ascii'),
                 'winpeshl.ini': b'[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /d /c X:\\Windows\\System32\\mochatmr.cmd\r\n'}
    for name, data in additions.items():
        (work / name).write_bytes(data)
    run('wimlib-imagex', 'update', boot, '1',
        input=''.join(f'add "{work / name}" "/Windows/System32/{name}"\n' for name in additions).encode())
    ext = add_extension(work, boot) if with_ext else None
    size, mib = 384 << 20, 1 << 20
    with image.open('xb') as f:
        f.truncate(size)
    run('sfdisk', '--quiet', '--no-reread', '--no-tell-kernel', image,
        input=b'label: dos\nlabel-id: 0x7823ba6c\nstart=2048, type=c, bootable\n')
    run('mkfs.fat', '-F', '32', '-s', '4', '-h', '2048', '-n', 'MOCHATMR', '--offset', '2048', image,
        (size - mib) // 1024)
    opts = ['-i', str(image) + '@@1048576']
    for folder in ('EFI', 'EFI/BOOT', 'EFI/Microsoft', 'EFI/Microsoft/Boot', 'Boot', 'sources'):
        run('mmd', *opts, '::/' + folder)
    for name in ('efi/boot/bootarm.efi', 'efi/microsoft/boot/bcd', 'boot/boot.sdi', 'bootmgr.efi'):
        run('mcopy', *opts, MEDIA / name, '::/' + name)
    run('mcopy', *opts, boot, '::/sources/boot.wim')
    (work / 'MOCHACI.TAG').write_text('Private offline verification volume.\n')
    run('mcopy', *opts, work / 'MOCHACI.TAG', '::/MOCHACI.TAG')
    return image, dict(source_wim_sha256=PE_SHA, source_index=2, boot_wim_sha256=sha(boot), extension=ext)


def guest(work, image, fw, smp, apz, timeout, out):
    def back(name):
        r = run('mcopy', '-i', str(image) + '@@1048576', '::/' + name, '-', check=False)
        return r.stdout if r.returncode == 0 else b''

    lib = ROOT / '.deps/qemu/sysroot/usr'
    args = [HERE / 'qemu-system-arm', '-L', lib / 'share/qemu', '-name', 'HAL extension timer lab', '-machine',
            'virt,gic-version=2,highmem=off,secure=on,tegra30-timer=on', '-cpu', 'cortex-a15', '-accel', 'tcg',
            '-m', '2048', '-smp', str(smp), '-nodefaults', '-nic', 'none', '-monitor', 'none', '-display', 'none',
            *(['-action', 'reboot=shutdown,shutdown=pause'] if smp > 1 else ['-no-reboot']), '-rtc', 'base=' + CLOCK + ',clock=vm', '-S', '-qmp', 'unix:ctl,server=on,wait=off',
            '-serial', 'file:serial.log', '-device', 'bochs-display,romfile=,addr=1',
            '-device', 'usb-ehci,id=ehci,addr=2', '-device', 'usb-kbd,id=keyboard,bus=ehci.0,port=1,usb_version=2',
            '-drive', f'file={image},format=raw,id=ntpe,if=none,cache=writethrough', '-device',
            'usb-storage,bus=ehci.0,port=3,id=ntpeusb,drive=ntpe,serial=NTPELOG,removable=off', '-device',
            f'loader,file={fw},addr=0x40200000,cpu-num=0,force-raw=on']
    if smp > 1:
        # CPU1-3 start in park-boot.bin (park.S); the firmware releases each into its parking page.
        args += ['-device', f"loader,file={HERE / 'park-boot.bin'},addr=0xbff00000,cpu-num=1,force-raw=on"]
        for n in range(2, smp):
            args += ['-device', f'loader,addr=0xbff00000,cpu-num={n}']
    env = dict(os.environ, LD_LIBRARY_PATH=f'{lib}/lib/x86_64-linux-gnu:{lib}/lib', TMPDIR=str(work))
    env.pop('MOCHA_AP_CNTFRQ_ZERO', None)
    if apz:
        env['MOCHA_AP_CNTFRQ_ZERO'] = '1'
    end, timer, rtc, started, samples = 'guest exit', None, None, time.monotonic(), []
    with (work / 'qemu.log').open('wb') as log:
        vm = subprocess.Popen(args, cwd=work, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
        try:
            with socket.socket(socket.AF_UNIX) as sock:
                until = time.monotonic() + 20
                while True:
                    try:
                        sock.connect(str(work / 'ctl'))
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        if vm.poll() is not None or time.monotonic() >= until:
                            raise SystemExit('FAIL: QEMU did not start: ' + (work / 'qemu.log').read_text()[-1500:])
                        time.sleep(.1)
                sock.settimeout(15)
                mon = Monitor(sock)
                mon.call('cont')
                until = time.monotonic() + timeout
                while vm.poll() is None:
                    try:
                        vm.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        # TMR1, TMR2 (0x00, 0x08) and TMR3, TMR4 (0x50, 0x58): PTV and PCR, while the guest runs
                        words = []
                        for base in ('0x60005000', '0x60005050'):
                            text = mon.call('human-monitor-command', **{'command-line': f'xp /4wx {base}'})
                            words += [w for line in str(text).splitlines() for w in line.split(':', 1)[1].split()]
                        samples.append([round(time.monotonic() - started, 1), *words])
                        state = mon.call('query-status')
                        if back('DONE.TXT').strip() == b'FINISHED':
                            end = 'guest wrote its completion marker'
                        elif not state.get('running'):
                            end = 'guest requested a reset or shutdown; machine paused (' + str(state.get('status')) + ')'
                        elif time.monotonic() >= until:
                            end = 'host timeout'
                        else:
                            continue
                        mon.call('stop')
                        timer = mon.call('human-monitor-command', **{'command-line': 'xp /24wx 0x60005000'})
                        rtc = mon.call('human-monitor-command', **{'command-line': 'xp /12wx 0x7000e000'})
                        cpus = mon.call('human-monitor-command', **{'command-line': 'info cpus'})
                        regs = mon.call('human-monitor-command', **{'command-line': 'info registers -a'})
                        import re as _re
                        for page in _re.findall(r'parked at ([0-9a-f]+)', (work / 'serial.log').read_text(errors='replace')):
                            regs = str(regs) + f'\nparking page {page}: ' + str(mon.call(
                                'human-monitor-command', **{'command-line': f'xp /4wx 0x{page}'}))
                        sps = _re.findall(r'R13=([0-9a-f]{8})', str(regs))
                        for n in range(smp):
                            mon.call('human-monitor-command', **{'command-line': f'cpu {n}'})
                            regs = str(regs) + f'\nstack of CPU{n}:\n' + str(mon.call(
                                'human-monitor-command', **{'command-line': f'x /3072wx 0x{sps[n]}'}))
                            pc = int(_re.findall(r'R15=([0-9a-f]{8})', str(regs))[n], 16)
                            base = pc & ~0xfff
                            for _ in range(0x900):      # the image header below this PC, if mapped
                                head = str(mon.call('human-monitor-command', **{'command-line': f'x /1hx 0x{base:x}'}))
                                if head.strip().endswith('0x5a4d') or 'Cannot' in head:
                                    break
                                base -= 0x1000
                            regs = str(regs) + f'\nimage below PC of CPU{n}: pc={pc:08x} candidate_base={base:08x} ({head.strip()})\n'
                            dump = os.environ.get('MOCHA_DUMP_DIR')      # debugging aid: save the mapped image this CPU is in
                            if dump and head.strip().endswith('0x5a4d') and not (Path(dump) / f'{base:08x}.bin').exists():
                                word = lambda a: int(str(mon.call('human-monitor-command', **{'command-line': f'x /1wx 0x{a:x}'})).split()[-1], 16)
                                size = word(base + word(base + 0x3c) + 0x50)
                                regs = str(regs) + f'image at {base:08x}: size {size:#x}: ' + str(mon.call(
                                    'memsave', val=base, size=size, filename=f'{dump}/{base:08x}.bin', **{'cpu-index': n})) + '\n'
                        mon.call('human-monitor-command', **{'command-line': 'cpu 0'})
                        regs = str(regs) + '\npark table: ' + str(mon.call(
                            'human-monitor-command', **{'command-line': 'xp /4wx 0xbff00100'}))
                        regs = str(regs) + '\npark boot code: ' + str(mon.call(
                            'human-monitor-command', **{'command-line': 'xp /8wx 0xbff00000'}))
                        (out / 'cpu-state.txt').write_text(str(cpus) + '\n' + str(regs) + '\n')
                        mon.call('screendump', filename=str(work / 'last.ppm'))
                        try:
                            mon.call('quit')
                        except EOFError:
                            pass
                        vm.wait(timeout=15)
        finally:
            stop(vm)
    if (work / 'last.ppm').exists():
        from PIL import Image
        with Image.open(work / 'last.ppm') as frame:
            frame.save(out / 'last.png')
    shutil.copyfile(work / 'serial.log', out / 'serial.log')
    return dict(end=end, seconds=round(time.monotonic() - started, 1), qemu_exit=vm.returncode,
                done=back('DONE.TXT').decode(errors='replace').strip(),
                info=back('INFO.TXT').decode('ascii', errors='replace').splitlines(),
                tegra_timer_registers_at_stop=str(timer).splitlines() if timer else None,
                tegra_rtc_registers_at_stop=str(rtc).splitlines() if rtc else None,
                tegra_timer_samples=dict(columns=['host_s', 'TMR1_PTV', 'TMR1_PCR', 'TMR2_PTV', 'TMR2_PCR',
                                                  'TMR3_PTV', 'TMR3_PCR', 'TMR4_PTV', 'TMR4_PCR'], rows=samples),
                qemu_log_tail=(work / 'qemu.log').read_text(errors='replace')[-800:])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('case', choices=('ctl', 'csrt-noext', 'csrt-ext', 'ctl-ext'))
    ap.add_argument('--smp', type=int, default=1)
    ap.add_argument('--ap-cntfrq-zero', action='store_true')
    ap.add_argument('--timeout', type=int, default=600)
    ap.add_argument('--disk', type=Path, help='boot this disk image (a copy of it) instead of the prepared PE; '
                    'no guest marker exists then, the run always lasts --timeout')
    ap.add_argument('--name', help='run directory name, required with --disk')
    args = ap.parse_args()
    need(args.smp in (1, 4), 'only 1 or 4 CPUs')
    fw = HERE / (('fw-ctl' if args.case.startswith('ctl') else 'fw-csrt') + ('4' if args.smp == 4 else '')) / 'u-boot.bin'
    name = args.case + (f'-smp{args.smp}' if args.smp != 1 else '') + ('-apz' if args.ap_cntfrq_zero else '')
    need(bool(args.disk) == bool(args.name), '--disk and --name go together')
    name = args.name or name
    out = HERE / 'runs' / name
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir='/var/tmp', prefix='mocha-halext-run-') as tmp:
        work = Path(tmp)
        if args.disk:
            image = work / 'private.raw'
            shutil.copyfile(args.disk, image)
            inputs = dict(disk=str(args.disk), disk_sha256=sha(args.disk), copied=True)
        else:
            image, inputs = prepare(work, args.case.endswith('-ext'))
        result = dict(case=name, scope='QEMU virt + Tegra30 timer model, Microsoft 15035 ARM32 PE. Host only; not a '
                                       'Mocha board result.',
                      qemu_sha256=sha(HERE / 'qemu-system-arm'), firmware=str(fw.relative_to(HERE)),
                      firmware_sha256=sha(fw), smp=args.smp, ap_cntfrq_zero=args.ap_cntfrq_zero, inputs=inputs,
                      guest=guest(work, image, fw, args.smp, args.ap_cntfrq_zero, args.timeout, out))
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result['guest'], indent=2))


if __name__ == '__main__':
    main()
