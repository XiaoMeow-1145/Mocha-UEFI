#!/usr/bin/python3
"""Show an ARM32 UEFI system disk in a local TigerVNC window."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from PIL import Image, ImageChops

PROJECT = Path(__file__).resolve().parent
QEMU_USR = PROJECT / '.deps/qemu/sysroot/usr'
AAVMF = PROJECT / '.deps/qemu-efi-arm/sysroot/usr/share/AAVMF'
FORMATS = {'.raw': 'raw', '.img': 'raw', '.bin': 'raw', '.qcow2': 'qcow2', '.vhd': 'vpc', '.vhdx': 'vhdx'}


def sha256(path):
    with path.open('rb') as src:
        return hashlib.file_digest(src, 'sha256').hexdigest()


def qpath(path):
    # QEMU keyval escapes a comma with a second comma.
    return str(path).replace(',', ',,')


def read_output(argv):
    return subprocess.check_output(argv, text=True, env={**os.environ, 'LC_ALL': 'C'}, timeout=8)


class Monitor:
    def __init__(self, connection, on_event=None):
        self.connection = connection
        self.on_event = on_event
        self.stream = connection.makefile('rwb')
        if 'QMP' not in json.loads(self.stream.readline()):
            raise RuntimeError('Missing QMP greeting')
        self.call('qmp_capabilities')

    def call(self, cmd, *, deadline=None, **args):
        previous_timeout = self.connection.gettimeout()
        try:
            if deadline is not None:
                self._set_deadline(cmd, deadline)
            self.stream.write(json.dumps({'execute': cmd, 'arguments': args}).encode() + b'\n')
            self.stream.flush()
            while True:
                if deadline is not None:
                    self._set_deadline(cmd, deadline)
                line = self.stream.readline()
                if not line:
                    raise EOFError(f'QEMU closed QMP during {cmd}')
                ans = json.loads(line)
                if 'event' in ans:
                    if self.on_event:
                        self.on_event(ans)
                    continue
                if 'error' in ans:
                    raise RuntimeError(f'{cmd}: {ans["error"]}')
                if 'return' in ans:
                    return ans['return']
        finally:
            if deadline is not None:
                self.connection.settimeout(previous_timeout)

    def _set_deadline(self, cmd, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f'QMP deadline expired during {cmd}')
        self.connection.settimeout(remaining)


def window(viewer, title):
    for line in read_output(['wmctrl', '-lp']).splitlines():
        parts = line.split(None, 4)
        if len(parts) != 5 or title not in parts[4]:
            continue
        if parts[2] not in (str(viewer.pid), '0', '-1'):
            continue
        xid = parts[0]
        info = read_output(['xwininfo', '-id', xid])
        if 'Map State: IsViewable' not in info:
            continue
        geometry = {key.lower(): int(re.search(r'(?m)^\s*'+key+r':\s*(\d+)',info)[1])
                    for key in ('Width', 'Height', 'Depth')}
        return {'id': xid, 'title': parts[4], 'pid': int(parts[2]), 'map_state': 'IsViewable', **geometry}
    return None


def stop(proc):
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def host_image(xid, scratch, output):
    raw = scratch/'viewer.xwd'
    subprocess.run(['xwd', '-silent', '-nobdrs', '-id', xid, '-out', raw], check=True, timeout=10)
    subprocess.run(['convert', 'xwd:'+str(raw), 'png:'+str(output)], check=True, timeout=10)


def visible_proof(mon, local, scratch, out):
    # Read just the candidate VM's own X11 window on the same X server as XFCE.
    frame_path = scratch/'ramfb.ppm'
    mon.call('screendump', filename=str(frame_path))
    with Image.open(frame_path) as raw:
        frame = raw.convert('RGB')
    frame.save(out/'qemu-frame.png')
    host_image(local['id'], scratch, out/'viewer-window.png')
    with Image.open(out/'viewer-window.png') as xwindow:
        host = xwindow.convert('RGB')
    comparison = {'qemu_pixels': list(frame.size), 'host_pixels': list(host.size)}
    if frame.size == host.size:
        diff = ImageChops.difference(frame, host)
        mask = diff.point(lambda value: 255 if value else 0).convert('L')
        matches = mask.histogram()[0]
        comparison.update(identical_pixels=matches, total_pixels=frame.width*frame.height,
                          differing_box=diff.getbbox())
    return comparison


def command_line():
    p = argparse.ArgumentParser(description=__doc__)
    purpose = p.add_mutually_exclusive_group(required=True)
    purpose.add_argument('--disk', type=Path, help='deployed full Windows ARM32 UEFI system disk')
    purpose.add_argument('--firmware-display-test', action='store_true', help='show the ARM32 UEFI firmware with no OS disk')
    p.add_argument('--format', choices=sorted(set(FORMATS.values())), help='disk format, normally inferred from the extension')
    p.add_argument('--sha256', help='verify a supplied full-system disk digest before opening it')
    p.add_argument('--storage', choices=('ahci','nvme','virtio'), default='ahci')
    p.add_argument('--qemu', type=Path, default=QEMU_USR/'bin/qemu-system-arm')
    p.add_argument('--code', type=Path, default=AAVMF/'AAVMF32_CODE.fd')
    p.add_argument('--vars', type=Path, default=AAVMF/'AAVMF32_VARS.fd')
    p.add_argument('--cpu', default='cortex-a15')
    p.add_argument('--ram', type=int, help='RAM in MiB, default 2048 for Windows and 256 for the display test')
    p.add_argument('--seconds', type=float, help='maximum viewing time, normally until the Windows viewer closes')
    p.add_argument('--out', type=Path, help='new evidence directory, otherwise under build/')
    a = p.parse_args()
    if a.disk:
        a.disk = a.disk.resolve(strict=True)
        if not a.disk.is_file():
            p.error('Supply a regular system disk image')
        a.format = a.format or FORMATS.get(a.disk.suffix.lower())
        if not a.format:
            p.error('Supply the deployed system disk. Use --format for an image with a nonstandard extension.')
        if a.sha256 and sha256(a.disk) != a.sha256.lower():
            p.error('System disk SHA-256 differs from the supplied digest')
    if a.seconds is not None and a.seconds <= 0 or a.ram is not None and a.ram <= 0:
        p.error('--seconds and --ram must be positive')
    return a


def main():
    a = command_line()
    if not os.environ.get('DISPLAY'):
        raise RuntimeError('Set DISPLAY to the local X11 or XWayland session')
    read_output(['xdpyinfo'])
    qemu = a.qemu.resolve(strict=True)
    code = a.code.resolve(strict=True)
    variables = a.vars.resolve(strict=True)
    if a.out:
        out = a.out.resolve()
        out.mkdir(parents=True, exist_ok=False)
    else:
        out = Path(tempfile.mkdtemp(prefix='qemu-full-window.', dir=PROJECT/'build'))
    print(f'Evidence directory {out}', flush=True)
    label = 'ARM32 UEFI display test' if a.firmware_display_test else 'ARM32 system disk'
    title = f'{label} [{os.getpid()}]'
    env = {**os.environ, 'LD_LIBRARY_PATH': f'{QEMU_USR}/lib/x86_64-linux-gnu:{QEMU_USR}/lib'}
    executable = shutil.which('xtigervncviewer') or shutil.which('vncviewer')
    if not executable:
        raise RuntimeError('TigerVNC viewer is missing')
    with tempfile.TemporaryDirectory(prefix='arm32-view-') as temp:
        scratch = Path(temp)
        qmp = scratch/'qmp.sock'
        vnc = scratch/'vnc.sock'
        var_copy = scratch/'vars.fd'
        shutil.copyfile(variables, var_copy)
        ram = a.ram or (256 if a.firmware_display_test else 2048)
        args = [qemu, '-L', QEMU_USR/'share/qemu', '-name', title, '-accel', 'tcg',
                '-machine','virt,gic-version=2,highmem=off', '-cpu',a.cpu, '-smp','1', '-m',str(ram),
                '-nodefaults','-nic','none','-display','none','-vnc','unix:'+str(vnc),
                '-qmp',f'unix:{qmp},server=on,wait=off','-monitor','none','-S',
                '-serial',f'file:{out}/serial.log','-device','ramfb',
                '-drive',f'if=pflash,unit=0,format=raw,readonly=on,file={qpath(code)}',
                '-drive',f'if=pflash,unit=1,format=raw,file={qpath(var_copy)}',
                '-device','usb-ehci,id=ehci', '-device','usb-kbd,bus=ehci.0,usb_version=2',
                '-device','usb-tablet,bus=ehci.0,usb_version=2']
        if a.disk:
            args += ['-drive',f'if=none,id=os,format={a.format},snapshot=on,file={qpath(a.disk)}']
            if a.storage == 'ahci':
                args += ['-device','ich9-ahci,id=sata','-device','ide-hd,drive=os,bus=sata.0,bootindex=1']
            elif a.storage == 'nvme':
                args += ['-device','nvme,serial=arm32-system,drive=os,bootindex=1']
            else:
                args += ['-device','virtio-blk-pci,drive=os,bootindex=1']
        command = [str(v) for v in args]
        (out/'qemu-argv.json').write_text(json.dumps(command, ensure_ascii=False, indent=2)+'\n')
        state = {'mode':label, 'display':os.environ['DISPLAY'], 'disk':str(a.disk) if a.disk else None,
                 'disk_sha256_checked':a.sha256, 'qemu_sha256':sha256(qemu), 'firmware_sha256':sha256(code),
                 'storage': a.storage if a.disk else None, 'display_device':'ramfb'}
        def record():
            (out/'window.json').write_text(json.dumps(state, ensure_ascii=False, indent=2)+'\n')
        viewer = vm = None
        stopping = False
        def cancel(signum, frame):
            nonlocal stopping
            stopping = True
        signal.signal(signal.SIGTERM, cancel)
        signal.signal(signal.SIGINT, cancel)
        with (out/'qemu.log').open('wb') as qlog, (out/'viewer.log').open('wb') as vlog:
            try:
                vm = subprocess.Popen(command, env={**env,'TMPDIR':temp}, stdout=qlog, stderr=subprocess.STDOUT)
                end = time.monotonic()+15
                while not (qmp.is_socket() and vnc.is_socket()):
                    if stopping or vm.poll() is not None or time.monotonic() > end:
                        raise RuntimeError('QEMU did not open its local sockets: '+(out/'qemu.log').read_text(errors='replace'))
                    time.sleep(.1)
                settings = [executable,'-Shared=1','-ViewOnly='+str(int(a.firmware_display_test)),
                    '-SendClipboard=0','-AcceptClipboard=0','-SendPrimary=0','-SetPrimary=0',
                    '-RemoteResize=0','-AutoSelect=0','-FullColor=1','-PreferredEncoding=Raw','-AlertOnFatalError=0',str(vnc)]
                viewer = subprocess.Popen(settings, stdout=vlog, stderr=subprocess.STDOUT)
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
                    connection.settimeout(15)
                    connection.connect(str(qmp))
                    mon = Monitor(connection)
                    until = time.monotonic()+15
                    while True:
                        if stopping or viewer.poll() is not None or time.monotonic() > until:
                            raise RuntimeError('Local viewer failed to map: '+(out/'viewer.log').read_text(errors='replace')[-1400:])
                        local = window(viewer,title)
                        info = mon.call('query-vnc')
                        if local and info['clients']:
                            break
                        time.sleep(.15)
                    state.update(window=local, vnc_transport=info['family'], vnc_clients=len(info['clients']))
                    if a.disk:
                        blocks = mon.call('query-block')
                        state['system_disk'] = next(dev['inserted']['image'] for dev in blocks if dev['device']=='os')
                    record()
                    print(f'{local["title"]} visible on {state["display"]} (XID {local["id"]})', flush=True)
                    mon.call('cont')
                    start = time.monotonic()
                    duration = a.seconds if a.seconds is not None else (24 if a.firmware_display_test else None)
                    captured = False
                    while not stopping and viewer.poll() is None and vm.poll() is None:
                        elapsed = time.monotonic()-start
                        request = out/'capture.request'
                        if request.is_file():
                            request.unlink()
                            local = window(viewer,title)
                            if local:
                                state.update(window=local, capture_seconds=round(elapsed,3),
                                             capture=visible_proof(mon,local,scratch,out))
                                record()
                                captured = True
                        if duration is not None and elapsed >= duration:
                            break
                        time.sleep(.25)
                    local = window(viewer,title) if viewer.poll() is None else None
                    if local and vm.poll() is None and not captured:
                        mon.call('stop')
                        state.update(window=local, capture_seconds=round(time.monotonic()-start,3),
                                     capture=visible_proof(mon,local,scratch,out))
                        record()
                    if vm.poll() is None:
                        mon.call('quit')
            finally:
                stop(viewer)
                stop(vm)
                record()
    print(json.dumps(state,ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()
