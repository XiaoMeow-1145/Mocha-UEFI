#!/usr/bin/env python3
"""Add the ARMNT desktop to a private copy of the board-tested WinPE RAM disk."""
import argparse
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'build/winpe-1809-witness-offline.img.gz'
BASE_SHA256 = 'ef01022d4ca8305ebff27208dafd98e641fda9c7a97dfd44d10792a861ef1b28'
WIM_SHA256 = '6d00f7c18c4da218d2b50b29ef506877496cbb25949728c9c79c569252e1f41f'
MIB = 1024 * 1024
FAT_START = MIB
FAT_END = 255 * MIB
FAT_WIM = '::/sources/boot.wim'
SYSTEM32 = '/Windows/System32/'
BOOT_FILES = ('EFI/Boot/bootarm.efi', 'EFI/Microsoft/Boot/BCD', 'Boot/boot.sdi')
WINDOWS_FILES = ('ntoskrnl.exe', 'Boot/winload.efi', 'wpeinit.exe', 'winpeshl.exe',
                 'notepad.exe', 'cmd.exe', 'user32.dll', 'gdi32.dll', 'ci.dll')
ORIGINAL_STARTNET = (b'@echo [WINPE-1809-ARM32-WITNESS] CMD_ENTERED\r\n@ver\r\nwpeinit\r\n'
                     b'@echo [WINPE-1809-ARM32-WITNESS] WPEINIT_RETURNED ERRORLEVEL=%ERRORLEVEL%\r\n')
STAGE_FILES = ('MochaDesktop.exe', 'MochaProbe.exe', 'start-desktop.cmd')


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_armnt(data, subsystem):
    require(data[:2] == b'MZ', 'Missing DOS header')
    off, = struct.unpack_from('<I', data, 0x3c)
    require(data[off:off + 4] == b'PE\0\0', 'Missing PE header')
    machine, = struct.unpack_from('<H', data, off + 4)
    magic, = struct.unpack_from('<H', data, off + 24)
    sub, = struct.unpack_from('<H', data, off + 24 + 68)
    require((machine, magic, sub) == (0x1c4, 0x10b, subsystem),
            f'Unexpected PE machine {machine:#x}, magic {magic:#x}, subsystem {sub}')


def native_package(directory):
    files = {}
    for path in directory.iterdir():
        if path.is_file() and path.suffix.lower() in ('.inf', '.sys', '.cat'):
            require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', path.name),
                    f'Unsupported driver filename: {path.name}')
            require(path.name.lower() not in {name.lower() for name in files}, 'Ambiguous driver filename')
            files[path.name] = path.read_bytes()
    inf = [name for name in files if name.lower().endswith('.inf')]
    sys_files = [name for name in files if name.lower().endswith('.sys')]
    require(len(inf) == 1 and len(sys_files) == 1, 'Expected one Mocha digitizer INF and SYS')
    data = files[inf[0]]
    encoding = 'utf-16' if data[:2].hex() in ('fffe', 'feff') else 'utf-8-sig'
    text = data.decode(encoding).lower()
    require('acpi\\mcha0001' in text and sys_files[0].lower() in text,
            'INF does not identify the Mocha firmware source and packaged driver')
    check_armnt(files[sys_files[0]], 1)
    return inf[0], files


def native_launcher(original, inf):
    lines = original.decode('ascii').splitlines()
    slots = [index for index, line in enumerate(lines) if 'mochatouch.exe' in line.lower()]
    require(len(slots) == 1, 'Expected exactly one touch bridge launch command')
    lines[slots[0]:slots[0]+1] = [
        rf'"%SystemRoot%\System32\drvload.exe" "%SystemRoot%\System32\MochaDigitizer\{inf}" >>"%MOCHA_LOG%" 2>&1',
        'set "MOCHA_DRIVER_RC=%ERRORLEVEL%"',
        '>>"%MOCHA_LOG%" echo NATIVE_DRVLOAD_RETURNED ERRORLEVEL=%MOCHA_DRIVER_RC%',
        r'>"%TEMP%\mocha-touch.log" echo NATIVE_DRVLOAD_RETURNED %MOCHA_DRIVER_RC%',
    ]
    return ('\r\n'.join(lines) + '\r\n').encode('ascii')


def atomic_copy(source, destination):
    with tempfile.NamedTemporaryFile(dir=destination.parent, prefix='.' + destination.name + '-', delete=False) as f:
        staging = Path(f.name)
        try:
            with source.open('rb') as inp:
                shutil.copyfileobj(inp, f, MIB)
            f.flush()
            require(sha(source) == sha(staging), f'Incomplete transfer of {source.name}')
            f.close()
            staging.replace(destination)
        finally:
            staging.unlink(missing_ok=True)


def zero_free_clusters(raw):
    """Normalize only unallocated FAT32 clusters in a private raw disk copy."""
    require(raw.stat().st_size == 256 * MIB, 'Unexpected disk extent')
    with raw.open('r+b') as fp, mmap.mmap(fp.fileno(), 0) as disk:
        require(disk[512:520] == b'EFI PART' and struct.unpack_from('<QQ', disk, 1056) == (2048, 522239),
                'Unexpected partition map')
        boot = disk[FAT_START:FAT_START + 512]
        sector, = struct.unpack_from('<H', boot, 11)
        reserved, = struct.unpack_from('<H', boot, 14)
        sectors, fat_size = struct.unpack_from('<II', boot, 32)
        require(boot[510:512] == b'\x55\xaa' and sector == 512 and boot[13] == 1 and boot[16] == 2 and
                reserved >= 1 and FAT_START + sectors * sector == FAT_END and boot[17:19] == bytes(2) and
                boot[22:24] == bytes(2) and fat_size > 0, 'Unexpected FAT32 geometry')
        fat_start = FAT_START + reserved * sector
        fat_bytes = fat_size * sector
        data_start = fat_start + 2 * fat_bytes
        count = (FAT_END - data_start) // sector
        require(count >= 65525 and (count + 2) * 4 <= fat_bytes, 'Unexpected FAT length')
        fat = disk[fat_start:fat_start + fat_bytes]
        require(fat == disk[fat_start + fat_bytes:data_start], 'FAT copies disagree')
        ranges = []
        for index, (value,) in enumerate(struct.iter_unpack('<I', fat[8:8 + 4 * count])):
            if value & 0x0fffffff:
                continue
            begin = data_start + index * sector
            if ranges and ranges[-1][1] == begin:
                ranges[-1][1] += sector
            else:
                ranges.append([begin, begin + sector])

        def allocated_digest():
            result = hashlib.sha256()
            previous = 0
            for begin, end in ranges:
                result.update(memoryview(disk)[previous:begin])
                previous = end
            result.update(memoryview(disk)[previous:])
            return result.hexdigest()

        unchanged = allocated_digest()
        for begin, end in ranges:
            disk[begin:end] = bytes(end - begin)
        require(allocated_digest() == unchanged, 'Allocated clusters or disk metadata changed')
        return dict(free_bytes=sum(end - begin for begin, end in ranges),
                    preserved_sha256=unchanged)


def compress_disk(work, raw, raw_sha):
    archive = work / 'updated.img.gz'
    with archive.open('xb') as dst, gzip.GzipFile(filename='', fileobj=dst, mode='wb', compresslevel=6, mtime=0) as gz:
        with raw.open('rb') as src:
            shutil.copyfileobj(src, gz, MIB)
    with gzip.open(archive, 'rb') as roundtrip:
        require(hashlib.file_digest(roundtrip, 'sha256').hexdigest() == raw_sha, 'Gzip read-back differs')
    return archive


def build(work, args):
    deps = ROOT / '.deps/windows-tools'
    wim_usr = deps / 'wimlib-noble-1.14.4/sysroot/usr'
    fat_usr = deps / 'sysroot/usr'
    env = dict(os.environ, LC_ALL='C.UTF-8', TZ='UTC', MTOOLSRC=os.devnull,
               LD_LIBRARY_PATH=f'{wim_usr}/lib/x86_64-linux-gnu:{fat_usr}/lib/x86_64-linux-gnu')
    raw = work / 'disk.img'
    wim = work / 'boot.wim'
    fat = str(raw) + '@@' + str(FAT_START)

    def run(*cmd, stdin=None):
        result = subprocess.run(cmd, cwd=work, env=env, input=stdin, capture_output=True)
        if result.returncode:
            detail = result.stderr.decode(errors='replace').strip() or result.stdout.decode(errors='replace').strip()
            raise RuntimeError(f'{cmd[0]} {cmd[1]} exited {result.returncode}\n{detail}')
        return result.stdout

    def fat_read(rel, dest):
        run(fat_usr / 'bin/mcopy', '-i', fat, '-o', '::/' + rel, dest)
        return sha(dest)

    def wim_file(name):
        return run(wim_usr / 'bin/wimlib-imagex', 'extract', wim, '1', SYSTEM32 + name, '--to-stdout')

    def gpt_sectors():
        with raw.open('rb') as fp:
            start = fp.read(FAT_START)
            fp.seek(FAT_END)
            tail = fp.read()
        require(start[510:512] == b'\x55\xaa' and start[512:520] == b'EFI PART' and
                tail[-512:-504] == b'EFI PART', 'Unexpected primary/backup GPT')
        require(struct.unpack_from('<QQ', start, 1024 + 32) == (2048, 522239), 'Unexpected EFI partition bounds')
        return digest(start + tail)

    require(sha(BASE) == BASE_SHA256, 'Original witnessed disk differs')
    with gzip.open(BASE, 'rb') as src, raw.open('xb') as dst:
        shutil.copyfileobj(src, dst, MIB)
    require(raw.stat().st_size == 256 * MIB, 'Unexpected raw disk size')
    gpt_sha = gpt_sectors()
    fat_read('sources/boot.wim', wim)
    require(sha(wim) == WIM_SHA256, 'Unexpected WIM extracted from RAM disk')
    require(wim_file('startnet.cmd') == ORIGINAL_STARTNET, 'Unexpected original startnet.cmd')
    boot_original = {name: fat_read(name, work / 'efi-readback.bin') for name in BOOT_FILES}
    win_original = {name: digest(wim_file(name)) for name in WINDOWS_FILES}
    info = run(wim_usr / 'bin/wimlib-imagex', 'info', wim).decode()
    require('Microsoft Windows PE (arm)' in info and 'Boot Index:     1' in info, 'Wrong OS image or index')
    if args.check_base:
        print(json.dumps(dict(disk=BASE_SHA256, raw_bytes=raw.stat().st_size, gpt=gpt_sha,
                              boot_wim=WIM_SHA256, boot_files=boot_original, windows_files=win_original), indent=2))
        return

    additions = {name: (args.stage / name).read_bytes() for name in STAGE_FILES}
    check_armnt(additions['MochaDesktop.exe'], 2)
    check_armnt(additions['MochaProbe.exe'], 3)
    profile = 'desktop'
    native_files = {}
    native_inf = None
    if args.native_package:
        native_inf, native_files = native_package(args.native_package)
        additions['start-desktop.cmd'] = native_launcher(additions['start-desktop.cmd'], native_inf)
        profile = 'native-vhf'
    launcher = additions['start-desktop.cmd'].lower()
    require(b'wpeinit' in launcher and b'mochadesktop.exe' in launcher, 'Expected launcher runs Windows init and desktop')
    startnet = ['@echo off', 'ver', 'echo Starting Windows PE desktop']
    if args.touch_client:
        profile = 'win32-bridge'
        touch = args.touch_client.read_bytes()
        check_armnt(touch, args.touch_subsystem)
        additions['MochaTouch.exe'] = touch
        require(launcher.index(b'wpeinit') < launcher.index(b'mochatouch.exe') < launcher.index(b'mochadesktop.exe'),
                'Expected the launcher to start touch after initialization and before the desktop')
    startnet.extend(['call "%SystemRoot%\\System32\\start-desktop.cmd"',
                     'echo Desktop launcher returned %ERRORLEVEL%', ''])
    additions['startnet.cmd'] = '\r\n'.join(startnet).encode('ascii')
    commands = []
    for name, data in additions.items():
        source = work / name
        source.write_bytes(data)
        commands.append(f'add "{source}" "{SYSTEM32}{name}"')
    if native_files:
        directory = work / 'MochaDigitizer'
        directory.mkdir()
        for name, data in native_files.items():
            (directory / name).write_bytes(data)
        commands.append(f'add "{directory}" "{SYSTEM32}MochaDigitizer"')
    run(wim_usr / 'bin/wimlib-imagex', 'update', wim, '1', '--threads=2',
        stdin=('\n'.join(commands) + '\n').encode('utf-8'))
    run(wim_usr / 'bin/wimlib-imagex', 'verify', wim)
    for name, data in additions.items():
        require(wim_file(name) == data, f'Updated WIM differs for {name}')
    for name, data in native_files.items():
        require(wim_file('MochaDigitizer/' + name) == data, f'Updated WIM differs for {name}')
    for name, old_sha in win_original.items():
        require(digest(wim_file(name)) == old_sha, f'Original Windows file changed: {name}')
    run(fat_usr / 'bin/mcopy', '-i', fat, '-o', wim, FAT_WIM)
    normalization = zero_free_clusters(raw)
    require(fat_read('sources/boot.wim', work / 'final.wim') == sha(wim), 'FAT WIM round-trip failed')
    require(gpt_sha == gpt_sectors(), 'Disk headers changed')
    for name, old_sha in boot_original.items():
        require(fat_read(name, work / 'efi-readback.bin') == old_sha, f'Boot file changed: {name}')
    raw_sha = sha(raw)
    archive = compress_disk(work, raw, raw_sha)
    manifest = dict(base_gzip=BASE_SHA256, base_wim=WIM_SHA256, wim_sha256=sha(wim), wim_bytes=wim.stat().st_size,
                    gzip_sha256=sha(archive), gzip_bytes=archive.stat().st_size, raw_sha256=raw_sha, raw_bytes=raw.stat().st_size,
                    gpt_sha256=gpt_sha, fat_normalization=normalization, boot_files=boot_original, windows_files=win_original,
                    system32_additions={name: digest(data) for name, data in additions.items()})
    manifest['input_profile'] = profile
    if native_inf:
        manifest['native_driver'] = dict(inf=native_inf, files={name: digest(data) for name, data in native_files.items()})
    report = work / 'media.json'
    report.write_text(json.dumps(manifest, indent=2) + '\n')
    atomic_copy(archive, args.output)
    atomic_copy(report, args.output.with_suffix('.json'))
    print(report.read_text(), end='')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', type=Path, default=ROOT / 'desktop/stage')
    parser.add_argument('--output', type=Path, default=ROOT / 'build/mocha-winpe-desktop/desktop.img.gz')
    parser.add_argument('--check-base', action='store_true')
    input_mode = parser.add_mutually_exclusive_group()
    input_mode.add_argument('--touch-client', type=Path)
    input_mode.add_argument('--native-package', type=Path,
                            help='stage the ARM digitizer INF/SYS and available catalog for standard WinPE drvload')
    parser.add_argument('--touch-subsystem', type=int, choices=(2, 3), default=2)
    args = parser.parse_args()
    if args.native_package and args.output == ROOT / 'build/mocha-winpe-desktop/desktop.img.gz':
        args.output = ROOT / 'build/mocha-winpe-native-desktop/desktop.img.gz'
    args.output = args.output.resolve()
    require(args.output != BASE and args.output.suffix == '.gz', 'Choose a new gzip output')
    args.output.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(prefix='mocha-desktop-media-') as tmp:
        build(Path(tmp), args)


if __name__ == '__main__':
    main()
