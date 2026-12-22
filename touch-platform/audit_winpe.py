#!/usr/bin/env python3
"""Read a WinPE WIM and inventory ARM touch dependencies. Extract only INF metadata."""
import argparse
from collections import defaultdict
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

BASE = Path(__file__).resolve().parents[1]
WIMLIB = BASE / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
CHECK = ['drivers/hidi2c.sys', 'drivers/SpbCx.sys', 'drivers/vhf.sys',
         'drivers/Wdf01000.sys', 'drivers/WdfLdr.sys', 'drivers/wmiacpi.sys',
         'wbem/winmgmt.exe', 'wbem/winmgmt.dll', 'wbem/WmiPrvSE.exe']
VENDOR = re.compile(r'(?i)\bnvidia\b|\btegra\w*|NVDA[0-9A-F]{4}|NVD_\w+|\bnv(?:spb|i2c)')


def decode_inf(path):
    data = path.read_bytes()
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return data.decode('utf-16')
    if data[:100].count(b'\0') > 16:
        return data.decode('utf-16le')
    return data.decode('utf-8-sig', errors='replace')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('wim', type=Path)
    parser.add_argument('--index', default='1')
    args = parser.parse_args()
    image = args.wim.resolve(strict=True)
    env = os.environ.copy()
    env['LD_LIBRARY_PATH'] = str(WIMLIB / 'lib/x86_64-linux-gnu') + ':' + env.get('LD_LIBRARY_PATH', '')
    tool = str(WIMLIB / 'bin/wimlib-imagex')
    with image.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    print(f'WIM SHA-256 {digest}, {image.stat().st_size} bytes, index {args.index}')
    info = subprocess.check_output([tool, 'info', image, args.index], env=env, text=True)
    for line in info.splitlines():
        if re.match(r'^\s*(?:Name|Architecture|Build|Product Name|Creation Time)\s*:', line):
            print(line.strip())
    tree = subprocess.check_output([tool, 'dir', image, args.index], env=env, text=True)
    paths = {line.strip().lower() for line in tree.splitlines() if line.startswith('/')}
    for name in CHECK:
        path = '/Windows/System32/' + name
        print(('present' if path.lower() in paths else 'absent ').ljust(9) + path)
    with tempfile.TemporaryDirectory(prefix='mocha-wim-inf-') as scratch:
        temp = Path(scratch)
        subprocess.run([tool, 'extract', image, args.index, '/Windows/INF/*.inf',
                        '/Windows/System32/DriverStore/FileRepository/*/*.inf',
                        '--dest-dir=' + str(temp), '--preserve-dir-structure',
                        '--no-acls', '--no-attributes'], env=env, check=True, stdout=subprocess.DEVNULL)
        files = sorted(temp.rglob('*.inf'))
        if not files:
            raise ValueError('no INF metadata extracted')
        print(f'{len(files)} active and DriverStore INF copies')
        matches = defaultdict(set)
        for path in files:
            for line in decode_inf(path).splitlines():
                if VENDOR.search(line) or re.search(r'(?i)PNP0C50|SpbCx', line):
                    matches[path.name.lower()].add(line.strip())
        for filename in sorted(matches):
            print(filename)
            for line in sorted(matches[filename]):
                print('  ' + line)


if __name__ == '__main__':
    main()
