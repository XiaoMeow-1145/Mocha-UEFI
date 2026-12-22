#!/usr/bin/env python3
"""Read the selected ARM32 build inputs from Microsoft's Windows 1809 EWDK ISO.

The complete ISO is 13.7 GB. Parse only the directories on the requested paths
and fetch adjacent file extents together. Retain a SHA-256 inventory and the
original ISO paths. Private build cache, subject to the Microsoft kit license.
"""
import argparse
import binascii
import hashlib
import json
import struct
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from urllib.request import Request, build_opener, ProxyHandler

ISO = ('https://download.microsoft.com/download/9/F/9/'
       '9F9F709B-C0E6-4B89-90C2-CDE3059C61CF/'
       'EWDK_rs5_release_svc_prod2_17763_190129-1747.iso')
ISO_LENGTH = 13675290624
SECTOR = 2048
BLOCK = 512 * 1024
KIT = 'Program Files/Windows Kits/10'
CLROOT = 'Program Files/Microsoft Visual Studio/2017/BuildTools/VC/Tools/MSVC'
KIT_VERSION = '10.0.17763.0'
DEFAULT_ROOT = Path(__file__).resolve().parents[1] / '.deps/wdk-rs5'


def u16(d, i):
    return struct.unpack_from('<H', d, i)[0]


def u32(d, i):
    return struct.unpack_from('<I', d, i)[0]


def u64(d, i):
    return struct.unpack_from('<Q', d, i)[0]


def desc(d, ident):
    # ECMA-167 tag checksum and descriptor CRC.
    if (len(d) < 16 or u16(d, 0) != ident or
            sum(d[:4] + d[5:16]) % 256 != d[4] or
            16 + u16(d, 10) > len(d) or
            binascii.crc_hqx(d[16:16 + u16(d, 10)], 0) != u16(d, 8)):
        raise ValueError(f'bad UDF descriptor {ident}')


class Volume:
    def __init__(self, direct):
        self.direct = direct
        self.requests = 0
        self.transferred = 0
        anchor = self.meta(256 * SECTOR, SECTOR)
        desc(anchor, 2)
        length, sector = u32(anchor, 16), u32(anchor, 20)
        if not 0 < length <= BLOCK:
            raise ValueError('unexpected UDF descriptor sequence size')
        self.part = None
        fsd = None
        for i in range(length // SECTOR):
            record = self.meta((sector + i) * SECTOR, SECTOR)
            kind = u16(record, 0)
            if kind == 5:
                desc(record, 5)
                self.part = u32(record, 188)
            if kind == 6:
                desc(record, 6)
                if u32(record, 212) != SECTOR or u32(record, 268) != 1 or record[440] != 1:
                    raise ValueError('unexpected EWDK logical volume layout')
                fsd = u32(record, 252)
            if kind == 8:
                break
        if self.part is None or fsd is None:
            raise ValueError('missing EWDK partition or file-set descriptor')
        fileset = self.meta((self.part + fsd) * SECTOR, SECTOR)
        desc(fileset, 256)
        self.root = u32(fileset, 404)

    def fetch(self, start, length):
        if length <= 0 or length > (16 << 20) or start < 0 or start + length > ISO_LENGTH:
            raise ValueError('invalid ISO byte range')
        end = start + length - 1
        request = Request(ISO, headers={'Range': f'bytes={start}-{end}', 'Accept-Encoding': 'identity'})
        opener = build_opener(ProxyHandler({})) if self.direct else build_opener()
        for attempt in range(3):
            try:
                with opener.open(request, timeout=35) as response:
                    if response.status != 206 or response.headers.get('Content-Range') != f'bytes {start}-{end}/{ISO_LENGTH}':
                        raise ValueError('server did not return the exact requested ISO range')
                    result = response.read(length + 1)
                    if len(result) != length:
                        raise OSError('incomplete ISO range')
                self.requests += 1
                self.transferred += length
                return result
            except OSError:
                if attempt == 2:
                    raise

    @lru_cache(maxsize=128)
    def page(self, num):
        start = num * BLOCK
        return self.fetch(start, min(BLOCK, ISO_LENGTH - start))

    def meta(self, pos, size):
        if size > 8 << 20:
            raise ValueError('unexpected UDF directory size')
        data = bytearray()
        while len(data) < size:
            index, offset = divmod(pos, BLOCK)
            n = min(size - len(data), BLOCK - offset)
            data.extend(self.page(index)[offset:offset+n])
            pos += n
        return bytes(data)

    @lru_cache(maxsize=None)
    def entry(self, icb):
        # This EWDK uses FE (UDF 1.02), direct short/long allocation or inline data.
        start = (self.part + icb) * SECTOR
        record = self.meta(start, SECTOR)
        desc(record, 261)
        form = u16(record, 34) & 7
        kind, size = record[27], u64(record, 56)
        offset = 176 + u32(record, 168)
        allocation = record[offset:offset + u32(record, 172)]
        if form == 3:
            if size > len(allocation):
                raise ValueError('invalid inline entry')
            return kind, size, [(start + offset, size)]
        if form not in (0, 1):
            raise ValueError('unsupported UDF allocation form')
        extents, left = [], size
        for i in range(0, len(allocation), 8 if form == 0 else 16):
            extent_length = u32(allocation, i)
            if extent_length >> 30 or (form == 1 and u16(allocation, i + 8)):
                raise ValueError('unexpected partition or unrecorded extent')
            length = min(left, extent_length)
            if length:
                extents.append(((self.part + u32(allocation, i + 4)) * SECTOR, length))
            left -= length
        if left:
            raise ValueError('incomplete file allocation')
        return kind, size, extents

    @lru_cache(maxsize=None)
    def directory(self, icb):
        kind, size, extents = self.entry(icb)
        if kind != 4:
            raise NotADirectoryError(icb)
        data = b''.join(self.meta(pos, length) for pos, length in extents)
        entries = {}
        index = 0
        while index < size:
            record = data[index:]
            if len(record) < 38:
                raise ValueError('short UDF directory entry')
            start = 38 + u16(record, 36)
            length = (start + record[19] + 3) & ~3
            desc(record[:length], 257)
            if not record[18] & 12:
                encoded = record[start:start + record[19]]
                if not encoded or encoded[0] not in (8, 16):
                    raise ValueError('invalid UDF identifier')
                name = encoded[1:].decode('latin-1' if encoded[0] == 8 else 'utf-16-be')
                if '/' in name or chr(92) in name or name in ('.', '..'):
                    raise ValueError('invalid UDF path')
                entries[name] = u32(record, 24)
            index += length
        return entries

    def locate(self, path):
        entry = self.root
        for part in Path(path).parts:
            dirs = self.directory(entry)
            names = [key for key in dirs if key.lower() == part.lower()]
            if len(names) != 1:
                raise FileNotFoundError(f'{path}: missing {part}, children {list(dirs)[:35]}')
            entry = dirs[names[0]]
        return entry


def select(volume):
    files = []

    def add(iso_dir, dest_dir, accept, recurse=False):
        for name, entry in volume.directory(volume.locate(iso_dir)).items():
            original = f'{iso_dir}/{name}'
            relative = f'{dest_dir}/{name}'
            kind, size, segments = volume.entry(entry)
            if kind == 4 and recurse:
                add(original, relative, accept, True)
            if kind == 5 and accept(name.lower()):
                if len(segments) != 1 or size > 16 << 20:
                    raise ValueError(f'unexpected selected file allocation: {original}')
                files.append((segments[0][0], size, relative, original))

    for relative in (f'Include/{KIT_VERSION}/km', f'Include/{KIT_VERSION}/shared', 'Include/wdf/kmdf/1.27'):
        add(f'{KIT}/{relative}', relative, lambda n: n.endswith(('.h', '.inl')), recurse=True)
    kernel_libs = {'ntoskrnl.lib', 'vhfkm.lib', 'hal.lib', 'wmilib.lib', 'bufferoverflowfastfailk.lib',
                   'libcntpr.lib', 'cfg_support_v1.lib'}
    rel = f'Lib/{KIT_VERSION}/km/arm'
    add(f'{KIT}/{rel}', rel, kernel_libs.__contains__)
    rel = 'Lib/wdf/kmdf/arm/1.27'
    add(f'{KIT}/{rel}', rel, lambda n: n.endswith('.lib'))
    versions = volume.directory(volume.locate(CLROOT))
    version = max(v for v in versions if v.startswith('14.'))
    add(f'{CLROOT}/{version}/include', f'VC/{version}/include', lambda n: n.endswith(('.h', '.inl')), recurse=False)
    # Matching x64-host ARM C compiler and linker, including English messages
    # and shared host DLLs. These support an ordinary ARM driver link with
    # Microsoft's actual load-config and stack-cookie implementations.
    arm_tools = {'cl.exe', 'c1.dll', 'c2.dll', 'clui.dll', 'link.exe', 'linkui.dll',
                 'msvcp140.dll', 'msvcp140_1.dll', 'msvcp140_2.dll', 'vcruntime140.dll',
                 'dpcmi.dll', 'vcmeta.dll', 'pgodb140.dll', 'vctip.exe'}
    shared_tools = {'msobj140.dll', 'mspdb140.dll', 'mspdbcore.dll', 'msvcdis140.dll'}
    arm_path = f'{CLROOT}/{version}/bin/Hostx64/arm'
    arm_dest = f'VC/{version}/bin/Hostx64/arm'
    add(arm_path, arm_dest, arm_tools.__contains__, recurse=True)
    add(f'{CLROOT}/{version}/bin/Hostx64/x64', f'VC/{version}/bin/Hostx64/x64',
        shared_tools.__contains__)
    return files


def stage(volume, files, root):
    if sum(size for _, size, _, _ in files) > 160 << 20:
        raise ValueError('unexpected selection size')
    groups = []
    for entry in sorted(files):
        pos, size = entry[:2]
        if not groups or pos - groups[-1][1] > 65536 or pos + size - groups[-1][0] > 8 << 20:
            groups.append([pos, pos + size, [entry]])
        else:
            groups[-1][1] = max(groups[-1][1], pos + size)
            groups[-1][2].append(entry)
    manifest = {}

    def save_group(group):
        start, end, items = group
        data = volume.fetch(start, end - start)
        output = []
        for pos, size, relative, original in items:
            payload = data[pos - start:pos - start + size]
            if len(payload) != size:
                raise ValueError('incomplete staged file')
            digest = hashlib.sha256(payload).hexdigest()
            dest = root / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                if hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
                    raise FileExistsError(f'{dest} has different contents')
            else:
                with dest.open('xb') as f:
                    f.write(payload)
            output.append((relative, {'sha256': digest, 'bytes': size, 'iso_path': original, 'offset': pos}))
        return output

    for result in ThreadPoolExecutor(max_workers=4).map(save_group, groups):
        manifest.update(result)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=DEFAULT_ROOT)
    parser.add_argument('--direct', action='store_true', help='connect directly to the Microsoft HTTPS origin')
    parser.add_argument('--ls', metavar='ISO_PATH', help='list a directory and exit, e.g. --ls .')
    args = parser.parse_args()
    volume = Volume(args.direct)
    if args.ls:
        print(*sorted(volume.directory(volume.locate(args.ls))), sep=chr(10))
        return
    root = args.root.resolve()
    files = select(volume)
    result = stage(volume, files, root)
    required = {'ntddk.h', 'vhf.h', 'wdf.h', 'ntoskrnl.lib', 'vhfkm.lib', 'wdfdriverentry.lib', 'wdfldr.lib'}
    missing = required - {Path(p).name.lower() for p in result}
    if missing:
        raise RuntimeError(f'WDK distribution lacks {sorted(missing)}')
    info = {'url': ISO, 'iso_bytes': ISO_LENGTH, 'files': result}
    (root / 'manifest.json').write_text(json.dumps(info, indent=2, sort_keys=True) + chr(10))
    print(f'{len(result)} files, {sum(f["bytes"] for f in result.values()):,} bytes staged at {root}')
    print(f'{volume.requests} range reads, {volume.transferred:,} bytes transferred')


if __name__ == '__main__':
    main()
