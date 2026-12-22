#!/usr/bin/env python3
"""Package a new Android v0 RAM boot image with a 256 MiB GPT/ESP file."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from card_15035_image import gpt, regular, require

DISK_SIZE = 256 << 20
PAGE = 2048


def digest(data):
    return hashlib.sha256(data).hexdigest()


def copy_span(source, target, offset, length):
    source.seek(offset)
    result = hashlib.sha256()
    while length:
        data = source.read(min(4 << 20, length))
        require(data, 'Unexpected end of RAM image')
        target.write(data)
        result.update(data)
        length -= len(data)
    return result.hexdigest()


def check_disk(disk):
    require(regular(disk).stat().st_size == DISK_SIZE, 'Expected exactly 268435456 bytes of RAM GPT')
    with disk.open('rb') as f:
        fd = f.fileno()
        info = gpt(fd, DISK_SIZE)
        entry_lba = struct.unpack('<Q', os.pread(fd, 8, 512 + 72))[0]
        entry = os.pread(fd, 128, 512 * entry_lba)
        require(str(uuid.UUID(bytes_le=entry[:16])) == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b', 'Partition 1 must be an ESP')
        first, last = struct.unpack_from('<QQ', entry, 32)
        require(info['first_usable'] <= first <= last <= info['last_usable'], 'Invalid ESP extent')
        boot = os.pread(fd, 512, 512 * first)
        require(boot[510:] == b'\x55\xaa' and struct.unpack_from('<H', boot, 11)[0] == 512 and boot[17:19] == bytes(2)
                and boot[22:24] == bytes(2) and 0 < struct.unpack_from('<I', boot, 32)[0] <= last - first + 1
                and struct.unpack_from('<I', boot, 36)[0] > 0, 'Expected a FAT32 ESP')
    return info


def pack_span(firmware, source, source_offset, output, expected_disk_sha=None):
    require(not os.path.lexists(output), f'Output already exists: {output}')
    require(0 <= source_offset <= regular(source).stat().st_size - DISK_SIZE, 'RAM GPT extent exceeds source')
    layout = json.loads(regular(firmware / 'layout.json').read_text())
    prefix = regular(firmware / 'firmware-prefix.bin').read_bytes()
    suffix = regular(firmware / 'firmware-suffix.bin').read_bytes()
    require(layout['format'] == 'mocha-winpe-touch-parts-v1' and len(prefix) == layout['disk_offset'] and
            layout['disk_bytes'] == DISK_SIZE and layout['suffix_offset'] == len(prefix) + DISK_SIZE and
            len(suffix) == layout['suffix_bytes'] and digest(prefix) == layout['prefix_sha256'] and
            digest(suffix) == layout['suffix_sha256'], 'Firmware parts differ from layout')
    size = len(prefix) + DISK_SIZE + len(suffix)
    amount, _, rd, _, second, _, _, page, version = struct.unpack_from('<9I', prefix, 8)
    require(prefix[:8] == b'ANDROID!' and (rd, second, page, version) == (0, 0, PAGE, 0) and
            layout['image_bytes'] == size == PAGE + ((amount + PAGE - 1) // PAGE) * PAGE,
            'Invalid Android v0 header or final size')
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix='.mocha-pack-') as tmp:
        tmp.write(prefix)
        with source.open('rb') as inp:
            disk_hash = copy_span(inp, tmp, source_offset, DISK_SIZE)
        if expected_disk_sha is not None:
            require(disk_hash == expected_disk_sha, 'RAM GPT differs from the selected release')
        tmp.write(suffix)
        tmp.flush()
        require(tmp.tell() == size, 'Packed size mismatch')
        tmp.seek(0)
        image_hash = hashlib.file_digest(tmp, 'sha256').hexdigest()
        os.link(tmp.name, output)  # Exclusive and atomic even if two packers run together.
    return dict(image=str(output), image_bytes=size, image_sha256=image_hash,
                disk_offset=len(prefix), disk_sha256=disk_hash)


def pack(firmware, disk, output):
    info = check_disk(disk)
    packed = pack_span(firmware, disk, 0, output)
    return dict(packed, disk_guid=info['disk'], esp_guid=info['p1'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware-dir', type=Path, required=True)
    parser.add_argument('--disk', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(pack(args.firmware_dir, args.disk, args.out), indent=2))
