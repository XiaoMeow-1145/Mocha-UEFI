"""Prepare and check a regular-file image for the 62,534,975,488-byte card."""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
import uuid
import zlib

from deploy_bcd import check_store
from deploy_media import MIB, run

SIZE = 62_534_975_488
BASE_SIZE = 16 << 30
SECTOR = 512
CHUNK = 4 * MIB
EDGE = MIB
ZERO = bytes(CHUNK)
ESP = MIB
ESP_SIZE = 200 * MIB
WINDOWS = 329 * MIB
WINDOWS_SIZE = SIZE - EDGE - WINDOWS
COMPONENTS = {'bootmgfw': '/Windows/Boot/EFI/bootmgfw.efi',
              'winload': '/Windows/System32/winload.efi', 'kernel': '/Windows/System32/ntoskrnl.exe',
              'hal': '/Windows/System32/hal.dll', 'winlogon': '/Windows/System32/winlogon.exe',
              'explorer': '/Windows/explorer.exe'}
EFI = ('EFI/Boot/BOOTARM.EFI', 'EFI/Microsoft/Boot/bootmgfw.efi', 'EFI/Microsoft/Boot/BCD')
TYPES = ('c12a7328-f81f-11d2-ba4b-00a0c93ec93b', 'e3c9e316-0b5c-4db8-817d-f92df00215ae',
         'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_at(fd, count, offset):
    data = os.pread(fd, count, offset)
    require(len(data) == count, f'Short read at {offset}: {len(data)} of {count}')
    return data


def write_at(fd, data, offset):
    view = memoryview(data)
    while view:
        n = os.pwrite(fd, view, offset)
        require(n > 0, f'Short write at {offset}')
        offset += n
        view = view[n:]


def chunks(start, length):
    end = start + length
    while start < end:
        n = min(CHUNK, end - start)
        yield start, n
        start += n


def sparse_copy(src, dst, start, length, dest_start):
    """Copy a slice into fresh regular-file space, preserving source holes."""
    end = start + length
    pos = start
    while pos < end:
        try:
            pos = os.lseek(src, pos, os.SEEK_DATA)
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                break
            if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
                raise
            stop = end
        else:
            if pos >= end:
                break
            stop = min(end, os.lseek(src, pos, os.SEEK_HOLE))
        require(stop > pos, 'Invalid input file extent')
        for off, n in chunks(pos, stop - pos):
            data = read_at(src, n, off)
            if data != ZERO[:n]:
                write_at(dst, data, dest_start + off - start)
        pos = stop


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(fd, size):
    h = hashlib.sha256()
    for off, n in chunks(0, size):
        h.update(read_at(fd, n, off))
    return h.hexdigest()


def regular(path):
    require(stat.S_ISREG(path.lstat().st_mode), f'Expected a plain regular file: {path}')
    return path


def allocated_ranges(volume, cluster):
    # NTFS $Bitmap, bit 0 first. Include every allocated cluster even when its
    # source bytes are zero. Rounding out also clears adjacent free clusters.
    bitmap = run('ntfscat', '-f', volume, '/$Bitmap').stdout
    clusters = WINDOWS_SIZE // cluster
    require(len(bitmap) * 8 >= clusters - 1, 'NTFS allocation bitmap is too short')
    ranges = [(0, WINDOWS), (BASE_SIZE - 2 * EDGE, BASE_SIZE + EDGE),
              (SIZE - EDGE - cluster, SIZE)]
    first = None
    for i in range(clusters + 1):
        used = i < clusters and (i >= len(bitmap) * 8 or bitmap[i // 8] & (1 << (i % 8)))
        if used and first is None:
            first = i
        elif not used and first is not None:
            ranges.append((WINDOWS + first * cluster, WINDOWS + i * cluster))
            first = None
    merged = []
    for a, b in sorted(ranges):
        a = a // EDGE * EDGE
        b = min(SIZE, (b + EDGE - 1) // EDGE * EDGE)
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return merged, digest(bitmap)


def range_digest(fd, ranges, progress=None):
    h = hashlib.sha256()
    done = 0
    for start, end in ranges:
        h.update(struct.pack('<QQ', start, end))
        for off, n in chunks(start, end - start):
            h.update(read_at(fd, n, off))
            done += n
            if progress:
                progress(done, off + n)
    return h.hexdigest()


def table(path):
    checked = run('sgdisk', '-v', regular(path))
    report = (checked.stdout + checked.stderr).decode(errors='replace')
    require('No problems found.' in report, f'GPT verification: {report}')
    info = json.loads(run('sfdisk', '--json', path).stdout)['partitiontable']
    require(info['label'] == 'gpt' and info['sectorsize'] == SECTOR, 'Expected 512-byte GPT')
    return info


def gpt(fd, size):
    """Check the unmodified headers/arrays from the fd, without GPT repair heuristics."""
    last = size // SECTOR - 1
    copies = []
    for here, other in ((1, last), (last, 1)):
        h = read_at(fd, SECTOR, here * SECTOR)
        sig, rev, length, crc = struct.unpack_from('<8sIII', h)
        require(sig == b'EFI PART' and rev == 0x10000 and 92 <= length <= SECTOR, f'Invalid GPT at LBA {here}')
        require(zlib.crc32(h[:16] + bytes(4) + h[20:length]) == crc, f'GPT header CRC at LBA {here}')
        cur, alt, first, end, disk, lba, count, entry, checksum = struct.unpack_from('<4Q16sQ3I', h, 24)
        require((cur, alt) == (here, other) and 1 < first <= end < last, 'GPT alternate or usable LBA mismatch')
        require(entry == 128 and 0 < count <= 4096, 'Unexpected GPT entry dimensions')
        n = count * entry
        if here == 1:
            require(2 <= lba and lba * SECTOR + n <= min(EDGE, first * SECTOR), 'Primary array position')
        else:
            require(end < lba and lba * SECTOR >= size - EDGE and lba * SECTOR + n <= last * SECTOR,
                    'Backup array position')
        entries = read_at(fd, n, lba * SECTOR)
        require(zlib.crc32(entries) == checksum, 'GPT entry array CRC mismatch')
        copies.append((disk, first, end, entries))
    require(copies[0] == copies[1], 'Primary and backup GPT disagree')
    disk, first, end, entries = copies[0]
    require(any(entries[:16]), 'GPT entry 1 is empty')
    mbr = read_at(fd, SECTOR, 0)
    require(mbr[510:512] == b'\x55\xaa' and mbr[450] == 0xee, 'Missing protective MBR')
    return {'disk': str(uuid.UUID(bytes_le=disk)), 'p1': str(uuid.UUID(bytes_le=entries[16:32])),
            'last_lba': last, 'first_usable': first, 'last_usable': end, 'entries_sha256': digest(entries)}


def boot_sector(fd, start, capacity):
    bpb = read_at(fd, SECTOR, start)
    bps = struct.unpack_from('<H', bpb, 11)[0]
    spc = bpb[13]
    sectors = struct.unpack_from('<Q', bpb, 40)[0]
    hidden = struct.unpack_from('<I', bpb, 28)[0]
    require(bpb[3:11] == b'NTFS    ' and bpb[510:512] == b'\x55\xaa' and bps == SECTOR
            and spc in (1, 2, 4, 8, 16, 32, 64, 128) and hidden == WINDOWS // SECTOR, 'Invalid Windows NTFS BPB')
    require(0 < capacity // SECTOR - sectors <= spc, 'NTFS does not span the Windows partition')
    require(read_at(fd, SECTOR, start + capacity - SECTOR) == bpb, 'NTFS partition-end backup boot sector mismatch')
    return {'volume_serial': f'{struct.unpack_from("<Q", bpb, 72)[0]:016x}', 'sectors': sectors,
            'cluster_bytes': bps * spc, 'bpb_sha256': digest(bpb)}


def firmware(volume, offset, ids):
    result = {}
    with tempfile.TemporaryDirectory(prefix='15035-efi-') as tmp:
        for name in EFI:
            out = Path(tmp) / Path(name).name
            run('mcopy', '-i', f'{volume}@@{offset}', '::/' + name, out)
            result[name] = digest(out.read_bytes())
            if name == EFI[-1]:
                result['bcd'] = check_store(out, {k: uuid.UUID(v) for k, v in ids.items()})
    return result


def run_hash(fd, runs, size):
    h = hashlib.sha256()
    for off, n in runs:
        require(0 <= off < SIZE and 0 < n <= SIZE - off, 'Named extent outside target')
        h.update(read_at(fd, n, off))
    require(sum(n for _, n in runs) == size, 'Named extents cover wrong size')
    return h.hexdigest()


def windows_files(volume, manifest, cluster):
    result = {}
    for key, path in COMPONENTS.items():
        content = run('ntfscat', '-f', volume, path).stdout  # read-only access to resized NTFS
        sha = digest(content)
        require(sha == manifest['installed']['components'][key]['sha256'], f'Original {path} digest mismatch')
        listing = run('ntfscluster', '-f', '-F', path, volume).stdout.decode()
        # These verified PE files have one plain unnamed, non-resident DATA stream.
        sections = re.split(r'(?m)^[ \t]*(?=0x[0-9a-fA-F]+ - )', listing)
        streams = [s for s in sections if s.startswith('0x80 - ')]
        require(len(streams) == 1 and streams[0].startswith('0x80 - non-resident'),
                f'Unexpected NTFS streams for {path}: {listing}')
        runs, consumed = [], 0
        for vcn, lcn, count in re.findall(r'(?m)^\s*(\d+)\s+(-?\d+)\s+(\d+)\s*$', streams[0]):
            pos = int(vcn) * cluster
            require(pos == consumed and int(lcn) >= 0 and int(count) > 0, f'Non-contiguous logical runs for {path}')
            n = min(int(count) * cluster, len(content) - pos)
            off = int(lcn) * cluster
            require(n > 0 and off + n <= WINDOWS_SIZE, f'Invalid NTFS run for {path}')
            runs.append([WINDOWS + off, n])
            consumed += n
        require(consumed == len(content), f'Incomplete NTFS file runs for {path}')
        result[path] = {'bytes': consumed, 'sha256': sha, 'runs': runs}
    return result


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json(path, data):
    with path.open('x') as f:
        json.dump(data, f, indent=2)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    sync_dir(path.parent)


def prepare(base, manifest_path, work):
    base, manifest_path = regular(base), regular(manifest_path)
    manifest = json.loads(manifest_path.read_bytes())
    require(manifest['virtual_bytes'] == base.stat().st_size == BASE_SIZE
            and manifest['selected']['version'] == '10.0.15035.0' and manifest['selected']['arch'] == '5'
            and manifest['installed']['product']['CurrentBuildNumber'] == '15035', 'Expected the verified 16 GiB ARM32 15035 image')
    info = table(base)
    parts = [{k: v for k, v in p.items() if k != 'node'} for p in info['partitions']]
    require(parts == manifest['partitions'] and len(parts) == 3, 'Manifest and base partitions differ')
    require([(p['start'], p['size']) for p in parts] == [(2048, 409600), (411648, 262144),
            (WINDOWS // SECTOR, (BASE_SIZE - EDGE - WINDOWS) // SECTOR)]
            and tuple(p['type'].lower() for p in parts) == TYPES, 'Unexpected base geometry')
    ids = dict(disk=info['id'].lower(), esp=parts[0]['uuid'].lower(), windows=parts[2]['uuid'].lower())
    efi = firmware(base, ESP, ids)
    require(efi['bcd'] == manifest['bcd'] and efi[EFI[0]] == efi[EFI[1]] == manifest['installed']['components']['bootmgfw']['sha256'],
            'Original ESP differs from verified manifest')
    work.mkdir(mode=0o700)
    image = work / 'card.raw'
    old_size = parts[2]['size'] * SECTOR
    print('Copying the installed NTFS to a fresh sparse regular file', flush=True)
    with base.open('rb') as source, image.open('x+b') as target:
        gpt(source.fileno(), BASE_SIZE)
        original_ntfs = boot_sector(source.fileno(), WINDOWS, old_size)
        target.truncate(WINDOWS_SIZE)
        sparse_copy(source.fileno(), target.fileno(), WINDOWS, old_size, 0)
    print('Checking and expanding the NTFS filesystem with ntfsresize', flush=True)
    for opts in (['--no-action'], []):
        print(run('ntfsresize', '--no-progress-bar', *opts, image, input=b'y\n').stdout.decode(), flush=True)
    finish_expanded(base, manifest_path, work, parts, ids, efi, original_ntfs)


def finish_expanded(base, manifest_path, work, parts, ids, efi, original_ntfs):
    image = regular(work / 'card.raw')
    manifest = json.loads(regular(manifest_path).read_bytes())
    require(image.stat().st_size == WINDOWS_SIZE, 'Expected an expanded standalone Windows volume')
    run('ntfsresize', '--force', '--check', '--no-progress-bar', image)
    run('ntfsfix', '--clear-dirty', image)
    run('ntfsresize', '--check', '--no-progress-bar', image)
    with image.open('rb') as volume:
        ntfs = boot_sector(volume.fileno(), 0, WINDOWS_SIZE)
    require(ntfs['volume_serial'] == original_ntfs['volume_serial'], 'Windows volume serial changed')
    files = windows_files(image, manifest, ntfs['cluster_bytes'])
    ranges, bitmap_sha = allocated_ranges(image, ntfs['cluster_bytes'])
    # Same in-place range insertion used by deploy_rt. Requires ext4/XFS for --work.
    run('fallocate', '--insert-range', '-o', 0, '-l', WINDOWS, image)
    with base.open('rb') as source, image.open('r+b') as target:
        target.truncate(SIZE)
        sparse_copy(source.fileno(), target.fileno(), EDGE, WINDOWS - EDGE, EDGE)
    parts[2]['size'] = WINDOWS_SIZE // SECTOR
    spec = f'label: gpt\nlabel-id: {ids["disk"]}\nfirst-lba: 34\n'
    for p in parts:
        require(re.fullmatch(r'[A-Za-z ]+', p['name']), 'Unexpected GPT partition name')
        spec += 'start={start}, size={size}, type={type}, uuid={uuid}, name="{name}"\n'.format(**p)
    run('sfdisk', '--quiet', '--no-reread', '--no-tell-kernel', '--wipe', 'never', '--wipe-partitions', 'never',
        image, input=spec.encode())
    info = table(image)
    require([{k: v for k, v in p.items() if k != 'node'} for p in info['partitions']] == parts, 'New GPT differs from plan')
    with image.open('rb') as f:
        os.fsync(f.fileno())
        hdr = gpt(f.fileno(), SIZE)
        require(hdr['disk'] == ids['disk'] and hdr['p1'] == ids['esp'], 'New GPT identifiers changed')
        for path, item in files.items():
            require(run_hash(f.fileno(), item['runs'], item['bytes']) == item['sha256'], f'NTFS named range mismatch: {path}')
        require(boot_sector(f.fileno(), WINDOWS, WINDOWS_SIZE) == ntfs, 'Shifted NTFS BPB mismatch')
        require(firmware(image, ESP, ids) == efi, 'Shifted ESP contents differ from source')
        print(f'Hashing all {SIZE:,} logical bytes of the prepared image', flush=True)
        sha = file_digest(f.fileno(), SIZE)
        covered = range_digest(f.fileno(), ranges)
    plan = {'size': SIZE, 'sha256': sha, 'ranges': ranges, 'covered_sha256': covered, 'bitmap_sha256': bitmap_sha, 'partitions': parts, 'ids': ids, 'gpt': hdr, 'efi': efi, 'ntfs': ntfs,
            'original_ntfs': original_ntfs, 'windows_files': files, 'base': str(base.resolve()),
            'manifest_sha256': digest(manifest_path.read_bytes())}
    write_json(work / 'plan.json', plan)
    print(f'Prepared {image}: SHA256 {sha}', flush=True)


def verify_named(fd, plan, tmp):
    hdr = gpt(fd, SIZE)
    require(hdr == plan['gpt'], 'Destination GPT differs from plan')
    vol = boot_sector(fd, WINDOWS, WINDOWS_SIZE)
    require(vol == plan['ntfs'], 'Destination NTFS BPB/serial differs')
    with tempfile.TemporaryDirectory(dir=tmp, prefix='15035-readback-') as scratch:
        esp = Path(scratch) / 'actual-esp.fat'
        with esp.open('xb') as out:
            for off, n in chunks(ESP, ESP_SIZE):
                out.write(read_at(fd, n, off))
        actual = firmware(esp, 0, plan['ids'])
    require(actual == plan['efi'], 'Destination EFI files or GPT-bound BCD differ from original')
    files = {}
    for path, item in plan['windows_files'].items():
        files[path] = run_hash(fd, item['runs'], item['bytes'])
        require(files[path] == item['sha256'], f'Destination {path} SHA-256 mismatch')
    return {'gpt': hdr, 'ntfs': vol, 'efi': actual, 'windows_sha256': files}
