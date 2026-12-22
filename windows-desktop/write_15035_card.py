#!/usr/bin/python3
"""Prepare, rehearse, or write build 15035 to the one identified Genesys USB card."""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import time

from card_15035_image import (BASE_SIZE, CHUNK, EDGE, SECTOR, SIZE, WINDOWS, ZERO, chunks, digest,
                              gpt, prepare, range_digest, read_at, regular, require, run, sync_dir,
                              verify_named, write_at, write_json)

OLD_DISK = '5cf7ff1f-82cd-4c94-a53b-c30d8f9cf093'
OLD_P1 = '11956642-2bc5-4e59-a30c-86a8f972d0e4'
USB_PORT = Path('/sys/bus/usb/devices/2-1.1')
BLKGETSIZE64, BLKSSZGET, BLKGETDISKSEQ, BLKRRPART = 0x80081272, 0x1268, 0x80081280, 0x125f


def attr(path):
    return path.read_text().strip()


def discover():
    usb = USB_PORT.resolve(strict=True)
    require((attr(usb / 'idVendor'), attr(usb / 'idProduct')) == ('05e3', '0747'), 'Wrong reader on USB 2-1.1')
    candidates = []
    for link in Path('/sys/class/block').iterdir():
        disk = link.resolve(strict=True)
        if usb in disk.parents and not (disk / 'partition').exists():
            nearest = next((p for p in disk.parents if (p / 'idVendor').exists()), None)
            if nearest == usb and attr(disk / 'removable') == '1' and int(attr(disk / 'size')) * SECTOR == SIZE:
                candidates.append(disk)
    require(len(candidates) == 1, f'Expected one matching removable card, found {len(candidates)}')
    disk, = candidates
    require(attr(disk / 'ro') == '0' and attr(disk / 'queue/logical_block_size') == '512', 'Read-only card or wrong sectors')
    return disk


def idle(disk):
    nodes = [disk] + [p for p in disk.iterdir() if (p / 'partition').is_file()]
    devices = {attr(p / 'dev') for p in nodes}
    for p in nodes:
        require(not any((p / 'holders').iterdir()), f'{p.name} has an active holder')
    mounted = {line.split()[2] for line in Path('/proc/self/mountinfo').read_text().splitlines()}
    require(not devices.intersection(mounted), f'Card device mounted: {devices.intersection(mounted)}')


def ioctl_number(fd, request, fmt):
    return struct.unpack(fmt, fcntl.ioctl(fd, request, bytes(struct.calcsize(fmt))))[0]


@contextlib.contextmanager
def physical():
    disk = discover()
    idle(disk)
    major, minor = map(int, attr(disk / 'dev').split(':'))
    dev = os.makedev(major, minor)
    seq = int(attr(disk / 'diskseq'))
    node = Path('/dev') / disk.name
    s = node.lstat()
    require(s.st_rdev == dev and stat.S_ISBLK(s.st_mode), 'Stale device node')
    # On Linux O_EXCL claims the whole disk against concurrent mounts, including partitions in other namespaces.
    inherited = os.environ.get('MOCHA_SD_FD')
    if inherited is None:
        fd = os.open(node, os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC)
    else:
        # The host opener claims O_EXCL before dropping privileges and invoking this program.
        # Linux does not retain the open-time O_EXCL bit in F_GETFL. dup keeps the existing claim.
        require(inherited.isascii() and inherited.isdecimal() and int(inherited) >= 3, 'Invalid MOCHA_SD_FD')
        fd = os.dup(int(inherited))
    try:
        require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR, 'Expected a read/write fd')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        s = os.fstat(fd)
        require(stat.S_ISBLK(s.st_mode) and s.st_rdev == dev, 'FD differs from original sysfs device')

        def recheck():
            require(ioctl_number(fd, BLKGETDISKSEQ, '=Q') == seq, 'Media changed on pinned fd')
            require(ioctl_number(fd, BLKGETSIZE64, '=Q') == SIZE and ioctl_number(fd, BLKSSZGET, '=I') == SECTOR,
                    'Capacity or sector size changed')
            require(discover() == disk and int(attr(disk / 'diskseq')) == seq, 'USB/sysfs identity changed')
            idle(disk)

        recheck()
        yield fd, {'dev': f'{major}:{minor}', 'usb': '2-1.1', 'reader': '05e3:0747', 'size': SIZE,
                   'sysfs': str(disk), 'node': str(node), 'diskseq': seq}, recheck
    finally:
        os.close(fd)


class Journal:
    def __init__(self, work, kind):
        self.path = Path(tempfile.mkdtemp(dir=work, prefix=kind + '-'))
        self.events = (self.path / 'events.jsonl').open('x', buffering=1)
        sync_dir(self.path)
        sync_dir(work)
        print(f'Journal {self.path.resolve()}', flush=True)

    def record(self, phase, **details):
        row = {'time': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'phase': phase, **details}
        text = json.dumps(row, ensure_ascii=False)
        self.events.write(text + '\n')
        self.events.flush()
        os.fsync(self.events.fileno())
        print(text, flush=True)

    def checkpoint(self, label, length, action):
        prev = time.monotonic()
        previous_bytes = 0

        def update(done, offset):
            nonlocal prev, previous_bytes
            now = time.monotonic()
            if done != length and done - previous_bytes < (256 << 20) and now - prev < 15:
                return
            action()
            self.record(label, completed_bytes=done, total_bytes=length, end_offset=offset)
            prev, previous_bytes = now, done
        return update


def direct_digest(fd, ranges, progress):
    # Direct I/O from aligned memory on the same pinned fd. No need for a privileged cache flush.
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_DIRECT)
    try:
        h = hashlib.sha256()
        done = 0
        with mmap.mmap(-1, CHUNK) as buf:
            for start, end in ranges:
                h.update(struct.pack('<QQ', start, end))
                for off, n in chunks(start, end - start):
                    with memoryview(buf)[:n] as view:
                        require(os.preadv(fd, [view], off) == n, f'Short direct read at {off}')
                        h.update(view)
                    done += n
                    progress(done, off + n)
        return h.hexdigest()
    finally:
        fcntl.fcntl(fd, fcntl.F_SETFL, flags)


def copy_chunk(source, fd, off, n, regular_target):
    data = read_at(source, n, off)
    # A rehearsal may keep a hole after checking the matching zeros. A physical card always receives data.
    if regular_target and data == ZERO[:n] and read_at(fd, n, off) == data:
        return
    write_at(fd, data, off)


def deploy(source, fd, plan, work, identity, recheck, rehearsal):
    j = Journal(work, 'rehearsal' if rehearsal else 'physical')
    try:
        j.record('identity', **identity)
        old = gpt(fd, SIZE)
        require((old['disk'], old['p1']) == (OLD_DISK, OLD_P1), 'Original GPT disk or partition 1 ID differs')
        j.record('original_gpt_matched', **old)
        for label, off in (('start', 0), ('end', SIZE - EDGE)):
            data = read_at(fd, EDGE, off)
            with (j.path / ('original-' + label + '.bin')).open('xb') as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            j.record('saved_original_edge', offset=off, size=EDGE, sha256=digest(data))
        sync_dir(j.path)
        ranges = plan['ranges']
        total = sum(b - a for a, b in ranges)
        payload = total - 2 * EDGE
        recheck()
        j.record('writing_payload', planned_bytes=payload, image_sha256=plan['sha256'], bitmap_sha256=plan['bitmap_sha256'])

        def sync_and_check():
            os.fsync(fd)
            recheck()

        progress = j.checkpoint('payload_fsynced', payload, sync_and_check)
        done = 0
        for a, b in ranges:
            start, end = max(EDGE, a), min(b, SIZE - EDGE)
            for off, n in chunks(start, max(0, end - start)):
                copy_chunk(source, fd, off, n, rehearsal)
                done += n
                progress(done, off + n)
        require(done == payload, 'Unexpected payload byte count')
        for phase, start in (('backup_gpt', SIZE - EDGE), ('primary_gpt', 0)):
            recheck()
            j.record('writing_' + phase, offset=start)
            copy_chunk(source, fd, start, EDGE, rehearsal)
            sync_and_check()
            j.record(phase + '_fsynced')
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        progress = j.checkpoint('readback', total, recheck)
        covered = range_digest(fd, ranges, progress) if rehearsal else direct_digest(fd, ranges, progress)
        require(covered == plan['covered_sha256'], 'Card readback digest mismatch')
        j.record('formatted_ranges_verified', covered_bytes=total, covered_sha256=covered,
                 method='regular-file pread' if rehearsal else 'pinned fd O_DIRECT')
        actual = verify_named(fd, plan, None)
        recheck()
        report = {'mode': 'regular-file rehearsal' if rehearsal else 'physical', 'identity': identity,
                  'formatted_bytes': total, 'unallocated_ntfs_bytes_skipped': SIZE - total,
                  'covered_sha256': covered, 'prepared_whole_image_sha256': plan['sha256'], **actual}
        write_json(j.path / 'readback.json', report)
        if not rehearsal:
            try:
                fcntl.ioctl(fd, BLKRRPART)
            except OSError as exc:
                j.record('kernel_partition_reread_deferred', detail=str(exc), action='reinsert after close')
        j.record('complete', report=str((j.path / 'readback.json').resolve()))
    except BaseException as exc:
        j.record('failed', error=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        j.events.close()


def rehearse(source, plan, work, scratch):
    with tempfile.TemporaryDirectory(dir=scratch, prefix='15035-card-') as tmp:
        image = Path(tmp) / 'only-regular.raw'
        with image.open('xb') as f:
            f.truncate(SIZE)
        spec = f'label: gpt\nlabel-id: {OLD_DISK}\nstart=2048, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, uuid={OLD_P1}\n'
        run('sfdisk', '--quiet', '--no-reread', '--no-tell-kernel', '--wipe', 'never', '--wipe-partitions', 'never',
            image, input=spec.encode())
        with image.open('r+b') as f:
            fd = f.fileno()
            require(stat.S_ISREG(os.fstat(fd).st_mode), 'Expected rehearsal ordinary file')
            poison = b'\xa5' * SECTOR
            ranges = plan['ranges']
            hole = next(b for (_, b), (a, _) in zip(ranges, ranges[1:]) if a - b >= SECTOR)
            for off in (2 * EDGE, WINDOWS - EDGE, BASE_SIZE - SECTOR, SIZE - EDGE - SECTOR, hole):
                write_at(fd, poison, off)
            zero_page = next(off for a, b in ranges for off in range(max(WINDOWS, a), b - SECTOR, EDGE)
                             if read_at(source, SECTOR, off) == bytes(SECTOR))
            write_at(fd, poison, zero_page)
            deploy(source, fd, plan, work, {'kind': 'regular', 'size': SIZE, 'poisoned_zero_page': zero_page}, lambda: None, True)
            require(read_at(fd, SECTOR, zero_page) == bytes(SECTOR), 'Stale bytes at included zero page')
            require(read_at(fd, SECTOR, hole) == poison, 'Unallocated rehearsal marker changed')
        require(b'No problems found.' in run('sgdisk', '-v', image).stdout, 'Independent GPT verification failed')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    prep = sub.add_parser('prepare', help='create a new directory for the regular image and plan')
    prep.add_argument('base', type=Path)
    prep.add_argument('manifest', type=Path)
    dry = sub.add_parser('rehearse', help='format and verify a new temporary ordinary file')
    dry.add_argument('--scratch', type=Path, default=Path('/tmp'))
    real = sub.add_parser('write', help='exclusively write the unique original Genesys card')
    for cmd in (prep, dry, real):
        cmd.add_argument('--work', type=Path, required=True)
    args = p.parse_args()
    if args.command == 'prepare':
        prepare(args.base, args.manifest, args.work)
        return
    work = args.work.resolve(strict=True)
    plan = json.loads(regular(work / 'plan.json').read_bytes())
    image = regular(work / 'card.raw')
    require(plan['size'] == image.stat().st_size == SIZE, 'Wrong prepared-image size')
    ranges = plan['ranges']
    require(ranges and ranges[0][0] == 0 and ranges[0][1] >= WINDOWS and ranges[-1][1] == SIZE
            and all(0 <= a < b <= SIZE and a % EDGE == b % EDGE == 0 for a, b in ranges)
            and all(b < c for (_, b), (c, _) in zip(ranges, ranges[1:])), 'Invalid prepared allocation ranges')
    with image.open('rb') as src:
        source = src.fileno()
        fcntl.flock(source, fcntl.LOCK_SH | fcntl.LOCK_NB)
        require(gpt(source, SIZE) == plan['gpt'], 'Prepared image GPT changed')
        print('Verifying the prepared image against its allocated-range digest', flush=True)
        require(range_digest(source, ranges) == plan['covered_sha256'], 'Prepared image contents changed')
        if args.command == 'rehearse':
            rehearse(source, plan, work, args.scratch)
        else:
            with physical() as (fd, identity, recheck):
                deploy(source, fd, plan, work, identity, recheck, False)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError) as exc:
        sys.exit(f'15035 card: {exc}')
