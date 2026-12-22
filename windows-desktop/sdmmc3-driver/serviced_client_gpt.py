"""Relocate the GPT in a private raw file created by the serviced Client exporter."""
import os
from pathlib import Path
import stat
import struct
import sys

PROJECT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(PROJECT / 'windows-desktop'), str(PROJECT / 'build/win15035-qemu')]
from card_15035_image import BASE_SIZE, SECTOR, gpt, read_at, require, write_at
from sd_capacity import checked_header, relocate


def extend_verified_raw(path, target_bytes):
    """Prepare the GPT for the selected capacity after comparing the private 16 GiB raw."""
    require(isinstance(target_bytes, int) and BASE_SIZE <= target_bytes < 1 << 63
            and target_bytes % SECTOR == 0, 'Expected a card capacity of at least 16 GiB in 512-byte sectors')
    original = os.lstat(path)
    require(stat.S_ISREG(original.st_mode), 'The export must be a regular file')
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), 'r+b', buffering=0) as raw:
        fd = raw.fileno()
        opened = os.fstat(fd)
        require(os.path.samestat(original, opened) and stat.S_ISREG(opened.st_mode)
                and opened.st_nlink == 1 and opened.st_size == BASE_SIZE,
                'Expected the private, single-link 16 GiB raw export')
        before = gpt(fd, BASE_SIZE)
        old_last = before['last_lba']
        primary = checked_header(read_at(fd, SECTOR, SECTOR))
        backup = checked_header(read_at(fd, SECTOR, old_last * SECTOR))
        array_lba, count, entry_bytes, crc = struct.unpack_from('<QIII', primary, 72)
        old_tail, back_count, back_entry, back_crc = struct.unpack_from('<QIII', backup, 72)
        require((count, entry_bytes, crc) == (back_count, back_entry, back_crc)
                and (array_lba, count, entry_bytes) == (2, 128, 128), 'Unexpected Client GPT array geometry')
        table_size = count * entry_bytes
        table_sectors = table_size // SECTOR
        require(old_tail == old_last - table_sectors and before['last_usable'] == old_tail - 1,
                'Unexpected backup GPT placement')
        entries = read_at(fd, table_size, array_lba * SECTOR)
        for offset in range(0, table_size, entry_bytes):
            if any(entries[offset:offset + 16]):
                first, last = struct.unpack_from('<QQ', entries, offset + 32)
                require(before['first_usable'] <= first <= last <= before['last_usable'],
                        'A Client partition extends outside the usable sectors')
        mbr = bytearray(read_at(fd, SECTOR, 0))
        require(struct.unpack_from('<II', mbr, 454) == (1, old_last) and not any(mbr[462:510]),
                'Expected one protective MBR partition covering the source disk')

        new_last = target_bytes // SECTOR - 1
        new_tail = new_last - table_sectors
        if new_last != old_last:
            os.ftruncate(fd, target_bytes)
            # The old and new arrays can overlap when the target is only a few sectors larger.
            write_at(fd, bytes(table_size + SECTOR), old_tail * SECTOR)
            write_at(fd, entries, new_tail * SECTOR)
            write_at(fd, relocate(backup, new_last, 1, new_tail - 1, new_tail), new_last * SECTOR)
            write_at(fd, relocate(primary, 1, new_last, new_tail - 1, array_lba), SECTOR)
            struct.pack_into('<I', mbr, 458, min(new_last, 0xffffffff))
            write_at(fd, mbr, 0)
            os.fsync(fd)

        after = gpt(fd, target_bytes)
        require(all(after[key] == before[key] for key in ('disk', 'p1', 'first_usable', 'entries_sha256'))
                and after['last_usable'] == new_tail - 1 and read_at(fd, SECTOR, 0) == mbr,
                'The resized image failed GPT or protective MBR readback')
        removed = min(new_tail - old_tail, table_sectors + 1) * SECTOR
        require(read_at(fd, removed, old_tail * SECTOR) == bytes(removed), 'Old backup GPT was not cleared')
        return {'input_bytes': BASE_SIZE, 'output_bytes': target_bytes, 'sector_bytes': SECTOR,
                'original_backup_lba': old_last, 'backup_lba': new_last, 'last_usable_lba': after['last_usable'],
                'disk_guid': after['disk'], 'partition_entries_sha256': after['entries_sha256']}
