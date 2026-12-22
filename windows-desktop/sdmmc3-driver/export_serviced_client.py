#!/usr/bin/env python3
"""Export a sealed, natively serviced ARM32 Client to a new sparse regular file."""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
DESKTOP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DESKTOP))
from card_15035_image import BASE_SIZE, SECTOR, digest, file_digest, gpt, read_at, require, sync_dir

SIGNED_SYS = '0a07eeb9d571d445a52618a61ac3506d2523377f1c9cb151939fa27c764d01a0'


def sha256_pin(value):
    require(isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F]{64}', value), 'Expected a SHA-256 digest')
    return value.lower()


@contextmanager
def regular_reader(path):
    # Inspect an O_PATH handle before opening the object for I/O, even if its name is replaced.
    handle = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        identity = os.fstat(handle)
        require(stat.S_ISREG(identity.st_mode), f'Expected a regular file: {path}')
        with open(f'/proc/self/fd/{handle}', 'rb', buffering=0) as reader:
            require(os.path.samestat(os.fstat(reader.fileno()), identity), f'File changed: {path}')
            yield reader.fileno()
    finally:
        os.close(handle)


def stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def lock_input(fd, path):
    # QEMU block/file-posix.c uses byte 100+i to claim permission i and byte 200+i
    # to deny its sharing. Its two-phase protocol installs read locks before probing
    # the opposing bytes for conflicting holders. Raw content must be immutable even
    # for metadata-only writes, so deny WRITE, WRITE_UNCHANGED and RESIZE (bits 1..3).
    # Native readers can still hold/reopen the same nodes throughout a child's boot.
    claims = (100, 201, 202, 203)
    conflicts = (200, 101, 102, 103)
    for byte in claims:
        query = struct.pack('hhqqi4x', fcntl.F_RDLCK, os.SEEK_SET, byte, 1, 0)
        try:
            fcntl.fcntl(fd, fcntl.F_OFD_SETLK, query)
        except BlockingIOError as exc:
            raise ValueError(f'Image in use for writing: {path}') from exc
    for byte in conflicts:
        query = struct.pack('hhqqi4x', fcntl.F_WRLCK, os.SEEK_SET, byte, 1, 0)
        response = fcntl.fcntl(fd, fcntl.F_OFD_GETLK, query)
        require(struct.unpack_from('h', response)[0] == fcntl.F_UNLCK, f'Image in use for writing: {path}')


def read_seal(path, expected_sha):
    with regular_reader(path) as fd:
        size = os.fstat(fd).st_size
        # A misselected disk is hashed in bounded memory before any attempt to load it as JSON.
        require(file_digest(fd, size) == expected_sha, 'Native servicing receipt SHA-256 mismatch')
        data = read_at(fd, size, 0)
    require(digest(data) == expected_sha, 'Native servicing receipt changed while reading')
    seal = json.loads(data)
    require(isinstance(seal, dict), 'Expected a native servicing receipt object')
    required = {'schema': 'mocha-serviced-client-v1', 'service_verified': True, 'windows_build': 15035,
                'virtual_bytes': BASE_SIZE, 'signed_sys_sha256': SIGNED_SYS, 'dism_rc': 0, 'testsigning': True}
    for key, value in required.items():
        require(type(seal.get(key)) is type(value) and seal[key] == value, f'Invalid servicing receipt field: {key}')
    pins = {key: sha256_pin(seal.get(key)) for key in ('base_sha256', 'overlay_sha256')}
    return pins, seal.get('base_path')


def image_tool():
    env = dict(os.environ, LC_ALL='C')
    binary = shutil.which('qemu-img')
    if not binary:
        project = DESKTOP.parent
        binary = project / 'build/win15035-qemu/qcow-tools/qemu-img'
        require(os.access(binary, os.X_OK), 'Install qemu-img or provide the project qcow-tools build')
        libs = project / '.deps/qemu/sysroot/usr/lib/x86_64-linux-gnu'
        env['LD_LIBRARY_PATH'] = os.pathsep.join(filter(None, [str(libs), env.get('LD_LIBRARY_PATH')]))
    return str(binary), env


def image_run(tool, fds, *args):
    binary, env = tool
    result = subprocess.run([binary, *args], env=env, pass_fds=fds, capture_output=True, text=True)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise ValueError(f'qemu-img {args[0]} exited {result.returncode}: {detail}')
    return result.stdout


def checked_chain(tool, base_fd, overlay_fd, overlay, *, relocated_base, sealed_base_path, size=BASE_SIZE):
    # A qcow2 external data file can be opened even for metadata inspection. Reject its
    # incompatible feature bit before giving QEMU any image descriptor.
    header = read_at(overlay_fd, 80, 0)
    magic, version = struct.unpack_from('>4sI', header)
    require(magic == b'QFI\xfb' and version in (2, 3), 'Expected a qcow2 overlay')
    if version == 3:
        flags = struct.unpack_from('>Q', header, 72)[0]
        require(not flags & (1 << 2), 'External qcow2 data files are unsupported')
        require(not flags & 3, 'The qcow2 has a dirty or corrupt header')

    def file_node(fd):
        # QEMU takes its normal permission locks in addition to the Python process' guard.
        return {'driver': 'file', 'filename': f'/proc/self/fd/{fd}', 'locking': 'on', 'read-only': True}

    top = {'driver': 'qcow2', 'file': file_node(overlay_fd), 'read-only': True}
    detached = 'json:' + json.dumps({**top, 'backing': None})
    info = json.loads(image_run(tool, (overlay_fd,), 'info', '--output=json', detached))
    require(info['format'] == 'qcow2' and info['virtual-size'] == size and
            info.get('backing-filename-format') == 'raw' and not info.get('dirty-flag'),
            'Expected a clean full-size qcow2 with a declared raw backing')
    name = info.get('backing-filename')
    require(isinstance(name, str) and name and not re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', name),
            'Expected a local raw backing filename')
    # The virtual /proc/self/fd location is not the relative-name base stored by the producer.
    if relocated_base:
        require(isinstance(sealed_base_path, str) and os.path.isabs(name) and name == sealed_base_path,
                'Relocation requires the exact recorded absolute backing path in the pinned receipt')
    else:
        stored = (overlay.parent / name).lstat()
        require(stat.S_ISREG(stored.st_mode) and os.path.samestat(stored, os.fstat(base_fd)),
                'Recorded qcow2 backing is not the selected regular raw file')
    raw = {'driver': 'raw', 'file': file_node(base_fd), 'read-only': True}
    chain = 'json:' + json.dumps({**top, 'backing': raw})
    return name, chain


def space_estimate(tool, fds, chain, directory, extending, *, size=BASE_SIZE):
    fs = os.statvfs(directory)
    unit = fs.f_frsize
    # QEMU maps the resolved chain, including inherited data. Upper bound the space of
    # possibly nonzero extents by rounding each extent out to filesystem allocation units.
    extents = json.loads(image_run(tool, fds, 'map', '--output=json', chain))
    end = needed = 0
    for item in extents:
        begin, length = item['start'], item['length']
        require(begin == end and length > 0 and type(item['zero']) is bool, 'Incomplete qemu-img map')
        end = begin + length
        if not item['zero']:
            needed += ((end + unit - 1) // unit - begin // unit) * unit
    require(end == size, 'QEMU extent map has the wrong length')
    needed = min(size, needed)
    if extending:
        # Old and new 128-entry GPT tails can each span an extra allocation block.
        needed += 2 * ((33 * SECTOR + 2 * unit - 2) // unit) * unit
    free = fs.f_bavail * unit
    require(needed <= free, f'Insufficient output space: estimated {needed} bytes, {free} available')
    return needed


def export_client(receipt, receipt_sha256, base, overlay, output, card_bytes=None, relocated_base=False):
    output = output.parent.resolve(strict=True) / output.name
    require(not os.path.lexists(output), f'Output exists: {output}')
    final_size = BASE_SIZE if card_bytes is None else card_bytes
    require(isinstance(final_size, int) and BASE_SIZE <= final_size < 1 << 63 and final_size % SECTOR == 0,
            'Card size must be at least 16 GiB and a multiple of 512 bytes below 2**63')
    receipt_sha256 = sha256_pin(receipt_sha256)
    pins, sealed_base_path = read_seal(receipt, receipt_sha256)
    tool = image_tool()
    with regular_reader(overlay) as overfd, regular_reader(base) as basefd:
        inputs = [(overfd, overlay, 'overlay_sha256'), (basefd, base, 'base_sha256')]
        for fd, path, _ in inputs:
            lock_input(fd, path)
        initial = [os.fstat(fd) for fd, _, _ in inputs]
        require(not os.path.samestat(*initial) and initial[1].st_size == BASE_SIZE,
                'Expected separate overlay and full-sized base raw files')
        for (fd, _, key), info in zip(inputs, initial):
            require(file_digest(fd, info.st_size) == pins[key], f'{key} mismatch')
        name, chain = checked_chain(tool, basefd, overfd, overlay, relocated_base=relocated_base,
                                    sealed_base_path=sealed_base_path)
        fds = (basefd, overfd)
        check = json.loads(image_run(tool, fds, 'check', '--output=json', chain))
        require(check.get('format') == 'qcow2' and check['check-errors'] == 0 and
                not check.get('corruptions') and not check.get('leaks'), 'QCOW2 consistency check failed')
        needed = space_estimate(tool, fds, chain, output.parent, final_size > BASE_SIZE)
        with tempfile.TemporaryDirectory(prefix='.serviced-client-', dir=output.parent) as private:
            temp = Path(private) / 'export.raw'
            with temp.open('x+b', buffering=0) as raw:
                fd = raw.fileno()
                os.fchmod(fd, 0o600)
                raw.truncate(BASE_SIZE)
                dest = f'/proc/self/fd/{fd}'
                image_run(tool, (*fds, fd), 'convert', '-n', '--target-is-zero', '-S', '4k', '-O', 'raw', chain, dest)
                require(os.fstat(fd).st_size == BASE_SIZE, 'Converted raw length differs')
                # Logical compare permits different sparse layouts. Both virtual sizes were checked separately.
                image_run(tool, (*fds, fd), 'compare', '-q', '-F', 'raw', chain, dest)
                original_gpt = gpt(fd, BASE_SIZE)
                exact_sha = file_digest(fd, BASE_SIZE)
                geometry = None
                if card_bytes is not None:
                    from serviced_client_gpt import extend_verified_raw
                    geometry = extend_verified_raw(temp, final_size)
                final_sha = exact_sha if final_size == BASE_SIZE else file_digest(fd, final_size)
                os.fsync(fd)
                finished = os.fstat(fd)
                require(finished.st_nlink == 1 and os.path.samestat(temp.lstat(), finished) and
                        finished.st_size == final_size, 'Unexpected private raw file identity or length')
                allocated = finished.st_blocks * 512
                require(allocated < final_size, 'Output filesystem did not create a sparse raw file')
                for (_, path, _), before in zip(inputs, initial):
                    require(stamp(path.lstat()) == stamp(before), f'Input changed during export: {path}')
                result = {'schema': 'mocha-serviced-client-export-v1', 'receipt_sha256': receipt_sha256, **pins,
                          'recorded_backing': name, 'relocated_base': relocated_base, 'selected_base': str(base.resolve()),
                          'qemu_img_check_rc': 0, 'qemu_img_compare_rc': 0,
                          'compared_bytes': BASE_SIZE, 'compared_raw_sha256': exact_sha, 'compared_gpt': original_gpt,
                          'gpt_extension': geometry, 'output': str(output), 'output_bytes': final_size,
                          'output_sha256': final_sha, 'allocated_bytes': allocated, 'estimated_data_bytes': needed}
                # link(2) fails atomically if anything has acquired the final pathname, even a dangling symlink.
                os.link(temp, output, follow_symlinks=False)
                try:
                    sync_dir(output.parent)
                except OSError as exc:
                    raise OSError(f'Verified output published at {output}, directory sync failed: {exc}') from exc
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, required=True, help='native serviced-client JSON receipt')
    parser.add_argument('--receipt-sha256', required=True, help='externally pinned SHA-256 of that receipt')
    parser.add_argument('--base', type=Path, required=True, help='sealed 16 GiB regular raw backing file')
    parser.add_argument('--overlay', type=Path, required=True, help='stopped, sealed qcow2 with a raw backing')
    parser.add_argument('--output', type=Path, required=True, help='new regular raw file on a sparse-capable filesystem')
    parser.add_argument('--relocated-base', action='store_true',
                        help='bind the verified local raw when the sealed absolute backing has moved')
    parser.add_argument('--card-bytes', type=int, help='optional final capacity in bytes, an exact multiple of 512')
    args = parser.parse_args(argv)
    try:
        result = export_client(**vars(args))
    except (ValueError, OSError) as exc:
        parser.exit(1, f'Export failed: {exc}\n')
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
