#!/usr/bin/python3 -B
"""Build or verify the final Mocha speaker publisher review archive on the host."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from zipfile import ZipFile

sys.dont_write_bytecode = True
import build_close
import close_return

intake = close_return.history
from publisher_review import archive, verify  # deterministic ZIP used by the earlier review

HERE = Path(__file__).resolve().parent
SPLIT = HERE.parent / 'audio-car-split'
sys.path.insert(0, str(SPLIT))
from test_paired_return import compiled_tables

OUT = build_close.BUILDS / 'Mocha-15035-speaker-stream-close-publisher-review.zip'
SYS_MEMBER = 'MochaAud.sys.unsigned.bin'
INF_MEMBER = 'MochaAud.inf.reference.bin'
BOARD_MEMBER = 'DSDT-1cpu-audio-split.aml'


def review_members():
    sip = close_return.profile()
    receipt = json.loads(close_return.pinned(HERE / 'receipt.json', close_return.RECEIPT))
    close_return.pinned(HERE / 'build_close.py', receipt['sources']['build_close.py'])
    close_return.pinned(HERE / 'rebuild.py', 'ff871c9233b58a0be39e7629947e43d690ea9758c0158c77c3ee754cc064e67e')
    import rebuild
    with TemporaryDirectory(prefix='mocha-speaker-publisher-') as scratch:
        folder = Path(scratch) / 'candidate'
        identity = rebuild.build(folder)
        program = close_return.pinned(folder / 'unsigned' / intake.SYS, close_return.CLOSE)
        inf = close_return.pinned(folder / 'unsigned' / intake.INF, intake.PINS[intake.INF])
    pe = intake.field.pe_info(program)
    intake.require(pe['cert'] == (0, 0) and pe['sip'] == sip and
                   identity['candidate_canonical_map_sha256'] == receipt['identity']['candidate_canonical_map_sha256'],
                   'Rebuilt link does not match the reviewed unsigned program')

    pair = json.loads(close_return.pinned(SPLIT / 'table-pair.json', close_return.paired.PAIR))
    tables, _ = compiled_tables(pair)
    board = tables['split']
    expected = pair['tables']['split']
    intake.require(len(board) == expected['reference_dsdt_fixture_bytes'] and
                   intake.sha(board) == expected['reference_dsdt_fixture_sha256'],
                   'Wrong full DSDT for the reviewed driver')
    payloads = {SYS_MEMBER: program, INF_MEMBER: inf, BOARD_MEMBER: board}
    manifest = {
        'schema': 'mocha-stream-close-publisher-review-v1',
        'target': {'windows_build': 15035, 'machine': 'ARMNT', 'hardware_id': intake.field.HWID,
                   'driver_ver': intake.field.DRIVERVER},
        'payloads': {name: {'sha256': intake.sha(data), 'bytes': len(data)} for name, data in payloads.items()},
        'unsigned_program_sip_sha256': sip,
        'return_profile': {'certificate_der_sha256': intake.LEAF, 'signed_return_names': list(intake.NAMES)},
        'board_reference': {'table': 'DSDT', 'cpu_count': 1, 'audio_clock_reset': 'split'},
        'evidence': {'build_receipt_sha256': close_return.RECEIPT, 'format_open_sha256': close_return.FORMAT,
                     'board_pair_receipt_sha256': close_return.paired.PAIR},
    }
    return {**payloads, 'PUBLISHER.txt': (HERE / 'PUBLISHER.txt').read_bytes(),
            'manifest.json': (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode('utf-8')}


def publish(raw):
    # Atomic no-replace publication, including racing or repeated invocations.
    with NamedTemporaryFile(dir=OUT.parent, prefix='.speaker-review-') as staged:
        staged.write(raw)
        staged.flush()
        try:
            os.link(staged.name, OUT)
        except FileExistsError:
            pass  # main verifies the existing bytes against the fresh rebuild.


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--create', action='store_true', help='publish the reviewed archive in the project build directory')
    mode.add_argument('--verify', nargs='?', const=OUT, type=Path, metavar='ZIP', help='verify a copy or the published archive')
    mode.add_argument('--check-return', type=Path, metavar='DIRECTORY', help='check a signed triplet against the published ZIP')
    args = cli.parse_args()
    members = review_members()
    raw = archive(members)
    path = args.verify or OUT
    if args.create:
        publish(raw)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        intake.require(stat.S_ISREG(info.st_mode) and info.st_size == len(raw),
                       'Expected a regular review ZIP of the rebuilt size')
        published = stream.read(len(raw) + 1)
    verify(published, members)
    if args.check_return is not None:
        with ZipFile(BytesIO(published)) as z, TemporaryDirectory(prefix='mocha-signature-return-') as scratch:
            program, board = Path(scratch) / SYS_MEMBER, Path(scratch) / BOARD_MEMBER
            program.write_bytes(z.read(SYS_MEMBER))
            board.write_bytes(z.read(BOARD_MEMBER))
            command = [sys.executable, '-B', str(HERE / 'close_return.py'), str(args.check_return),
                       str(board), '--reference', str(program)]
            return subprocess.run(command, check=False).returncode
    print(f'PASS {path} | {len(members)} members | {len(raw)} bytes | SHA-256 {intake.sha(raw)}')


if __name__ == '__main__':
    sys.exit(main())
