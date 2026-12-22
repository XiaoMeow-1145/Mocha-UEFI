#!/usr/bin/python3 -B
"""Verify a public speaker return on the host. No signing, staging or device access."""
import argparse
from functools import lru_cache
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CLOSE = '3fbe96d4821fc5982965ed855249ca78160c715e363c7783273e8e6fdd8e1bbf'
RECEIPT = '139a4c5a918da4e852fe0ffbaca49961dcdd5e983f8648383f373b5cac1fecbc'
FORMAT = '8b58d62c630065e90bfb10678ab8345353a1530f0215ba5643988491c0afdb7f'
PAIRED = 'e6bbe37fa84dd2c51eb7c45ef6c30c82155f95277747c1ff65941314d4911683'


def pinned(path, expected):
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError('Changed local reference: ' + str(path))
    return raw


previous = HERE.parent / 'audio-car-split' / 'paired_return.py'
pinned(previous, PAIRED)
spec = importlib.util.spec_from_file_location('mocha_split_paired_return', previous)
paired = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paired)
history = paired.history


@lru_cache(maxsize=1)
def profile():
    receipt = json.loads(pinned(HERE / 'receipt.json', RECEIPT))
    replay = json.loads(pinned(HERE / 'format-open.json', FORMAT))
    links, catalogs = receipt['identity'], receipt['catalogs']
    sys_path = 'unsigned/' + history.SYS
    history.require(links['candidate'][sys_path] == catalogs['tested_sys_sha256'] == replay['sys_sha256'] == CLOSE
                    and links['candidate_canonical_map_sha256'] == replay['canonical_map_sha256']
                    and links['frozen'][sys_path] == paired.SPLIT != CLOSE
                    and links['candidate']['unsigned/' + history.INF] == history.field.INF
                    and catalogs['embedded_signature'] is False, 'Speaker receipts disagree')
    return catalogs['candidate_sip_sha256']


def read_reference(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        history.require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= history.CAP,
                        'Expected bounded regular reference SYS')
        data = stream.read(history.CAP + 1)
        history.require(len(data) == info.st_size, 'Changed reference SYS size')
        return data


def review(files, dsdt, reference):
    # The caller supplies a location, never a choice of build or publisher.
    history.require(isinstance(reference, bytes) and 0 < len(reference) <= history.CAP
                    and history.sha(reference) == CLOSE, 'Not the reviewed stream-close reference SYS')
    info = history.field.pe_info(reference)
    history.require(info['cert'] == (0, 0) and info['sip'] == profile(), 'Wrong unsigned reference profile')
    old = paired.review(files, dsdt)
    exact = history.same_link(files[history.SYS], reference)
    checks = dict(old['package_checks'])
    # Keep every shared gate. Only the retired split-link identity is replaced.
    del checks['matches_split_repair']
    checks = {'matches_close_repair': exact, **checks}
    failed = [key for key, value in checks.items() if value is not True]
    return dict(old, reference_profile='stream-close-speaker-and-split-dsdt', reference_sys_sha256=CLOSE,
                exact_close_link=exact, package_checks=checks, failed_package_checks=failed,
                package_preflight_ok=not failed, paired_preflight_ok=not failed and old['board']['matches_split'],
                guest_code_integrity_evaluated=False, ready_for_device=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('directory', type=Path, help='only the three final public CAT/INF/SYS files')
    cli.add_argument('dsdt', type=Path, help='separate full binary DSDT')
    cli.add_argument('--reference', type=Path, required=True, help='separate unsigned reference, fixed SHA-256')
    args = cli.parse_args()
    try:
        result = review(history.flat(args.directory), paired.read_dsdt(args.dsdt), read_reference(args.reference))
    except (ValueError, OSError, KeyError, IndexError, AttributeError, struct.error,
            history.pefile.PEFormatError, subprocess.SubprocessError) as exc:
        result = dict(paired_preflight_ok=False, reason=str(exc), guest_code_integrity_evaluated=False,
                      ready_for_device=False)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result['paired_preflight_ok'] else 2


if __name__ == '__main__':
    sys.exit(main())
