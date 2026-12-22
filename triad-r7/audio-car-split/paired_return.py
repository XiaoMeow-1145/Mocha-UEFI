#!/usr/bin/python3 -B
"""Read-only host review of a returned signed speaker triplet and a separate DSDT."""
import argparse
from functools import lru_cache
import hashlib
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
SPLIT = 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05'
PAIR = 'cf32d81da97602397b9d489e96f550da9ede4b5dc92510c99488a266152716b4'
DRIVER = '618841a27916e91b5b00f4940778b5f813cfbc1409ae34ed06c9d880817e4f25'
MAX_DSDT = 1 << 20


def pinned(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('Changed local reference: ' + str(path))
    return data


old_path = HERE.parent / 'audio-buffer-latch/return_intake.py'
pinned(old_path, '38b400fbc77a83636eba3121b928181c0fb0ef5424d532f7cf5b6c97097793db')
spec = importlib.util.spec_from_file_location('mocha_latch_return', old_path)
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)
history = legacy.history


@lru_cache(maxsize=1)
def _references():
    pair = json.loads(pinned(HERE / 'table-pair.json', PAIR))
    arms = json.loads(pinned(HERE / 'verification.json', DRIVER))['driver_artifacts']
    history.require(pair['input_sha256']['driver_receipt'] == DRIVER and
                    arms['split']['unsigned/MochaAud.sys'] == SPLIT and
                    arms['latch']['unsigned/MochaAud.sys'] == legacy.LATCH,
                    'Paired driver receipts disagree')
    raw = pinned(history.ROOT / 'build/windows-triad-r7/audio-car-split-1/unsigned' / history.SYS, SPLIT)
    history.require(history.field.pe_info(raw)['cert'] == (0, 0), 'Split reference is not unsigned')
    tables = pair['tables']
    cases = pair['linked_parser_matrix']['split']
    expected = {'original', 'split', 'low_claims_one_gpu_word', 'missing_high'}
    history.require(set(tables) == set(cases) == expected, 'Incomplete paired table controls')
    index = {}
    for label, row in tables.items():
        ok = label == 'split'
        case = cases[label]
        history.require((case['parser_status'], case['attempted_maps'], case['exact_unmaps']) ==
                        (('0x00000000', 14, 14) if ok else ('0xc0000182', 0, 0)),
                        'Unexpected split parser result: ' + label)
        key = (row['reference_dsdt_fixture_bytes'], row['reference_dsdt_fixture_sha256'])
        history.require(key not in index, 'Ambiguous DSDT reference')
        index[key] = label
    return raw, index


def _board(dsdt, index):
    bounded = isinstance(dsdt, bytes) and len(dsdt) <= MAX_DSDT
    size = len(dsdt) if isinstance(dsdt, bytes) else None
    digest = hashlib.sha256(dsdt).hexdigest() if bounded else None
    valid = bool(bounded and size >= 36 and dsdt[:4] == b'DSDT' and
                 struct.unpack_from('<I', dsdt, 4)[0] == size and sum(dsdt) % 256 == 0)
    kind = index.get((size, digest), 'unknown') if valid else 'invalid'
    return dict(kind=kind, matches_split=kind == 'split', bytes=size, sha256=digest, header_valid=valid)


def review(files, dsdt):
    """Check final public bytes; neither the repair nor its trust anchor is caller-selectable."""
    raw, index = _references()
    board = _board(dsdt, index)
    old = legacy.review(files)
    exact = history.same_link(files[history.SYS], raw)
    checks = dict(matches_split_repair=exact, field_inf=old['same_inf_as_field'],
                  target_arm_model=old['arm_15035_board_model_lines'],
                  verified_catalog=old['catalog_primary_signature_verified'],
                  field_leaf=old['same_audio_leaf_as_console'],
                  named_inf_and_sys=old['catalog_covers_exact_named_pair'],
                  embedded_sys=old['has_embedded_signature_table'],
                  public_anchor_checks=old['field_anchor_offline_verification'] ==
                  {'catalog': True, 'embedded_sys': True, 'catalog_for_sys': True})
    failed = [k for k, v in checks.items() if v is not True]
    return dict(reference_profile='split-car-speaker-and-dsdt', reference_sys_sha256=SPLIT,
                board=board, files=old['files'], driver_ver=old['driver_ver'], sip_sha256=old['sip_sha256'],
                exact_split_link=exact, exact_latch_link=old['exact_latch_link'],
                exact_field_link=old['exact_field_link'], exact_retired_guard_link=old['exact_retired_guard_link'],
                catalog_signer_sha256=old['catalog_signer_sha256'], coverage_error=old['coverage_error'],
                field_anchor_offline_verification=old['field_anchor_offline_verification'],
                package_checks=checks, failed_package_checks=failed, package_preflight_ok=not failed,
                paired_preflight_ok=not failed and board['matches_split'], guest_code_integrity_evaluated=False,
                ready_for_device=False)


def read_dsdt(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        history.require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_DSDT, 'Expected bounded regular DSDT')
        data = stream.read(MAX_DSDT + 1)
        history.require(len(data) == info.st_size, 'DSDT size changed while reading')
        return data


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory', type=Path, help='flat return directory containing only the public CAT, INF and SYS')
    p.add_argument('dsdt', type=Path, help='separate binary DSDT, not a pathname or digest supplied by the package')
    args = p.parse_args()
    try:
        result = review(history.flat(args.directory), read_dsdt(args.dsdt))
    except (ValueError, OSError, KeyError, IndexError, AttributeError, struct.error,
            history.pefile.PEFormatError, subprocess.SubprocessError) as exc:
        result = dict(paired_preflight_ok=False, reason=str(exc), guest_code_integrity_evaluated=False,
                      ready_for_device=False)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result['paired_preflight_ok'] else 2


if __name__ == '__main__':
    sys.exit(main())
