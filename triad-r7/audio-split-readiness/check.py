#!/usr/bin/python3 -B
"""Reconcile the board table, released packages, format responses and playback guard evidence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
RECEIPT = HERE / 'receipt.json'
SPLIT = 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05'
BOARD = '75e2728bbcc02daf8019c5203f3eff4fb771ddddc5f224100f5a5e5c1f396ebd'


def replay(name):
    # Keep the legacy replayers' identically named imports in separate interpreters.
    path = HERE / (name + '.py')
    proc = subprocess.run([sys.executable, '-B', '-W', 'error', str(path)], cwd=HERE,
                          stdout=subprocess.PIPE, check=True)
    return json.loads(proc.stdout)


def measure():
    pcm = replay('pcm')
    guards = replay('guards')
    packages = replay('packages')
    split = guards['arms']['split']
    fmt = pcm['ports']['split']
    package_ref = packages['split_reference']
    board = packages['board_controls']['split']
    if not (split['sys_sha256'] == fmt['sys_sha256'] == package_ref['sys_sha256'] == SPLIT
            and split['map_sha256'] == fmt['map_sha256'] and board['sha256'] == BOARD
            and board['matches_split'] and board['bytes'] == 659):
        raise ValueError('Speaker checks did not use the same driver, link map and paired DSDT')
    field = pcm['ports']['signed']['sys_sha256']
    field_packages = [p for p in packages['packages'] if p['files']['MochaAud.sys'] == field]
    verified_field = {'catalog': True, 'embedded_sys': True, 'catalog_for_sys': True}
    if not any(p['exact_field_link'] and p['field_anchor_offline_verification'] == verified_field
               and p['package_checks']['named_inf_and_sys'] for p in field_packages):
        raise ValueError('Signed format control lacks its original verified release package')
    rows = packages['packages']
    valid_named = sum(p['package_checks']['verified_catalog'] and p['package_checks']['named_inf_and_sys'] for p in rows)
    hashes = {p.name: sha256(p.read_bytes()).hexdigest() for p in
              (Path(__file__), HERE / 'pcm.py', HERE / 'guards.py', HERE / 'packages.py')}
    recovery = split['resume_return']['lost']
    return dict(schema='mocha-split-speaker-readiness/1', check_sha256=hashes,
                summary=dict(split_sys_sha256=SPLIT, split_dsdt_sha256=BOARD, format_calls=pcm['count'],
                             support_changes=pcm['only_changed_support'], split_playback_cases={
                                 key: len(split[key]) for key in ('post_RUN', 'buffer_returns', 'resume_return')},
                             fault_after_D3_buffer_return=recovery['D3_return']['fault_after_free'],
                             fault_after_powered_STOP=recovery['fault_after_STOP'],
                             same_stream_RUN_after_reallocation=recovery['same_stream_RUN_after_reallocation'],
                             package_copies=packages['copies'], distinct_packages=len(rows),
                             original_named_pairs_with_verified_catalog=valid_named,
                             signed_split_matches=packages['matching_split_packages'],
                             catalogs_covering_split=packages['catalogs_covering_split'],
                             signed_split_board_pairs=packages['paired_preflight_ok_packages']),
                format_comparison=pcm, playback_guards=guards, package_inventory=packages,
                split_driver_loaded_on_tablet=None, windows_assigned_split_resources=None,
                split_endpoint_active=None, split_left_and_right_heard=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--record', action='store_true', help='create the reference receipt once')
    actions.add_argument('--verify', action='store_true', help='replay all components and compare the receipt')
    args = parser.parse_args()
    result = measure()
    data = (json.dumps(result, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')
    if args.record:
        with RECEIPT.open('xb') as stream:
            stream.write(data)
    elif args.verify:
        if RECEIPT.read_bytes() != data:
            raise SystemExit('Speaker evidence differs from receipt.json')
    else:
        sys.stdout.buffer.write(data)
        return
    print(sha256(data).hexdigest(), json.dumps(result['summary'], sort_keys=True))


if __name__ == '__main__':
    main()
