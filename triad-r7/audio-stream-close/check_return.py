#!/usr/bin/python3 -B
"""Host-only integration regression for the stream-close return profile and its resource parser."""
import argparse
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory

import close_return as close

HERE = close.HERE
SPLIT = close.previous.parent
RESULT = HERE / 'return-checks.json'
FIXTURES = 'f541ad8ea525d5352062f0e54c6a6c5a3fa62c7d8c84209968f4967d7c34d5ee'
need = close.history.require
SYS = close.history.SYS


def package_result(files, full_table, reference):
    r = close.review(files, full_table, reference)
    need(not any(r[k] for k in ('package_preflight_ok', 'paired_preflight_ok',
                                'guest_code_integrity_evaluated', 'ready_for_device')),
         'An archived or substituted package was cleared; reassess')
    return {k: r[k] for k in ('files', 'driver_ver', 'board', 'exact_close_link', 'exact_split_link',
                              'package_checks', 'failed_package_checks', 'coverage_error', 'paired_preflight_ok')}


def measure(folder):
    need(__debug__, 'Run without Python optimization')
    identity = json.loads(close.pinned(HERE / 'receipt.json', close.RECEIPT))['identity']
    prior = json.loads(close.pinned(SPLIT / 'table-pair.json', close.paired.PAIR))
    close.pinned(SPLIT / 'test_paired_return.py', FIXTURES)
    close.pinned(SPLIT / 'table_pair.py', prior['verifier_sha256'])
    close.pinned(HERE / 'build_close.py', identity['builder_sha256'])
    close.pinned(SPLIT / 'compare_build.py', identity['recipe_sha256']['triad-r7/audio-car-split/compare_build.py'])
    sys.path.insert(0, str(SPLIT))
    import build_close
    import compare_build
    import table_pair as aml
    from test_paired_return import compiled_tables, release_fixtures

    reference = close.read_reference(folder / 'unsigned' / SYS)
    need(close.history.sha(reference) == close.CLOSE, 'Wrong build for parser replay')
    raw_map = (folder / 'MochaAud.map').read_bytes()
    map_sha = close.history.sha(build_close.canonical_map(compare_build, raw_map, reference))
    need(map_sha == identity['candidate_canonical_map_sha256'], 'Wrong canonical link map')
    pins = {'unsigned/' + SYS: close.CLOSE, 'MochaAud.map': close.history.sha(raw_map),
            'arm-layout.json': identity['candidate']['arm-layout.json']}
    tables, _ = compiled_tables(prior)
    field, releases = release_fixtures()
    packages = []
    for cat, files in sorted(releases.items()):
        original = package_result(files, tables['split'], reference)
        sub = package_result(files | {SYS: reference}, tables['split'], reference)
        a, b = original['package_checks'], sub['package_checks']
        need(a['verified_catalog'] and a['named_inf_and_sys'] and a['embedded_sys'] and not a['matches_close_repair']
             and b['verified_catalog'] and b['matches_close_repair'] and not b['named_inf_and_sys']
             and not b['embedded_sys'] and not b['public_anchor_checks'] and original['board']['matches_split']
             and sub['coverage_error'] == 'CAT does not cover final bytes: ' + SYS,
             'Unexpected published or substituted package result: ' + cat)
        if files is field:
            need(original['failed_package_checks'] == ['matches_close_repair'], 'Field package control changed')
        packages.append({'published': original, 'unsigned_close_with_original_cat_and_inf': sub})

    try:
        close.review(field, tables['split'], close.paired._references()[0])
    except ValueError as exc:
        need(str(exc) == 'Not the reviewed stream-close reference SYS', 'Wrong rejection for retired reference')
    else:
        raise ValueError('Retired split SYS accepted as a trusted reference')

    # Read resource spans from each rebuilt DSDT, not just the prior JSON's table label.
    close.pinned(*aml.PINS['decoder'])
    decoder = runpy.run_path(str(aml.PINS['decoder'][0]))
    need(decoder['IASL'] == aml.PINS['iasl'][0], 'Wrong disassembler')
    board, sets = {}, {}
    with TemporaryDirectory(prefix='mocha-close-return-dsdt-') as tmp:
        for name, full in sorted(tables.items()):
            work = Path(tmp) / name
            work.mkdir()
            ns = decoder['decode']('DSDT', full, work)['AUD0']
            spans, irq = ns['fixed_rw_base_length'], ns['level_high_exclusive_gsi']
            row = prior['tables'][name]
            need(spans == row['spans'] and irq == [row['gsi']], 'Decoded resources changed: ' + name)
            sets[name] = ([(int(a, 16), int(n, 16)) for a, n in spans], irq[0])
            board[name] = package_result(field | {SYS: reference}, full, reference)['board']
            need(board[name]['kind'] == name and board[name]['header_valid'] and
                 board[name]['matches_split'] == (name == 'split'), 'Wrong board decision: ' + name)

    replay = aml.run_parser(folder, True, pins, sets)
    need(set(replay) == set(board) == {'original', 'split', 'missing_high', 'low_claims_one_gpu_word'},
         'Incomplete parser controls')
    fields = ('cm_sha256', 'parser_status', 'attempted_maps', 'successful_maps', 'exact_unmaps', 'board_open_status')
    for name, row in replay.items():
        want = ('0x00000000', 14, 14, 14) if name == 'split' else ('0xc0000182', 0, 0, 0)
        need(tuple(row[k] for k in fields[1:5]) == want and
             all(row[k] == prior['linked_parser_matrix']['split'][name][k] for k in fields),
             'Parser or mapping cleanup changed: ' + name)
        board[name]['linked_parser'] = {k: row[k] for k in fields}
    return dict(schema='mocha-close-speaker-return-checks-v1', sys_sha256=close.CLOSE, sys_sip_sha256=close.profile(),
                canonical_map_sha256=map_sha, build_receipt_sha256=close.RECEIPT, table_receipt_sha256=close.paired.PAIR,
                distinct_retained_packages=len(packages), packages=packages, boards=board, retired_reference_rejected=True,
                scope='Retained public packages and compiled DSDT fixtures. Linked ARM code uses modeled Windows resources;',
                guest_code_integrity_evaluated=False, signed_close_package_observed=False,
                physical_endpoint_observed=False, audio_played=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('build', type=Path, help='checked unsigned scratch build with map and ARM layout')
    actions = cli.add_mutually_exclusive_group()
    actions.add_argument('--verify', action='store_true')
    actions.add_argument('--record', action='store_true', help='create the evidence file once')
    args = cli.parse_args()
    if args.record and RESULT.exists():
        cli.error('Evidence already exists; use --verify')
    data = json.dumps(measure(args.build), indent=2, sort_keys=True, allow_nan=False).encode('ascii') + bytes([10])
    if args.record:
        with RESULT.open('xb') as stream:
            stream.write(data)
    elif args.verify:
        need(RESULT.read_bytes() == data, 'Return comparison differs from saved evidence')
    else:
        sys.stdout.buffer.write(data)
        return
    print('PASS', close.history.sha(data), 'four published packages, four substitutions, four board parsers')


if __name__ == '__main__':
    main()
