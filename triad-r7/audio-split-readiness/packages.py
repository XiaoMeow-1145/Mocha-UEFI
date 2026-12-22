#!/usr/bin/python3 -B
"""Read the retained public Mocha speaker packages and check them against the split DSDT."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
TRIAD = Path(__file__).resolve().parents[1]
ROOT = TRIAD.parent
SPLIT_DIR = TRIAD / 'audio-car-split'
HISTORY = TRIAD / 'audio-release-intake'
INVENTORY_SHA = 'a4a6938b7d908671883c84a459dad951c621f9b0af73149ee9e479ec7de34e68'
VERIFIERS = {
    SPLIT_DIR / 'paired_return.py': 'e6bbe37fa84dd2c51eb7c45ef6c30c82155f95277747c1ff65941314d4911683',
    SPLIT_DIR / 'test_paired_return.py': 'f541ad8ea525d5352062f0e54c6a6c5a3fa62c7d8c84209968f4967d7c34d5ee',
    HISTORY / 'inventory.py': 'f0017bdef79b2e7e9c1d14701ce0a76cef80d9e5a2fe2bc24a2b5c7e379c4392',
}


def pinned(path, expected):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('Unexpected evidence digest for ' + str(path))
    return raw


def extra_loose(known, intake):
    """Select only local, co-located public CAT/INF/SYS names. No archive discovery."""
    names = {n.casefold() for n in intake.NAMES}
    extra = []
    partial = []
    build = ROOT / 'build'
    for directory, _, files in build.walk(follow_symlinks=False):
        present = names.intersection(n.casefold() for n in files)
        if not present:
            continue
        rel = directory.relative_to(ROOT).as_posix()
        if present != names:
            partial.append({'path': rel, 'missing': [n for n in intake.NAMES if n.casefold() not in present]})
        elif rel not in known:
            extra.append(({'kind': 'loose', 'path': rel}, intake.flat(directory, strict=False)))
    return sorted(extra, key=lambda item: item[0]['path']), sorted(partial, key=lambda item: item['path'])


def run() -> dict:
    for path, digest in VERIFIERS.items():
        pinned(path, digest)
    previous = json.loads(pinned(HISTORY / 'inventory.json', INVENTORY_SHA))
    sys.path[:0] = [str(SPLIT_DIR), str(HISTORY)]
    import paired_return as paired
    import inventory
    from test_paired_return import compiled_tables

    intake = paired.history
    cat, inf, sysname = intake.NAMES
    pair = json.loads(pinned(SPLIT_DIR / 'table-pair.json', paired.PAIR))
    tables, _ = compiled_tables(pair)
    split_sys, board_index = paired._references()
    boards = {kind: paired._board(table, board_index) for kind, table in sorted(tables.items())}
    for kind, board in boards.items():
        intake.require(board['kind'] == kind and board['header_valid'] and board['matches_split'] == (kind == 'split'),
                       'Full DSDT control failed: ' + kind)

    wim, _, _, _, _ = intake.baseline()
    retained, empty = inventory.enumerate_files(wim)
    expected_packages = {tuple(row['files'][n] for n in intake.NAMES) for row in previous['packages']}
    actual_packages = set()
    prior_sources = []
    for source, files in retained:
        key = tuple(intake.sha(files[n]) for n in intake.NAMES)
        prior_sources.append(dict(source, catalog_sha256=key[0], sys_sha256=key[2]))
        actual_packages.add(key)
    intake.require(prior_sources == previous['sources'] and empty == previous['archives_without_audio'] and
                   actual_packages == expected_packages, 'Retained releases differ from the published inventory')
    known = {source['path'] for source in prior_sources if source['kind'] == 'loose'}
    extras, partial = extra_loose(known, intake)

    triplets = {}
    sources = []
    for source, files in retained + extras:
        key = tuple(intake.sha(files[n]) for n in intake.NAMES)
        if key not in triplets:
            triplets[key] = files
        sources.append(dict(source, files=dict(zip(intake.NAMES, key))))
    copies = Counter(tuple(row['files'][n] for n in intake.NAMES) for row in sources)
    packages = []
    for key, files in sorted(triplets.items()):
        original = paired.review(files, tables['split'])
        # Retain the catalog's own INF so a failure on the split SYS is attributable to that member.
        substitution = paired.review({**files, sysname: split_sys}, tables['split'])
        intake.require(substitution['exact_split_link'] and substitution['board'] == boards['split'] and
                       original['board'] == boards['split'] and original['files'] == dict(zip(intake.NAMES, key)),
                       'Unexpected package or split board in the paired verifier')
        packages.append(dict(files=original['files'], copies=copies[key], driver_ver=original['driver_ver'],
                             sys_sip_sha256=original['sip_sha256'], catalog_signer_sha256=original['catalog_signer_sha256'],
                             exact_field_link=original['exact_field_link'], exact_split_link=original['exact_split_link'],
                             package_checks=original['package_checks'], failed_package_checks=original['failed_package_checks'],
                             coverage_error=original['coverage_error'],
                             field_anchor_offline_verification=original['field_anchor_offline_verification'],
                             paired_preflight_ok=original['paired_preflight_ok'],
                             unsigned_split_with_original_cat_and_inf=dict(
                                 named_inf_and_sys=substitution['package_checks']['named_inf_and_sys'],
                                 coverage_error=substitution['coverage_error'],
                                 embedded_sys=substitution['package_checks']['embedded_sys'],
                                 paired_preflight_ok=substitution['paired_preflight_ok'])))

    split_dir = ROOT / 'build/windows-triad-r7/audio-car-split-1/unsigned'
    split_inf = pinned(split_dir / inf, intake.field.INF)
    info = intake.field.pe_info(split_sys)
    return dict(schema='mocha-split-speaker-package-audit-v1',
                scope='Pinned historical loose/ZIP/WIM audio triplets plus same-directory MochaAud CAT/INF/SYS '
                      'names in the local project build tree. Host verification against compiled DSDT fixtures.',
                inventory_sha256=INVENTORY_SHA, prior_copies=len(retained), additional_loose_copies=len(extras),
                additional_loose_paths=[s['path'] for s, _ in extras], incomplete_loose_directories=partial,
                copies=len(sources), source_kinds=dict(Counter(s['kind'] for s in sources)),
                distinct_triplets=len(packages), duplicate_copies=len(sources) - len(packages),
                distinct_sys_sip_digests=len({p['sys_sip_sha256'] for p in packages}),
                sources=sources, archives_without_audio=empty, packages=packages,
                split_reference=dict(path=split_dir.relative_to(ROOT).as_posix(), sys_sha256=intake.sha(split_sys),
                                     sys_sip_sha256=info['sip'], sys_bytes=len(split_sys),
                                     embedded_signature_table=bool(info['cert'][1]), inf_sha256=intake.sha(split_inf)),
                board_pair_receipt_sha256=paired.PAIR, board_controls=boards,
                matching_split_packages=sum(p['exact_split_link'] for p in packages),
                catalogs_covering_split=len({p['files'][cat] for p in packages
                                             if p['unsigned_split_with_original_cat_and_inf']['named_inf_and_sys']}),
                paired_preflight_ok_packages=sum(p['paired_preflight_ok'] for p in packages),
                guest_code_integrity_evaluated=False, ready_for_device=False)


if __name__ == '__main__':
    print(json.dumps(run(), indent=2, sort_keys=True))
