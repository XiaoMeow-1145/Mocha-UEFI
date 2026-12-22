#!/usr/bin/python3 -B
"""Compare the exact buffer-latch repair to the enumerated public speaker packages."""
import argparse
from collections import Counter
import json
import sys

sys.dont_write_bytecode = True
import build
from compare_links import NEW_MAP, NEW_SYS

HISTORY = build.HERE.parent / 'audio-release-intake'
PINS = {'inventory.py': 'f0017bdef79b2e7e9c1d14701ce0a76cef80d9e5a2fe2bc24a2b5c7e379c4392',
        'intake.py': '40670bb1d2cdfc72b2b42e6168f587f91e04bd06cbe61656f478178827c5e2d9',
        'inventory.json': 'a4a6938b7d908671883c84a459dad951c621f9b0af73149ee9e479ec7de34e68'}
FIXED_SIP = '911b807bbe1e5ad820134cc4a50240da9335fc9e41cad84d1db4cec4b982cfe3'
RECEIPT = build.HERE / 'released-links.json'


def measure():
    for name, digest in PINS.items():
        build.need(build.digest(HISTORY / name) == digest, 'Unexpected historical input: ' + name)
    sys.path.insert(0, str(HISTORY))
    import inventory as inv
    from intake import same_link, verify_catalog_signature
    cat, inf, sysname = inv.NAMES
    report = build.read_build(build.DEST)
    raw = (build.DEST / 'unsigned' / sysname).read_bytes()
    meta = inv.field.pe_info(raw)
    build.need((report['sys_sha256'], report['map_sha256'], meta['sip'], meta['cert']) ==
               (NEW_SYS, NEW_MAP, FIXED_SIP, (0, 0)), 'Unexpected buffer-latch link')
    build.need(build.digest(build.DEST / 'unsigned' / inf) == inv.field.INF, 'Private INF changed')
    history = json.loads((HISTORY / 'inventory.json').read_bytes())
    field_files, _, _, field_plain, _ = inv.baseline()
    build.need(same_link(field_files[sysname], field_plain), 'Original signed/plain positive control failed')
    sources, empty = inv.enumerate_files(field_files)
    source_ids = [dict(**src, catalog_sha256=inv.sha(files[cat]), sys_sha256=inv.sha(files[sysname]))
                  for src, files in sources]
    build.need(source_ids == history['sources'] and empty == history['archives_without_audio'], 'Release scope changed')
    names = inv.NAMES
    expected = {tuple(row['files'][n] for n in names): row for row in history['packages']}
    counts = Counter(tuple(inv.sha(files[n]) for n in names) for _, files in sources)
    build.need(len(sources) == 11 and len(counts) == 4 and counts.keys() == expected.keys(), 'Triplet mismatch')
    rows = {}
    for _, files in sources:
        key = tuple(inv.sha(files[n]) for n in names)
        if key in rows:
            continue
        signature = verify_catalog_signature(files[cat])
        build.need(signature['status'] == 'verified' and signature['ctl_content_sha256'] ==
                   expected[key]['catalog_ctl_content_sha256'], 'Original catalog signature mismatch')
        ctl = inv.field.ctl.catalog_members
        members = ctl(files[cat], {inf: files[inf], sysname: files[sysname]}, local_names=True)['members']
        signed_sip = inv.field.pe_info(files[sysname])['sip']
        build.need(members[inf]['digest'] == key[1] and members[sysname]['digest'] == signed_sip ==
                   expected[key]['sip_sha256'], 'Original member coverage failed')
        build.need(not same_link(files[sysname], raw) and signed_sip != FIXED_SIP, 'A release matches the new repair')
        try:
            # Keep that catalog's own INF: a rejection must specifically name the substituted SYS.
            ctl(files[cat], {inf: files[inf], sysname: raw}, local_names=True)
        except ValueError as exc:
            build.need(str(exc) == 'CAT does not cover final bytes: ' + sysname, 'Unexpected failure: ' + str(exc))
        else:
            raise ValueError('A checked release catalog covers the repaired SYS')
        rows[key] = dict(copies=counts[key], cat_sha256=key[0], inf_sha256=key[1], sys_sha256=key[2],
                         original_sys_sip=signed_sip, original_catalog_signature_verified=True,
                         original_named_pair_covered=True, published_program_matches_repair=False,
                         catalog_covers_repair=False)
    return dict(scope='Only the previously enumerated host-side audio release copies; no external publisher search.',
                inventory_sha256=PINS['inventory.json'], sources=history['source_kinds'],
                fixed_sys_sha256=NEW_SYS, fixed_sip_sha256=FIXED_SIP, signed_plain_positive_control=True,
                releases=[rows[k] for k in sorted(rows)], copies=len(sources), distinct_triplets=len(rows),
                signed_matches=0, catalogs_covering_new_link=0, target_policy_or_loading_tested=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--record', action='store_true')
    modes.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    data = measure()
    text = json.dumps(data, indent=2, sort_keys=True) + '\n'
    if args.record:
        with RECEIPT.open('x', encoding='ascii') as f:
            f.write(text)
    elif args.verify:
        build.need(RECEIPT.read_bytes() == text.encode('ascii'), 'Release comparison receipt differs')
    else:
        print(text, end='')
        return
    print('11 audio copies; four intact catalog pairs; no signed-program match or catalog coverage for the new link.')


if __name__ == '__main__':
    main()
