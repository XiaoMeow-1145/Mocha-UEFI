#!/usr/bin/python3 -B
"""Replay format discovery and running DMA protection on both private ARMNT links."""
import argparse
import json
from pathlib import Path
import sys
from zipfile import ZipFile

sys.dont_write_bytecode = True
import build

HERE, ROOT = build.HERE, build.ROOT
SYS, INF, CAT = ('MochaAud.' + s for s in ('sys', 'inf', 'cat'))
NEW_SYS = '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35'
NEW_MAP = '5103ce7b3b469a5eeafdfc35513fe3265b5c5a3a4e5a64cf6f8e23ba5adc29f6'
GUARD_PIN = '4fa688b3d592087242e33123653a4eac1f1bb3425686acc29ffd1f38d06bb9d8'
PATCH_PIN = '9d2da673c76ac67d854e21b013413d44c71e809f2491f5a8618017b4b59bd362'
RECEIPT = HERE / 'comparison.json'


def release_coverage(field, arms):
    # Keep both named members and their original CAT for the positive control.
    assert build.digest(field.RELEASE) == field.RELEASE_SHA
    with ZipFile(field.RELEASE) as z:
        cat, inf, signed = (field.member(z, 'drivers/audio/' + n) for n in (CAT, INF, SYS))
    expected_cat = 'c4062af6104a2d5475a626c6ce83bd78b415f6070c7c5f6ffe5567f802746cf9'
    assert (field.sha(cat), field.sha(inf), field.sha(signed)) == (expected_cat, field.INF, field.SIGNED)
    positive = field.ctl.catalog_members(cat, {INF: inf, SYS: signed}, local_names=True)['members']
    assert positive[SYS]['digest'] == field.SIP and positive[INF]['digest'] == field.INF
    outcomes = {}
    for name, (folder, _, _) in arms.items():
        raw = (folder / 'unsigned' / SYS).read_bytes()
        info = field.pe_info(raw)
        assert info['cert'] == (0, 0) and (folder / 'unsigned' / INF).read_bytes() == inf
        assert info['sip'] != positive[SYS]['digest']
        try:
            field.ctl.catalog_members(cat, {INF: inf, SYS: raw}, local_names=True)
        except ValueError as e:
            if str(e) != 'CAT does not cover final bytes: ' + SYS:
                raise
        else:
            raise ValueError(name + ': unchanged field CAT unexpectedly accepted the SYS')
        outcomes[name] = dict(sip_sha256=info['sip'], embedded_certificate=False, field_CAT_covers_SYS=False)
    return dict(field_cat_sha256=expected_cat, published_sys_covered=True, published_named_members=positive,
                results=outcomes, target_code_integrity_evaluated=False)


def measure():
    if not __debug__:
        raise ValueError('Run without -O; model assertions are required.')
    assert build.digest(HERE / 'cleanup.patch') == PATCH_PIN
    guard = build.module('latch_guard', HERE.parent / 'audio-release-intake/guard.py', GUARD_PIN)
    base = guard.base
    for rel, pin in guard.PINS.items():
        base.read(rel, pin)
    sys.path[:0] = [str(ROOT / p) for p in (base.CONTRACT, base.HOST, base.TESTS)]
    mod = guard.coupled_module()
    arms = {'prior': (build.BASE, build.BASE_SYS, build.BASE_MAP), 'fixed': (build.DEST, NEW_SYS, NEW_MAP)}
    reports = {k: build.read_build(v[0]) for k, v in arms.items()}
    baseline, fixed = (r['sources'] for r in reports.values())
    assert baseline.keys() == fixed.keys()
    delta = {k: dict(prior=baseline[k]['sha256'], fixed=fixed[k]['sha256']) for k in sorted(baseline) if baseline[k] != fixed[k]}
    assert list(delta) == build.CHANGES
    host_sha = base.stream_hash(base.WIM, '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178')
    reader_sha = base.stream_hash(base.WIMTOOL, '89a80fe9be984b48056f273d97ab675ba4cd3df4246edc697836cfa0414e2f36')
    mm, crt, builder, ntdll = (mod.dll(n) for n in guard.HOST_NAMES)
    images = mm, crt, mod.builder_header(builder), mod.translate(ntdll)
    results = {}
    for name, (folder, sys_sha, map_sha) in arms.items():
        report = reports[name]
        assert (report['sys_sha256'], report['map_sha256'], build.digest(folder/'arm-layout.json')) == (sys_sha, map_sha, build.LAYOUT)
        port = guard.port_for(mod, (folder / 'unsigned' / SYS).read_bytes(), (folder/'MochaAud.map').read_bytes(), field=False)
        discovery = guard.discovery(mod, images, port, 'guarded-candidate')  # Both links defer the short PCM header.
        monitor = {case: guard.monitor(folder, port, True, rate) for case, rate in
                   [('healthy', guard.NOMINAL), ('post-RUN-stall', 0), ('post-RUN-slow', 176400)]}
        results[name] = dict(directory=folder.relative_to(ROOT).as_posix(), sys_sha256=sys_sha, map_sha256=map_sha,
                             build_sha256=build.digest(folder/'build.json'), entries=port.identity, discovery=discovery, monitor=monitor)
    for test in ('discovery', 'monitor'):
        assert results['prior'][test] == results['fixed'][test], 'Changed pre-free behavior: ' + test
    return dict(scope='Same-link PCM discovery, pre-free RUN monitoring and CAT member comparison', links=results,
                counts=dict(private_links=2, discovery_calls=6, monitor_cases=6, unchanged_CAT_controls=3),
                source_delta=delta, arm_layout_sha256=build.LAYOUT, cleanup_patch_sha256=PATCH_PIN,
                host=dict(wim=base.WIM, wim_sha256=host_sha, index=1, reader_sha256=reader_sha,
                          dll_sha256={n: mod.SHA[n] for n in guard.HOST_NAMES}, short_header_sha256=base.digest(images[2])),
                release=release_coverage(mod.field, arms), replay_helper_sha256=GUARD_PIN,
                limits=['The Windows format method and the property callback execute ARM instructions. The board code runs over modeled DMA and amplifier registers.',
                        'A true short query means format-range discovery, not that an endpoint exists or sound was played.',
                        'No signing, media change, device access or target trust decision. The ownership/latched-fault tests are separate.'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--record', action='store_true')
    group.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = measure()
    text = json.dumps(result, ensure_ascii=True, indent=2, sort_keys=True) + '\n'
    if args.verify:
        if RECEIPT.read_text('ascii') != text:
            raise SystemExit('Fresh measurements differ from comparison.json')
        print('Verified:', result['counts'])
    elif args.record:
        with RECEIPT.open('x', encoding='ascii') as f:
            f.write(text)
        print('Recorded:', result['counts'])
    else:
        print(text, end='')
