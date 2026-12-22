#!/usr/bin/python3 -B
"""Re-run linked ARMNT checks without Windows, a device, or a boot image change."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
import access_replay
import build_split as b
import map_replay
import playback_replay

HERE = Path(__file__).resolve().parent
FIELD = HERE.parent
RECEIPT = HERE / 'verification.json'
PRIOR = {
    'gpu-controller-claims/receipt.json': '8c3910afadc8ece9a5c2c9198e2e3af6176fa2ae5fe76c9a45c3abdc0621401b',
    'audio-buffer-latch/lifecycle.json': '9043b1ca908aac7a73fbe7bae5f5773d9733df01f6a9fb84ed041a21425cb3aa',
    '2026-12-05-passive-state-origin-gpu.json': '7b2ccdd3a7f376e6350a16ce506480fb221e33fc6d3f2d213c2ba8446a915724',
}
NEW_SYS = 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05'
NEW_MAP = 'd12314cb75a4238920fe9c475bfdb72d223ffb63d09550dc9ab2f6bcaba94b90'
NEW_ABI = '74d009d2b3a0604a15824ad08c1a46086e424f790962840f4fca3a1ffa12f4ba'
INF = '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sha(path):
    return digest(path.read_bytes())


def load_prior():
    tables = {}
    for name, expected in PRIOR.items():
        raw = (FIELD / name).read_bytes()
        need(digest(raw) == expected, 'Unexpected historical input: ' + name)
        tables[name] = json.loads(raw)
    return tables


def measure():
    need(__debug__, 'Run with assertions enabled')
    prior = load_prior()
    claims = prior['gpu-controller-claims/receipt.json']
    field = prior['2026-12-05-passive-state-origin-gpu.json']
    lifecycle = prior['audio-buffer-latch/lifecycle.json']
    hw = field['observed']
    offsets = sorted(claims['native']['car_words'].values())
    need(offsets == list(range(0x280, 0x298, 4)) and claims['native']['car_base'] == 0x60006000
         and claims['native']['clock_number'] == 184 and claims['access_granted'] is False,
         'Historical X-bank identities differ')
    need(all(claims['projections'][name]['covered_unique_bytes'] == 4 and
             any(row['source'] == 'AUD0._CRS[0]' for row in claims['projections'][name]['byte_overlaps'])
             for name in claims['native']['car_words']), 'Missing AUD0 overlap for an X-bank word')
    need(hw['target'] == r'ACPI\MOCH0016' and hw['started'] == 'no' and hw['allocated'] == 'none'
         and field['interpretation']['problem_code_decimal'] == 28 and not field['interpretation']['hardware_draw_observed'],
         'Incorrect hardware observation')
    pins = {}
    for label, folder, hashes in [('latch', b.BASE, (b.BASE_SYS, b.BASE_MAP, b.BASE_LAYOUT)),
                                  ('split', b.DEST, (NEW_SYS, NEW_MAP, NEW_ABI))]:
        pins[label] = {name: sha(folder / name) for name in (b.PROGRAM, b.MAP, b.LAYOUT, b.INF)}
        need(list(pins[label].values()) == [*hashes, INF], 'Unexpected binary inputs: ' + label)
    previous = lifecycle['arms']['candidate']
    imports = b.imports(b.DEST)
    need(previous['sys_sha256'] == b.BASE_SYS and previous['resolved_imports'] == imports == b.imports(b.BASE)
         and sum(map(len, imports.values())) == 45, 'Target imports changed')
    maps = map_replay.replay(b.BASE, b.DEST)
    need(maps['candidate_excluded_raw_half_open'] == ['0x60006280','0x60006298'] and
         maps['old']['case_count'] == 5 and maps['new']['case_count'] == 75, 'Resource contract changed')
    cases = maps['new']['cases']
    malformed = [r for r in cases.values() if r['parser_status'] == '0xc0000182']
    need(len(malformed) == 52 and all(r['attempted_maps'] == 0 for r in malformed) and
         all(r['exact_unmaps'] == r['successful_maps'] for arm in ('old','new') for r in maps[arm]['cases'].values()),
         'Unbalanced cleanup or speculative mapping')
    access = access_replay.replay(b.DEST)
    valid = list(access['layouts'].values())
    bad = list(access['malformed_states'].values())
    need(access['mmio_model']['x_offsets'] == offsets and sum(r['x_bank_calls'] for r in valid) == 36 and
         all(not r['x_bank_mmio'] for r in valid) and len(bad) == 25 and
         all(not (r['accepted'] or r['mmio_reads'] or r['mmio_writes']) for r in bad), 'Access refused incorrectly')
    play = playback_replay.replay(b.BASE,b.DEST)
    traces = play['clocks_by_mapping']
    need(play['same_logical_CAR_sequence'] and traces == {'old':{'base':327},'split':{'base':137,'high':190}}
         and all(set(int(w,16) for w in row['offsets']).isdisjoint(offsets) for row in play['playback'].values()),
         'Split playback touched an excluded word or used the wrong mapping')
    need(play['playback']['common']['resume'] == '0x0' and
         play['playback']['lost-period-on-resume']['resume'] == '0xc0000186', 'Missing resume failure control')
    counts = {'resource_cases': sum(maps[a]['case_count'] for a in ('old','new')),
              'split_malformed_before_mapping': len(malformed),
              'split_map_failure_cases': sum(r['parser_status'] == '0xc000009a' for r in cases.values()),
              'accessor_calls': sum(r['calls'] for r in valid + bad),
              'refused_X_bank_calls': sum(r['x_bank_calls'] for r in valid),
              'malformed_state_calls': sum(r['calls'] for r in bad),
              'playback_pairs': play['playback_pairs'], 'buffer_lifecycle_pairs': play['buffer_lifecycle_pairs']}
    need(tuple(counts.values()) == (80,52,15,9996,36,1656,9,8), 'Missing test coverage')
    files = ('verify_split.py','map_replay.py','playback_replay.py','access_replay.py','overlay/stage.py',
             'overlay/resources.inc','overlay/car.c','../audio-buffer-latch/lifecycle.py','../audio-contract/replay.py')
    return dict(schema='mocha-audio-split-linked-v1', counts=counts, driver_artifacts=pins,
                source_sha256={name:sha(HERE / name) for name in files}, historical_inputs=PRIOR,
                context=dict(raw_car_base='0x60006000', gpu_word_offsets=[hex(o) for o in offsets],
                             latest_referenced_gpu_target=hw['target'], field_problem_code=28,
                             field_assigned_resources=hw['allocated'], field_gpu_started=False,
                             field_gpu_render_observed=False, field_image_sha256=field['same_session']['host_image_sha256'],
                             target_imports=imports, import_evidence=lifecycle['target']),
                resource_replay=maps, accessor_replay=access, playback_replay=play,
                scope=dict(physical_device_run=False, windows_pnp_grant_tested=False, stereo_output_measured=False,
                           gpu_power_or_render_tested=False, cpu_scheduling_tested=False, candidate_signed=False,
                           boot_image_changed=False, ready_for_device=False))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--record', action='store_true', help='create the receipt without replacing an existing file')
    mode.add_argument('--verify', action='store_true', help='byte-compare a fresh measurement')
    args=p.parse_args()
    result=measure()
    text=(json.dumps(result, indent=2, sort_keys=True)+'\n').encode('ascii')
    if args.record:
        with RECEIPT.open('xb') as stream:
            stream.write(text)
    else:
        need(text == RECEIPT.read_bytes(), 'Fresh replay differs from verification.json')
    print('Recorded' if args.record else 'Verified', digest(text), result['counts'])


if __name__ == '__main__':
    main()
