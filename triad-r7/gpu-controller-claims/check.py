#!/usr/bin/python3
"""Check candidate exclusive controller intervals against current, offline field evidence."""
import argparse
import json
from pathlib import Path
import tempfile

from claims import Span, controls, review
from field import inputs, need
from native import measure

HERE = Path(__file__).resolve().parent


def build(w):
    claims, whole, field = inputs(w)
    native = measure(w)
    need((native['car_base'], native['pmc_base']) == (whole['CAR'].start, whole['PMC'].start)
         and native['clock_number'] in field['gpu_reset_ids'], 'native controller and packed DT disagree')
    projections = {name: review(s, claims) for name,s in whole.items()}
    for name,offset in native['car_words'].items():
        projections[name] = review(Span(whole['CAR'].start + offset, 4), claims)
    projections['gpu_clamp_word'] = review(Span(whole['PMC'].start + native['gpu_clamp_offset'], 4), claims)
    def owners(name, key):
        return {x['source'] for x in projections[name][key]}
    require_car = {'AUD0._CRS[0]', 'SDC3.CARS', 'touch.CAR'}
    need(owners('CAR','byte_overlaps') == require_car and projections['CAR']['covered_unique_bytes'] == 1280,
         'wrong complete CAR intersection')
    need(owners('PMC','byte_overlaps') == {'AUD0._CRS[1]'} and projections['PMC']['covered_unique_bytes'] == 4,
         'wrong complete PMC intersection')
    for name in native['car_words']:
        need(owners(name,'byte_overlaps') == {'AUD0._CRS[0]'} and projections[name]['covered_unique_bytes'] == 4 and
             owners(name,'same_page_only') == {'SDC3.CARS','touch.CAR'}, 'wrong per-word intersection: ' + name)
    need(projections['gpu_clamp_word']['classification'] == 'page_only' and
         owners('gpu_clamp_word','same_page_only') == {'AUD0._CRS[1]'} and
         projections['I2C5']['classification'] == 'no_listed_intersection', 'wrong clamp/I2C5 boundary')
    audio = field['drivers']['audio']['layout_replay']
    lo, hi = (int(x, 16) for x in audio['gpu_excluded_offsets_half_open'])
    need(sorted(native['car_words'].values()) == list(range(lo, hi, 4)) and hi - lo == 24,
         'replayed split does not exclude exactly the six original GPU words')
    car = next(c.span for c in claims if c.source == 'AUD0._CRS[0]')
    expected = [[hex(car.start), hex(lo)], [hex(car.start + hi), hex(car.length - hi)]]
    need(car.start == whole['CAR'].start and audio['car_required_bytes'] == car.length and
         audio['cases']['split_car']['car_raw_base_length'] == expected and
         audio['acpi_only_split_compatible'] is False, 'split proposal does not match the field claim')
    return claims, {'schema':'mocha-gpu-controller-claims/2',
                    'scope':'Field templates, conditional mapping requests and CPU-only audio layout replay; not OS allocations or operating state.',
                    'field':field, 'native':native, 'projections':projections, 'model_controls':controls(),
                    'access_granted':False, 'hardware_tested':False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true', help='create the verification receipt exclusively')
    mode.add_argument('--verify', action='store_true', help='compare to the saved receipt')
    p.add_argument('--region', nargs=2, metavar=('START','LENGTH'), type=lambda x:int(x,0),
                   help='also classify a proposed half-open range; no result grants access')
    args = p.parse_args()
    if args.record and args.region:
        p.error('record the standard receipt only')
    requested = Span(*args.region) if args.region else None
    with tempfile.TemporaryDirectory(prefix='mocha-claims-') as tmp:
        claims, report = build(Path(tmp))
    data = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
    saved = HERE/'receipt.json'
    if args.record:
        with saved.open('xb') as f:
            f.write(data)
    if args.verify:
        need(saved.read_bytes() == data, 'retained receipt differs')
    if requested:
        print(json.dumps({'classification':review(requested, claims),'access_granted':False}, indent=2))
    elif args.verify or args.record:
        print('PASS: six GPU CAR words overlap audio; intact and reordered audio layouts accepted, shortened and split layouts refused. PMC clamp shares a page only; no listed I2C5 intersection.')
    else:
        print(data.decode(), end='')


if __name__ == '__main__':
    main()
