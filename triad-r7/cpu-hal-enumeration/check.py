#!/usr/bin/python3
"""Execute normal processor enumeration on field and controlled Mocha 15035 inputs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
import field_inputs
import hal
import selector
import tables

HERE = Path(__file__).resolve().parent
RECEIPT = HERE/'receipt.json'


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return sha256(data).hexdigest()


def variant(source, order, off, label):
    # Retain the exact board GICCs; vary only descriptor order and Enabled bits.
    need(sorted(order) == list(range(4)), 'not a permutation')
    original = source.data; data = bytearray(original[:44])
    for uid in order:
        row = bytearray(original[44+76*uid:44+76*(uid+1)])
        need(row[:2] == bytes((11,76)) and struct.unpack_from('<II',row,8) == (uid,1), 'not a held GICC')
        if uid in off:
            row[12] &= 0xfe
        data.extend(row)
    data.extend(original[44+4*76:]); data[9] = 0; data[9] = (-sum(data)) & 255
    return tables.Table(bytes(data), sha(data), 'Synthetic valid control, from candidate_four: '+label, source.sources)


def verify_case(name, raw_hal, case, expected_uids):
    data = case.data; count = (len(data)-44-24)//76
    expectation = {}
    for i in range(count):
        at = 44 + i*76
        iface, uid, flags, _version, gsiv, pa = struct.unpack_from('<IIIIIQ', data, at+4)
        mpidr, = struct.unpack_from('<Q', data, at+68)
        if flags & 1:
            expectation[uid] = (iface, uid, mpidr, pa, gsiv)
    result = hal.consume(raw_hal, data)
    need((result['descriptor_count'], result['enabled_count'], result['count_status'], result['fill_status']) ==
         (count, len(expectation), 0, 0), 'unexpected stock enumeration counts: '+name)
    need(result['count_gicc_offsets'] == result['fill_gicc_offsets'] == [44 + 76*i for i in range(count)],
         'HAL did not walk every GICC on both passes')
    rows = result['rows']; uids = [r['uid'] for r in rows]
    need(uids == expected_uids and set(uids) == set(expectation), 'unexpected post-fill ordering: '+name)
    for r in rows:
        need(tuple(r[k] for k in ('interface','uid','mpidr','parked_address','performance_gsiv')) == expectation[r['uid']],
             'GICC/stock record values differ')
    need(len({r['mapped_va'] for r in rows}) == len(rows), 'unexpected page mapping')
    selections = selector.check_slots(raw_hal, result, range(5))
    for sel in selections:
        idx = sel['index']
        expected = 'outside_capacity' if idx >= count else 'no_parked_address' if idx >= len(rows) else 'selected_before_copy'
        need(sel['result'] == expected, 'stock selector disagrees: '+name)
        sel['uid_in_selected_record'] = rows[idx]['uid'] if sel['result'] == 'selected_before_copy' else None
    return dict(madt_sha256=case.sha256, bytes=len(data), provenance=case.provenance, sources=case.sources,
                enumeration=result, post_fill_selector=selections)


def measure():
    raw, releases = field_inputs.load(); cases = tables.load_cases(); base = cases['candidate_four']
    cases['gap_uid1'] = variant(base, [0,1,2,3], {1}, 'UID 1 disabled, published row order unchanged.')
    cases['bsp_last_gap'] = variant(base, [2,1,3,0], {1,3}, 'order 2,1,3,0 with UID 1 and 3 disabled.')
    order = dict(field_single=[0], candidate_four=[0,1,2,3], host_four=[0,1,2,3],
                 disabled_secondaries=[0], gap_uid1=[0,2,3], bsp_last_gap=[0,2])
    need(set(cases)==set(order), 'unexpected test inventory')
    tests = {k:verify_case(k, raw, case, order[k]) for k,case in cases.items()}
    enabled = tests['candidate_four']['enumeration']; disabled = tests['disabled_secondaries']['enumeration']
    need(enabled['rows'][0] == disabled['rows'][0] and disabled['table_hex'][112:] == '00'*(3*56), 'unexpected disabled tail')
    need(tests['gap_uid1']['post_fill_selector'][1]['uid_in_selected_record'] == 2, 'slot/UID distinction lost')
    late = tests['bsp_last_gap']['enumeration']
    need(late['populated_gicc_offsets'] == [44,272] and late['rows'][0]['mapped_va'] > late['rows'][1]['mapped_va'],
         'BSP-last ordering control did not exercise the final rearrangement')
    return dict(schema='mocha-15035-hal-enumeration/1', releases=releases, cases=tests,
                sources_sha256={n:sha((HERE/n).read_bytes()) for n in ('check.py','field_inputs.py','hal.py','selector.py','tables.py')},
                selector_capacity='first-pass descriptor count, not observed later runtime capacity',
                full_kernel_startup=False, ap_observed_running=None, windows_scheduled_four=None, physical_experiment=False)


def main():
    p=argparse.ArgumentParser(description=__doc__); mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--record',action='store_true'); mode.add_argument('--verify',action='store_true'); opt=p.parse_args()
    facts=measure(); data=(json.dumps(facts,sort_keys=True,indent=2)+'\n').encode('utf-8')
    if opt.record:
        with RECEIPT.open('xb') as stream: stream.write(data)
    else:
        need(data == RECEIPT.read_bytes(), 'CPU discovery receipt differs')
    for k,v in facts['cases'].items():
        e=v['enumeration']; print(k,e['descriptor_count'],e['enabled_count'],[r['uid'] for r in e['rows']])
    print('30 selection checks; no AP started. Receipt SHA-256:',sha(data))


if __name__=='__main__':
    main()
