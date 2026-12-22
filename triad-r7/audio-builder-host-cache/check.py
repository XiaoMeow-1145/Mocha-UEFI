#!/usr/bin/python3
"""Measure normal ARM32 Builder host discovery and check observed calls before receipt comparison."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent/'audio-path-decision'
sys.path.insert(0, str(PRIOR))
from evidence import FIELD, NOT_FOUND, SDK, builder_header, digest, dll, eq, host, hx, linked_fields, translate
from path_replay import SELECTED
from helper_replay import BuilderRun, DENIED, DEVICE, EMPTY, LOCAL, SCENARIOS, WAVE_ID
from route_bridge import LiveRoute

PATH_SHA = '98c15a82e171946934d70d80999ed4c1dacf1927171d8fd4287eb0d5b3b468ad'
SITES = {('get','local'):0x19d20, ('set','local'):0x19dc2,
         ('get','device'):0x19dee, ('set','device'):0x19f6a}
STEPS = {
    'empty':          ['get/local','get/device','set/device'],
    'empty-readonly': ['get/local','get/device','set/device'],
    'stale-readonly': ['get/local','set/local'],
    'typed-equal':    ['get/local','get/device'],
    'typed-stale':    ['get/local','set/local','get/device','set/device'],
}


def public_abi():
    specs = {'IPropertyStore': ('propsys.h', {5:'GetValue',6:'SetValue',7:'Commit'}),
             'IPartsList': ('devicetopology.h', {2:'Release',3:'GetCount',4:'GetPart'}),
             'IPart': ('devicetopology.h', {2:'Release',4:'GetLocalId',12:'GetTopologyObjects'}),
             'IDeviceTopology': ('devicetopology.h', {2:'Release',8:'GetDeviceId'})}
    hashes, slots = {}, {}
    for name, (file, expected) in specs.items():
        raw = (SDK/file).read_bytes()
        hashes[file] = digest(raw)
        table = raw.decode().split('typedef struct '+name+'Vtbl {',1)[1].split('} '+name+'Vtbl;',1)[0]
        methods = re.findall(r'STDMETHODCALLTYPE +[*]([A-Za-z0-9_]+)[)]', table)
        eq([methods[i] for i in expected],list(expected.values()),name+' public slots')
        slots[name] = {m:4*i for i,m in expected.items()}
    eq('#define STG_E_ACCESSDENIED _HRESULT_TYPEDEF_(0x80030005)' in (SDK/'winerror.h').read_text(),
       True,'ordinary structured-storage error')
    return dict(header_sha256=hashes, public_slot_offsets=slots, property_keys={
        'local':dict(fmtid=LOCAL,pid=1), 'device':dict(fmtid=DEVICE,pid=1)})


def check_row(row, label, cache, alternate, prior):
    route, mark = row['route'], row['markers']
    chosen = label == 'candidate' or alternate
    success = chosen and cache != 'stale-readonly'
    expected_hr = 0 if success else DENIED if chosen else NOT_FOUND
    eq((route['hresult'],route['non_null'],route['parts']),
       (hx(0 if chosen else NOT_FOUND),chosen,SELECTED if chosen else []),'new private result and order')
    eq((route['hresult'], route['non_null'], route['parts'], route['field_callback'], route['format_and_range_io'],
        route['proposal_hresult'], route['format_bool']),
       (prior['hresult'], prior['non_null'], prior['parts'], prior['field_callbacks'][0],
        [e['op'] for e in prior['io']], prior['proposal_hresults'][0], prior['predicates'][-1]['format_bool']),
       'fresh path against authenticated prior row (not an input to the calls)')
    eq((row['helper_hresult'],row['returned_part']), (hx(expected_hr),'Wave0' if success else None),
       'actual helper return and out IPart')
    eq(row['part_calls'], [['GetPart',0,'Wave0'], ['GetLocalId','Wave0',0], ['GetTopologyObject','Wave0','Wave'],
       ['GetDeviceId','Wave',WAVE_ID]] if chosen else [], 'public part calls in order')
    eq(row['helper_releases'], ['topology','list'] if success else ['topology','part','list'] if chosen else [],
       'transferred or released references')

    first, second, readonly = SCENARIOS[cache]
    start = {'local':list(first),'device':list(second)}
    wanted = {'local':['VT_UI4',0],'device':['VT_LPWSTR',WAVE_ID]}
    end = start.copy()
    ops = []
    for step in STEPS[cache] if chosen else []:
        method,k = step.split('/')
        vt,val = start[k] if method == 'get' else wanted[k]
        hr = DENIED if readonly and method == 'set' else 0
        ops.append(dict(call=method,key=k,vt=vt,value=val,hresult=hx(hr),site=hex(SITES[method,k])))
        if method == 'set' and not hr:
            end[k] = wanted[k]
    eq((row['store_before'],row['property_calls'],row['store_after']), (start,ops,end),
       'exact store reads, attempted writes, types, values, HRESULTs and resulting fixture state')
    for rva, count in {0x1b81e:1,0x19abc:1,0x19be2:int(not alternate),0x19be4:1,0x1a03e:1,
                       0x19c26:int(chosen),0x19c6a:int(chosen),0x19cae:int(chosen),0x19cf0:int(chosen),
                       0x19f70:int(success),0x19f82:int(not success)}.items():
        eq(mark.get(hex(rva),0), count, 'actual helper PC '+hex(rva))
    for rv in SITES.values():
        eq(mark.get(hex(rv),0),sum(op['site']==hex(rv) for op in ops),'observed stock property call '+hex(rv))
    eq((mark.get('0x19e04',0),mark.get('wcscmp',0)), (1,1) if cache in ('typed-equal','typed-stale') else (0,0),
       'held wide string comparison for existing typed strings only')


def measure():
    raw = (PRIOR/'receipt.json').read_bytes()
    eq(digest(raw), PATH_SHA, 'fixed prior route receipt')
    prior = json.loads(raw)
    lookup = {(r['image'],r['format']):r for r in prior['cases'] if r['scenario']=='connected'}
    mm,crt,builder,nt = [dll(n+'.dll') for n in ('MMDevAPI','msvcrt','AudioEndpointBuilder','ntdll')]
    dos, normal = translate(nt), builder_header(builder)
    full = host.complete(normal,48000)
    eq([digest(x) for x in (normal,full)], [prior['formats'][k]['sha256'] for k in ('short-pcm','stereo-48000')],
       'same normal PCM queries as authenticated route report')
    ports = FIELD['miniports']()
    ids = {k:p.identity for k,p in ports.items()}
    eq(ids, prior['images'], 'same field, exact control and candidate images')
    libraries = {k:v for k,v in FIELD['SHA'].items() if k.endswith('.dll')}
    eq(libraries, prior['os_members'], 'same pinned OS files')
    fields = {k:linked_fields(k,p) for k,p in ports.items()}
    eq(fields, prior['linked_filter_fields'], 'matching linked filter graph from each image')
    matrix = [(k,'empty',False) for k in ports] + [(k,'empty',True) for k in ports]
    matrix += [('candidate',k,False) for k in SCENARIOS if k != 'empty']
    rows = []
    for label, cache, alternate in matrix:
        def make_route(fmt):
            return LiveRoute(mm, crt, dos, ports[label], fields[label], fmt)
        fmt = 'stereo-48000' if alternate else 'short-pcm'
        data = BuilderRun(builder,crt,make_route,normal,cache,full if alternate else None).run()
        check_row(data, label, cache, alternate, lookup[label,fmt])
        rows.append(dict(image=label, mode='post-call-suffix' if alternate else 'complete-helper',
                         route_format=fmt, cache=cache, **data))
    eq((len(rows),sum(r['helper_hresult']==hx(0) for r in rows)), (10,7), 'helper matrix and positive returns')
    return dict(kind='arm32-15035-builder-pcm-host-cache-v1',
                original_helper=dict(entry='0x19abc', caller_bl='0x1b81e', route_blx='0x19be2',
                                     first_post_route='0x19be4', return_to_outer='0x1b822', tag=1),
                scope=dict(primary_route_from_helper_bytes=True, live_stock_returned_list=True,
                           com_address_space_bridge=True, connected_topology_and_store_modeled=True,
                           alternate_104byte_cases_post_call_controls_only=True, device_accessed=False,
                           registry_accessed=False, endpoint_state_measured=False, playback_attempted=False),
                os_members=libraries, images=ids, previous_route_receipt_sha256=PATH_SHA, abi=public_abi(),
                formats={k:prior['formats'][k] for k in ('short-pcm','stereo-48000')}, cases=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true', help='compare the newly measured and asserted report to the receipt')
    args = parser.parse_args()
    report = measure()
    if args.verify:
        eq(report, json.loads((HERE/'receipt.json').read_bytes()), 'fresh complete Builder report')
        print('PASS: 7 complete helper returns and 3 independent 48-kHz suffix controls; cache calls and returned parts match.')
    else:
        print(json.dumps(report,indent=2))
