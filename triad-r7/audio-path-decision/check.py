#!/usr/bin/python3
"""Replay a fixed, valid 15035 render route; check semantics before comparing the receipt."""
import argparse
import json
import sys

sys.dont_write_bytecode = True
from evidence import FIELD, HERE, NOT_FOUND, builder_header, digest, dll, eq, host, hx, layouts, linked_fields, translate
from path_replay import PathReplay, SELECTED

OK, ABSENT = hx(0), hx(NOT_FOUND)
CASES = [('connected','short-pcm'), ('no-bridge-peer','short-pcm'), ('no-host','short-pcm'),
         ('non-software-host','short-pcm'), ('connected','stereo-48000'), ('connected','stereo-44100')]


def check_case(row, image, scenario, case, fmt, old):
    connected = scenario == 'connected'
    defer = connected and image == 'candidate' and case == 'short-pcm'
    chosen = connected and (defer or case == 'stereo-48000')
    eq((row['hresult'],row['non_null'],row['parts']),
       (OK if chosen else ABSENT, chosen, SELECTED if chosen else []),'private route result')
    has_wave = scenario not in ('no-bridge-peer','no-host')
    visits = [['Endpoint',1],['Topology',2]]
    if scenario != 'no-bridge-peer': visits += [['Wave',1 if scenario == 'no-host' else 2]]
    eq(row['topology_visits'],visits,'normal connector enumeration')
    topo_type = 1 if scenario == 'no-bridge-peer' else 4
    pairs = [('Topology0',topo_type,ABSENT,0,'0x12208')]
    if has_wave:
        pairs += [('Wave0',3 if connected else 1,OK if connected else ABSENT,
                   int(chosen),'0x127f8' if chosen else '0x12208')]
    eq([(d['part'],d['connector_type'],d['predicate_hresult'],d['consumer_bool'],d['branch_rva'])
        for d in row['predicates']],pairs,'actual predicates and branch directions')
    eq([p['initial_bool'] for p in row['predicates']],[0]*len(pairs),'fresh predicate value')
    conn = [['Endpoint0','GetConnectedTo','Topology1'],['Topology0','IsConnected',scenario!='no-bridge-peer']]
    if scenario!='no-bridge-peer': conn += [['Topology0','GetConnectedTo','Wave1']]
    if has_wave and not chosen: conn += [['Wave0','IsConnected',False]]
    eq(row['connection_calls'],conn,'peer continuation only on a rejected connector')
    segments = [p[0] for p in row['signal_paths']]
    eq(segments,['Topology']+(['Wave'] if has_wave else [])+(['Topology'] if chosen else []),
       'supplied filter segments visited by walker')
    eq(row['visits']['0x11b34'],1+int(scenario!='no-bridge-peer'),'walker recursion')
    eq(row['visits']['0x22860'],int(connected),'format activation reached')
    eq(row['visits']['0x229f8'],int(defer),'range matcher reached')
    eq(row['visits']['0x127f8'],int(chosen),'positive branch')
    eq(row['visits']['0x1e680'],2*int(chosen),'native segment-list collection')
    if not connected:
        eq((row['field_callbacks'], row['io'],row['proposal_hresults'],row['io_hresults'],
            [d for d in row['predicates'] if 'format_hresult' in d]), ([],[],[],[],[]),'no format call')
        return
    expected_nt = hx(0xc00000bb if defer else 0 if chosen else 0xc0000272)
    proposal_hr = hx(0x80070032 if defer else 0 if chosen else 0x80070491)
    cb, = row['field_callbacks']
    eq((cb['ntstatus'], cb['format_sha256'],cb['value_size_after']), (expected_nt,digest(fmt),len(fmt)),
       'registered miniport callback')
    pred = row['predicates'][-1]
    eq((pred['format_hresult'],pred['format_bool'],row['proposal_hresults']), (OK,int(chosen),[proposal_hr]),
       'proposal status, format HRESULT and output BOOL are distinct')
    eq([e['op'] for e in row['io']], [host.P]+([host.RSIZE,host.RDATA] if defer else []),'property sequence')
    eq(row['declared_range_matches'],[[0,1]] if defer else [],'range fallback outcome')
    # Previous receipt is only a cross-check; no callback/BOOL/route result is supplied by it.
    eq((cb,row['io'],row['io_hresults'],row['range_memcmp_calls'],pred['format_hresult'],pred['format_bool']),
       (old['callback'],old['io'],old['io_hresults'],old['memcmp_calls'],hx(old['method_hresult']),int(old['supported'])),
       'independent field format receipt')


def measure():
    mm,crt,builder = [dll(s) for s in ('MMDevAPI.dll','msvcrt.dll','AudioEndpointBuilder.dll')]
    abi = layouts(mm,builder)
    short = builder_header(builder)
    fmts = {'short-pcm':short,'stereo-48000':host.complete(short,48000),'stereo-44100':host.complete(short,44100)}
    dos = translate(dll('ntdll.dll'))
    ports = FIELD['miniports']()
    fields = {label:linked_fields(label,p) for label,p in ports.items()}
    old_raw = (HERE.parent/'audio-field-decision/receipt.json').read_bytes()
    old = json.loads(old_raw)
    prior = {(r['image'],r['case']):r for r in old['cases']}
    images = {label:p.identity for label,p in ports.items()}
    eq(images,old['images'],'same signed/control/candidate as the previous receipt')
    rows = []
    for label,port in ports.items():
        for scenario,case in CASES:
            run = PathReplay(mm,crt,dos,fmts[case],port,fields[label],scenario)
            data = run.run_path()
            data['connector_flow_type'] = run.pinvals
            check_case(data,label,scenario,case,fmts[case],prior[label,case])
            rows.append(dict(image=label,scenario=scenario,format=case,**data))
    eq((len(rows),sum(r['non_null'] for r in rows)),(18,4),'matrix cardinality')
    return dict(kind='arm32-15035-stock-render-path-with-fixed-com-topology-v1',
                scope=dict(private_route_and_predicate_executed=True,returned_parts_list_native=True,
                           format_handler_and_matcher_executed_when_reached=True,
                           endpoint_activation_peer_and_filter_segment_lists_modeled=True,
                           portcls_dispatch_and_range_io_modeled=True,
                           endpoint_state_observed=False,stream_opened=False,device_accessed=False),
                os_members={k:v for k,v in FIELD['SHA'].items() if k.endswith('.dll')}, images=images,
                previous_field_receipt_sha256=digest(old_raw), abi=abi, linked_filter_fields=fields,
                formats={s:dict(size=len(b),sha256=digest(b),hex=b.hex()) for s,b in fmts.items()}, cases=rows)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--verify',action='store_true',help='compare a fresh, asserted matrix with receipt.json')
    args = ap.parse_args()
    report = measure()
    if args.verify:
        eq(report,json.loads((HERE/'receipt.json').read_bytes()),'saved path matrix')
        print('PASS: 18 stock route returns; 4 six-part lists, 14 NOT_FOUND/NULL. No device, endpoint state or playback.')
    else:
        print(json.dumps(report,indent=2))
