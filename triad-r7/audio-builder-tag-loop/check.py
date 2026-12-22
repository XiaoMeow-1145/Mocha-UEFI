#!/usr/bin/python3
"""Run the stock ARM32 15035 endpoint host-selection loop. No OS boot, device or playback."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
from loop import TAGS, TagLoop
from tag_routes import TagRoute
from downstream import check as downstream_check
from evidence import FIELD, NOT_FOUND, builder_header, digest, eq, host, hx, linked_fields, translate
from helper_replay import DENIED
from inputs import Image, SHA, WIM
from path_replay import SELECTED
sys.path.insert(0, str(HERE.parent / 'audio-field-playback'))
from host_bridge import LivePort, images
from playback import NORMAL, SHORT, Session

DLLS = ('AudioEndpointBuilder.dll', 'MMDevAPI.dll', 'msvcrt.dll', 'ntdll.dll')
IMAGE_PINS = {
    'audio-presence-1': ('1e5bb8737d974a9605e78ad81b6ef26588799779839699d1f22ca2f2799c981d',
                        '8e0ef5a7ad7b070bebf8eadb1dec1668b59d25c7d690a2a11d68fd3f9775e355'),
    'audio-host-path-1': ('b2718f1448a46bf01949e75b8da5839b7f30e4e216a8eee24540e89e1fb86931',
                          'd3ca4c7af415573f369c5ce79a41445f9c27bae18b488e8f6df982f0321ffaa3'),
    'audio-host-path-2': ('79aba4c268166f93c5be8091edf71b562d126641827d1041c29a4df8a653e3ff',
                          '2d438ddbc45588db811ded12252c5c5f40806c37a7ed8ce62e6b422304388d48')}
PRIOR_SHA = '1fe18606a98d8200a2d1b2c4de76199662084246de567d4a1fd7e29c8fdea392'
FIELD_SHA = 'a8facf9a579288199fe34521a1eeb56a89f3030bc468b246b3e775e4df370539'
ZERO = dict(new_stream_calls=0, signal_count=0, serial_frames=0, amp_samples={'left':0, 'right':0})
CASES = (('signed','connected','empty'), ('control','connected','empty'), ('candidate','connected','empty'),
         ('signed','no-bridge-peer','empty'), ('control','no-bridge-peer','empty'),
         ('candidate','no-bridge-peer','typed-equal'), ('candidate','connected','stale-readonly'),
         ('candidate','connected','empty-readonly'))


class TagSession(Session):
    # Acceptance guard only. The submitted data comes from the running Builder, not this tuple.
    proposal_formats = tuple(SHORT[:32] + struct.pack('<I', tag) + SHORT[36:] for tag in TAGS)


def packaged(signed):
    media = runpy.run_path(str(ROOT / 'windows-desktop/touch-pe/media.py'))
    read, sha = media['wim_file'], media['sha']
    prior = {n:read(WIM, 'Windows/System32/'+n) for n in DLLS}
    out, members = {}, {}
    for name, (image_sha, wim_sha) in IMAGE_PINS.items():
        stem = 'passive-'+name
        img = ROOT/'build/windows-triad-r7'/('ram-'+stem)/('mocha-triad-'+stem+'.img')
        eq((img.stat().st_size, sha(img)), (269516800, image_sha), name+' regular image')
        with tempfile.TemporaryDirectory() as tmp:
            wim = Path(tmp)/'member.wim'
            media['copy_wim'](media['fat_volume'](img,968704), wim)
            eq(sha(wim), wim_sha, name+' packed boot.wim')
            index = media['wim_index'](wim)
            found = {n:read(wim, 'Windows/System32/'+n) for n in DLLS}
            eq(all(found[n] == prior[n] and digest(found[n]) == SHA[n] for n in DLLS), True,
               name+' four exact desktop system members')
            driver = read(wim, 'MochaTriad/Drivers/Audio/MochaAud.sys')
            eq(driver == signed, True, name+' exact archived field-signed driver')
            if not members:
                members = {n:Image(n, found[n]) for n in DLLS}  # execute library bytes from field RAM artifact
            out[name] = dict(image_sha256=image_sha, wim_sha256=wim_sha, index=index,
                             files={n:dict(bytes=len(v), sha256=digest(v)) for n,v in {**found,'MochaAud.sys':driver}.items()})
    return members, out


def load_pinned(path, sha):
    raw = path.read_bytes()
    eq(digest(raw), sha, path.name+' prior observation')
    return json.loads(raw)


def case(label, graph, cache, files, libs, dos, normal, previous):
    raw, link, ref, fields = files
    b, mm, crt, _ = (libs[n] for n in DLLS)
    session = TagSession(label, raw, link)
    try:
        port = LivePort(session, ref)
        eq(session.counters(), ZERO, 'fresh initialized driver has no playback')
        make = lambda fmt: TagRoute(mm, crt, dos, port, fields, fmt, graph)
        row = TagLoop(b, crt, make, normal, cache).run_loop()
        eq((session.counters(), session.stream, session.played), (ZERO, 0, False), 'discovery did not open a stream')
        row.update(image=label, graph=graph, cache=cache, registration=port.identity,
                   submissions=port.events, discovery_counters=session.counters())
    finally:
        session.close()
    eq(session.closed, True, 'PortCls references and modeled resources released')
    present, retained = graph=='connected', None
    connected_calls = []
    for iteration in row['attempts']:
        tag, route = iteration['tag'], iteration['route']
        primary = present and label=='candidate' and tag==1
        eq((route['tag'], route['hresult'], route['non_null'], route['parts']),
           (f'0x{tag:04x}', hx(0 if primary else NOT_FOUND), primary, SELECTED if primary else []), 'native route')
        ops = [host.P, host.RSIZE, host.RDATA] if primary else [host.P] if present else []
        eq((route['format_hresult'], route['format_bool'], route['format_and_range_io']),
           (hx(0) if present else None, int(primary) if present else None, ops), 'format and linked range decisions')
        cb = route['field_callback']
        if present:
            status = '0xc00000bb' if primary else '0xc0000272'
            eq((cb['ntstatus'], cb['value_size_after'], cb['format_sha256'], route['proposal_hresult']),
               (status, 64, iteration['format_sha256'], '0x80070032' if primary else '0x80070491'), 'registered callback')
            connected_calls.append((port.identity['wave_object'], 0, 64, iteration['format_sha256'], status))
        else:
            eq((cb,route['proposal_hresult'],route['io']), (None,None,[]), 'no-peer never makes a proposal')
        ok = primary and cache!='stale-readonly'
        returned = dict(name='Wave0',tag=1) if ok else None
        expected_hr = 0 if ok else DENIED if primary else NOT_FOUND
        eq((iteration['helper_hresult'],iteration['returned']), (hx(expected_hr),returned), 'helper out-part vs error')
        if primary:
            old = previous[(label,cache)]
            eq((iteration['store_calls'],iteration['part_calls'],iteration['helper_releases']),
               (old['property_calls'],old['part_calls'],old['helper_releases']), 'independent PCM helper and store calls')
        else:
            eq((iteration['store_calls'],iteration['part_calls']), ([],[]), 'no route cannot use host cache')
        if graph=='connected' and tag==1:
            old = previous[(label,cache)]
            eq(({k:route[k] for k in old['route']},iteration['helper_hresult']),
               (old['route'],old['helper_hresult']), 'earlier single-helper measurement')
        if ok:
            retained = returned
        eq((iteration['held_after'],iteration['any_success_after']), (retained,int(bool(retained))),
           'later failures do not clear an earlier success')
        eq([(x['method'],x['part'],x['count']) for x in iteration['outer_refs']],
           [('addref',returned,3),('release',returned,2)] if ok else [], 'retained reference ownership')
    eq([(e['wave_object'],e['pin'],e['format_bytes'],e['format_sha256'],e['status']) for e in port.events],
       connected_calls, 'all submissions used this single initialized Wave object')
    eq((row['retained_part'],row['successor'],row['cleanup_hresult']),
       (retained,'next_optional_search' if retained else 'error_cleanup',None if retained else hx(NOT_FOUND)),
       'actual caller decision')
    return row


def measure():
    if not __debug__:
        raise RuntimeError('run without -O; emulator assertions are required')
    eq(Session.proposal_formats, NORMAL, 'prior PCM-only fixture is unchanged by default')
    drivers = {label:(raw,link) for label,raw,link in images()}
    libs, readback = packaged(drivers['signed'][0])
    builder, _, _, nt = (libs[n] for n in DLLS)
    normal, dos = builder_header(builder), translate(nt)
    eq(normal, SHORT, 'independent PCM header control')
    prior = load_pinned(HERE.parent/'audio-builder-host-cache/receipt.json', PRIOR_SHA)
    previous = {(x['image'],x['cache']):x for x in prior['cases'] if x['mode']=='complete-helper'}
    observation = load_pinned(HERE.parent/'2026-12-03-passive-audio-presence.json', FIELD_SHA)
    field = observation['presence']
    eq((observation['image']['host_sha256'],field['get_state'],field['pcm_cache_pair']),
       (IMAGE_PINS['audio-presence-1'][0], '0x00000004', 'NOT_ESTABLISHED'), 'photographed field observation')
    files = {}
    for label,(raw,link) in drivers.items():
        ref = FIELD['Miniport'](raw,link)
        files[label] = (raw,link,ref,linked_fields(label,ref))
    rows = [case(label,graph,cache,files[label],libs,dos,normal,previous) for label,graph,cache in CASES]
    eq((sum(len(r['attempts']) for r in rows),sum(len(r['submissions']) for r in rows),
        sum(r['retained_part'] is not None for r in rows)), (24,15,2), 'complete test matrix')
    return dict(kind='arm32-15035-three-tag-host-discovery-v1',
                scope=dict(outer_start_rva='0x1b800', no_endpoint_service=True, topology_and_store_modeled=True,
                           freshly_started_miniport_per_case=True, playback_attempted=False, board_accessed=False),
                readback=readback, compared_pcm_receipt_sha256=PRIOR_SHA, field_record_sha256=FIELD_SHA,
                images={k:v[2].identity for k,v in files.items()}, cases=rows,
                separate_post_loop_controls=downstream_check(builder))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--verify', action='store_true')
    group.add_argument('--record', action='store_true', help='create, never overwrite, the JSON measurement')
    args = parser.parse_args()
    text = json.dumps(measure(), indent=2, ensure_ascii=False) + chr(10)
    path = HERE/'receipt.json'
    if args.verify:
        eq(text == path.read_text(encoding='utf-8'), True, 'fresh complete report equals retained report')
    elif args.record:
        with path.open('x', encoding='utf-8') as out:
            out.write(text)
    else:
        print(text, end='')
    if args.record or args.verify:
        print('PASS: 8 complete loops, 24 native tag attempts, 15 same-instance proposals, 2 retained hosts; 6 separate caller controls; no playback.')
