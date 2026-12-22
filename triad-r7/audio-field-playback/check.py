#!/usr/bin/python3
"""Replay the normal 15035 host selection, then test one explicit WaveRT handoff."""
import argparse
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from host_bridge import FIELD, NOT_FOUND, SELECTED, WAVE_ID, LivePort, OsAudio, digest, eq, host, hx, images, linked_fields
from helper_replay import DENIED
from playback import LEFT, RIGHT, open_session

HERE = Path(__file__).resolve().parent
ZERO = dict(new_stream_calls=0, signal_count=0, serial_frames=0, amp_samples={'left':0, 'right':0})
# Each case starts a new device and receives no cached result from another case.
CASES = (
    ('signed-normal', 'signed', 'connected', 'empty', 48000),
    ('control-normal', 'control', 'connected', 'empty', 48000),
    ('candidate-normal', 'candidate', 'connected', 'empty', 48000),
    ('candidate-wrong-rate', 'candidate', 'connected', 'empty', 44100),
    ('candidate-no-bridge', 'candidate', 'no-bridge-peer', 'typed-equal', 48000),
    ('candidate-required-write-denied', 'candidate', 'connected', 'stale-readonly', 48000),
    ('candidate-optional-write-denied', 'candidate', 'connected', 'empty-readonly', 48000),
    ('signed-direct-control', 'signed', 'direct-control', None, 48000),
)


def resolve(selected, session, fields):
    # Model one GetDeviceId -> device association. Resolve the named subdevice by the
    # actual registration; the opaque COM fixture ID is not a kernel adapter path.
    name = {WAVE_ID: 'Wave'}[selected['device_id']]
    eq(name, selected['topology'], 'topology owning the returned part')
    pin = selected['local_id']
    desc = fields[name]['pins'][pin]
    eq((desc['id'], desc['ks_dataflow'], desc['ks_communication']), (0, 1, 1), 'pin 0 render sink')
    machine = session.machine
    obj = machine.methods[machine.ports[name]]
    eq(obj, session.wave, 'selected host maps to this initialized Wave instance')
    return dict(wave_object=hex(obj), pin=pin)


def observations(s):
    # Make a byte-for-byte comparison across images independent of the JSON report.
    h = s.machine
    return (bytes(h.hw.apb_bytes), b''.join(struct.pack('<hh', *f) for f in h.hw.serial),
            *(b''.join(struct.pack('<Ih', i, v) for i, v in h.hw.amp_samples[a]) for a in (LEFT, RIGHT)))


def case(os, name, label, raw, link, ref, fields, graph, cache, rate):
    s = open_session(label, raw, link)
    port = LivePort(s, ref)
    eq(s.counters(), ZERO, 'fresh started miniport has not opened a stream')
    selection = part = resolved = full = render = samples = None
    if graph == 'direct-control':
        # This control deliberately does not claim the Builder found a host.
        resolved = dict(wave_object=hex(s.wave), pin=0)
    else:
        selection, part = os.select(port, fields, cache, graph)
        if part is not None:
            resolved = resolve(part, s, fields)
    before_full = s.counters()
    eq(before_full, ZERO, 'discovery alone never opens a stream')
    if resolved is not None:
        # Independent test consumer, not instructions from the Builder outer caller.
        fmt, full = os.full_query(port, rate)
        eq(s.counters(), ZERO, 'full format query alone never opens a stream')
        if full['hresult'] == hx(0) and full['supported']:
            render = s.play(fmt)
            d = render['new_stream']
            eq((d['wave_object'], d['pin'], d['capture'], d['format_sha256'], d['status']),
               (resolved['wave_object'], resolved['pin'], 0, full['callback']['format_sha256'], hx(0)),
               'observed NewStream matches the selected object, pin and complete-format bytes')
            samples = observations(s)
    s.close()
    counters = s.counters()
    if render is None:
        eq((counters, s.machine.stream_dispatches, bytes(s.machine.hw.apb_bytes)), (ZERO, [], b''),
           'withheld handoff: no NewStream entry, DMA data, serial frame, amp sample or notification')
    else:
        eq((counters['new_stream_calls'], counters, len(s.machine.stream_dispatches)),
           (1, render['counters'], 1), 'one successful full-format stream')
        eq((counters['signal_count'] > 0, counters['serial_frames'] > 0,
            all(n > 0 for n in counters['amp_samples'].values())), (True, True, True), 'observed sample flow')
        eq([digest(x) for x in samples[:2]], [render['apbif']['sha256'], render['i2s']['sha256']],
           'post-close capture agrees with playback report')
    row = dict(name=name, image=label, graph=graph, cache=cache, requested_rate=rate,
               registered=port.identity, builder=selection, selected_part=part, target=resolved,
               post_discovery_counters=before_full, full_format=full, proposals=port.events,
               playback=render, final_counters=counters)
    return row, samples


def check(row, os):
    name, b, f = row['name'], row['builder'], row['full_format']
    direct = name == 'signed-direct-control'
    reachable = not direct and row['graph'] == 'connected'
    on_candidate = row['image'] == 'candidate'
    found = on_candidate and reachable
    denied = row['cache'] == 'stale-readonly'
    selected = found and not denied
    complete = direct or selected
    supported = complete and row['requested_rate'] == 48000
    if not direct:
        route = b['route']
        eq((route['hresult'], route['parts'], b['helper_hresult'], b['returned_part']),
           (hx(0 if found else NOT_FOUND), SELECTED if found else [],
            hx(DENIED if denied else 0 if found else NOT_FOUND), 'Wave0' if selected else None), name+' discovery')
        ops = [host.P] + ([host.RSIZE, host.RDATA] if found else []) if reachable else []
        eq(route['format_and_range_io'], ops, name+' short-format KS operations')
        eq(route['format_bool'], int(found) if reachable else None, name+' short-format BOOL (None = not called)')
        eq(row['selected_part'] is not None, selected, name+' helper transferred the part')
        if not found:
            eq(b['property_calls'], [], name+' no store access before a route exists')
        elif denied:
            eq([(p['call'],p['key'],p['hresult']) for p in b['property_calls']],
               [('get','local',hx(0)),('set','local',hx(DENIED))], name+' required write was rejected')
        elif row['cache'] == 'empty-readonly':
            eq((b['store_after'], b['property_calls'][-1]['key'], b['property_calls'][-1]['hresult']),
               ({'local':['VT_EMPTY',None],'device':['VT_EMPTY',None]}, 'device', hx(DENIED)),
               'unchecked string write does not stand in for the live returned part')
    else:
        eq((b, row['selected_part']), (None, None), 'direct control did not run discovery')
    eq((row['target'] is not None, f is not None, row['playback'] is not None),
       (complete, complete, supported), name+' handoff decisions')
    want = []
    if reachable:
        want.append((os.short, 0xc00000bb if found else 0xc0000272))
    if complete:
        want.append((host.complete(os.short,row['requested_rate']), 0 if supported else 0xc0000272))
        eq((f['hresult'], f['supported'], f['callback']['ntstatus']), (hx(0), supported, hx(want[-1][1])),
           name+' independent full-format HRESULT, BOOL and callback status')
    eq([(x['wave_object'],x['pin'],x['format_bytes'],x['format_sha256'],x['status']) for x in row['proposals']],
       [(row['registered']['wave_object'],0,len(fmt),digest(fmt),hx(st)) for fmt,st in want],
       name+' exact formats delivered to this live miniport')


def measure():
    os = OsAudio()
    inputs = {}
    for label, raw, link in images():
        ref = FIELD['Miniport'](raw, link)
        inputs[label] = (raw, link, ref, linked_fields(label, ref))
    rows, positives = [], {}
    for name, label, graph, cache, rate in CASES:
        row, samples = case(os, name, label, *inputs[label], graph, cache, rate)
        check(row, os)
        rows.append(row)
        if samples is not None:
            positives[name] = samples
    eq(set(positives), {'signed-direct-control','candidate-normal','candidate-optional-write-denied'},
       'two selected-case playbacks and one explicit direct control')
    for name in positives:
        eq(positives[name] == positives['signed-direct-control'], True,
           name+' exact DMA bytes, serial slot pairs and indexed L/R amplifier samples')
    return dict(kind='arm32-15035-started-miniport-host-to-modeled-playback-v1',
                scope=dict(builder_first_pcm_helper=True, com_graph_and_store_modeled=True,
                           device_id_to_registered_wave_binding_modeled=True, subsequent_full_query_by_test=True,
                           subsequent_stream_open_by_test=True, digital_peripherals_modeled=True,
                           dsp_execution=False, windows_booted=False, physical_device_accessed=False,
                           endpoint_activation_observed=False, audible_sound_observed=False),
                os_members=os.libraries, images={k:v[2].identity for k,v in inputs.items()},
                exact_digital_match=list(positives), cases=rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument('--record-new', action='store_true', help='create a new receipt; never replace one')
    group.add_argument('--verify', action='store_true', help='remeasure and compare the entire receipt')
    args = ap.parse_args()
    observed = measure()
    path = HERE/'receipt.json'
    if args.record_new:
        with path.open('x', encoding='utf-8') as out:
            json.dump(observed, out, indent=2, allow_nan=False)
            out.write('\n')
    else:
        # Some older model boundaries use tuples; compare through the JSON data model.
        eq(json.loads(json.dumps(observed,allow_nan=False)), json.loads(path.read_bytes()), 'fresh complete receipt')
    print('PASS: 8 fresh sessions, 5 never entered NewStream; 2 selected candidate streams and 1 direct signed control have identical digital samples.')


if __name__ == '__main__':
    main()
