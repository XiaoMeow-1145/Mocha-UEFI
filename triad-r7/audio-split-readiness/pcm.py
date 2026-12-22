#!/usr/bin/python3 -B
"""Run stock 15035 format discovery on the released speaker SYS and final split-CAR SYS."""
import hashlib
import json
from pathlib import Path
import sys
from uuid import UUID
from zipfile import ZipFile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRI = HERE.parent
SPLIT = 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05'
FIELD = '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'
FIELD_NOTE = '2026-12-04-passive-audio-host-path.json'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, expected):
    raw = path.read_bytes()
    if digest(raw) != expected:
        raise ValueError('Input changed: ' + str(path))
    return raw


def run():
    if not __debug__:
        raise RuntimeError('This replay requires assertions')
    pinned(TRI / 'audio-release-intake/guard.py', '4fa688b3d592087242e33123653a4eac1f1bb3425686acc29ffd1f38d06bb9d8')
    sys.path.insert(0, str(TRI / 'audio-release-intake'))
    import guard as g
    for rel, expected in g.PINS.items():
        g.base.read(rel, expected)
    sys.path[:0] = [str(g.ROOT / p) for p in (g.base.CONTRACT, g.base.HOST, g.base.TESTS)]
    mod = g.coupled_module()
    from formats import ks_format
    f = mod.field
    with ZipFile(f.RELEASE) as archive:
        signed = f.member(archive, f.SYS_MEMBER)
    assert digest(signed) == f.SIGNED == FIELD
    old_map = g.base.read(f.COMPANION.relative_to(g.ROOT), f.MAP)
    provenance = json.loads(pinned(TRI / 'audio-car-split/verification.json',
                                   '618841a27916e91b5b00f4940778b5f813cfbc1409ae34ed06c9d880817e4f25'))
    pins = provenance['driver_artifacts']['split']
    path = g.ROOT / 'build/windows-triad-r7/audio-car-split-1'
    assert pins['unsigned/MochaAud.sys'] == SPLIT
    new, new_map = (pinned(path / n, pins[n]) for n in ('unsigned/MochaAud.sys', 'MochaAud.map'))
    mm, crt, builder, nt = (mod.dll(n) for n in g.HOST_NAMES)
    header, dos = mod.builder_header(builder), mod.translate(nt)
    images = mm, crt, header, dos
    float_id = UUID('00000003-0000-0010-8000-00aa00389b71')
    ext_float = ks_format(bits=32, subtype=float_id)
    ext_float = ext_float[:32] + float_id.bytes_le + ext_float[48:]
    # The mono WAVEFORMATEXTENSIBLE uses SPEAKER_FRONT_CENTER.
    mono = bytearray(ks_format(channels=1))
    assert mono[84:88] == (3).to_bytes(4, 'little')
    mono[84:88] = (4).to_bytes(4, 'little')
    extras = {'mono-48000-16': bytes(mono), 'stereo-48000-24': ks_format(bits=24),
              'stereo-96000-16': ks_format(rate=96000), 'stereo-48000-float32': ext_float}
    assert ks_format() == mod.host.complete(header, 48000)
    signatures = {'signed': (signed, old_map), 'split': (new, new_map)}
    results = {}
    for name, (raw, linkmap) in signatures.items():
        split = name == 'split'
        port = g.port_for(mod, raw, linkmap, False) if split else mod.Miniport(raw, linkmap)
        queries = g.discovery(mod, images, port, 'split-candidate' if split else 'field-control')
        for key, fmt in extras.items():
            h = mod.CoupledReplay(mm, crt, dos, fmt, port)
            hr, yes = h.run()
            assert len(fmt) == 104 and len(h.calls) == 1 and h.calls[0]['format_sha256'] == digest(fmt), key
            assert (h.proposal, hr, yes, h.io, h.compares, h.range_results) == (
                mod.NO_MATCH, 0, 0, [mod.host.P], 0, []), key
            queries[key] = dict(bytes=len(fmt), callback=h.calls[0], io=h.events,
                                io_hresult=[f'0x{x:08x}' for x in h.io_hr], compared_guids=h.compares,
                                range_matcher_calls=h.pcs[0x229f8], method_hresult=f'0x{hr:08x}', supported=bool(yes))
        results[name] = dict(sys_sha256=digest(raw), map_sha256=digest(linkmap),
                             registered_port=port.identity, queries=queries)
    old, new = (results[k]['queries'] for k in ('signed', 'split'))
    changed = sorted(k for k in old if old[k]['supported'] != new[k]['supported'])
    assert old.keys() == new.keys() and changed == ['short-pcm']
    for k in old:
        assert old[k]['callback']['format_sha256'] == new[k]['callback']['format_sha256']
    photo = json.loads(pinned(TRI / FIELD_NOTE, '2d90cc10f1faad6beaa8045fb919480d0e1a68ab882df0167a5d024c627bd8b5'))
    before = photo['target_before']
    assert before == photo['target_after'] and before['instance'] == r'ACPI\MOCH0002\0'
    assert (before['problem'], before['version'], photo['render_endpoint']['owner']) == (0, '0.2.0.0', 'board')
    observed = {row['query']: (row['bytes'], row['hr'], row['supported']) for row in photo['format_answers']}
    assert len(observed) == 2
    for label, key in [('PCM-capability-64', 'short-pcm'), ('PCM-stereo-48000-104', 'stereo-48000')]:
        q = old[key]
        assert observed[label] == (q['bytes'], q['method_hresult'], q['supported'])
    return dict(schema='mocha-split-format-comparison/1', source_sha256=digest(Path(__file__).read_bytes()),
                system_libraries={n: mod.SHA[n] for n in g.HOST_NAMES},
                field_control=dict(observation=FIELD_NOTE, instance=before['instance'], version=before['version'],
                                   endpoint_state=photo['render_endpoint']['state'], answers=photo['format_answers']),
                ports=results, count=len(old) + len(new), only_changed_support=changed,
                scope='Host method, registered callbacks and linked pin-0 ranges. Bridge supplies synchronous KS I/O; no stream, full endpoint build, guest CI, hardware, or listening test.')


if __name__ == '__main__':
    print(json.dumps(run(), indent=2, sort_keys=True))
