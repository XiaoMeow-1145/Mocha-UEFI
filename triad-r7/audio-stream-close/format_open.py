#!/usr/bin/python3
"""Pair the 15035 host format method with one registered close-candidate Wave object."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
TRI = HERE.parent
CLOSE = '3fbe96d4821fc5982965ed855249ca78160c715e363c7783273e8e6fdd8e1bbf'
RECEIPT = '139a4c5a918da4e852fe0ffbaca49961dcdd5e983f8648383f373b5cac1fecbc'
RESULT = HERE / 'format-open.json'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def checked(path, expected):
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == expected, 'Changed input: ' + str(path))
    return raw


def run_cases(folder, identity):
    checked(TRI/'audio-contract/registration.py', '50effb2ed90b82fd4a1c50b85e9a29ae93590fd94442a5d1e6ba369e832524cc')
    checked(TRI/'audio-release-intake/guard.py', '4fa688b3d592087242e33123653a4eac1f1bb3425686acc29ffd1f38d06bb9d8')
    sys.path.insert(0, str(TRI / 'audio-release-intake'))
    import guard as g
    for rel, digest in g.PINS.items():
        g.base.read(rel, digest)
    sys.path[:0] = [str(g.ROOT/p) for p in (g.base.CONTRACT, g.base.HOST, g.base.TESTS)]
    mod = g.coupled_module()
    from formats import BASIC, GET, SET, binding, ks_format
    from registration import DATA, Run
    from pin_admission import BUSY, CLIENT, FMT, OUT, PORT_A, PORT_B, SIZE, k_range

    raw = checked(folder/'unsigned/MochaAud.sys', CLOSE)
    raw_map = checked(folder/'MochaAud.map', identity['candidate']['MochaAud.map'])
    symbols = raw_map.decode('ascii').replace('\r\n', '\n')
    img = mod.DriverImage(raw)
    mm, crt, builder, nt = (mod.dll(n) for n in g.HOST_NAMES)
    header, dos = mod.builder_header(builder), mod.translate(nt)
    native = mod.host.complete(header, 48000)
    need(len(native) == 104 and native == ks_format(), 'Wrong normal endpoint format')
    req, inst, good = DATA + 0x5200, DATA + 0x5280, DATA + 0x5400
    guard = bytes([0xa5]) * 8

    class Pin:
        def __init__(self):
            h = self.h = Run(img, symbols, 'ok')
            h.check()
            self.wave = h.ports['Wave']['mini']
            need(h.ports['Wave']['registered'] and h.owned['Wave'] == h.ports['Wave']['p'], 'No registered Wave')
            need(h.method(self.wave, 3, OUT) == 0 and h.r(OUT) == h.filters['Wave'], 'Wrong Wave descriptor')
            desc = h.r(OUT)
            self.item, self.handler = binding(img, desc, mod.map_address(symbols, mod.PROP, img), BASIC | SET | GET)
            pins = h.r(desc + 16)
            need(h.r(pins + 32) == 1, 'Ambiguous pin-0 range')
            self.mine = h.r(h.r(pins + 36))
            self.range = bytes(h.u.mem_read(self.mine, h.r(self.mine)))
            need(mod.digest(self.range) == mod.RANGE_HASH, 'Wrong registered range')
            for port in (PORT_A, PORT_B):
                h.table(port, {i: 'unexpected stream-port service' for i in range(10)})
            self.base = dict(h.allocs)

        def intersect(self):
            h = self.h
            h.u.mem_write(CLIENT, k_range(2))
            for cap, expected in ((0, mod.OVERFLOW), (104, 0)):
                h.u.mem_write(FMT-8, guard + bytes([0xa5])*104 + guard)
                h.w(SIZE, 0xffffffff)
                rc = h.method(self.wave, 4, 0, CLIENT, self.mine, cap, FMT if cap else 0, SIZE)
                need((rc, h.r(SIZE)) == (expected, 104), 'Wrong intersection size or status')
                want = native if cap else bytes([0xa5])*104
                need(bytes(h.u.mem_read(FMT-8, 120)) == guard + want + guard, 'Wrong intersection bytes or guards')
            return bytes(h.u.mem_read(FMT, h.r(SIZE)))

        def submit(self, instance, verb, payload):
            h = self.h
            need((instance, verb) == (bytes(8), SET), 'Not a Wave pin-0 SET')
            h.u.mem_write(inst, instance)
            h.u.mem_write(FMT-8, guard + payload + guard)
            request = struct.pack('<9I', self.wave, 0, 0xffffffff, self.item, verb, len(instance), inst, len(payload), FMT)
            h.u.mem_write(req, request)
            rc = h.call(self.handler, req)
            need(bytes(h.u.mem_read(req, len(request))) == request and
                 bytes(h.u.mem_read(FMT-8, len(payload)+16)) == guard + payload + guard, 'Proposal mutated inputs')
            return rc, h.r(req + 28)

        def open(self, port, pointer, status):
            h = self.h
            live = dict(h.allocs)
            h.u.mem_write(OUT-4, bytes([0xa5])*12)
            rc = h.method(self.wave, 6, OUT, port, 0, 0, pointer)
            obj = h.r(OUT)
            need(rc == status and h.r(OUT-4) == h.r(OUT+4) == 0xa5a5a5a5, f'NewStream: {rc:#x} != {status:#x}')
            if rc:
                need(obj == 0 and h.allocs == live, 'Refused stream retained an object')
            else:
                need(obj not in live and set(h.allocs) == set(live) | {obj}, 'No new stream object')
            return obj

        def close(self, obj):
            need(self.h.method(obj, 2) == 0 and self.h.allocs == self.base, 'Stream not released')

    rows = []
    # Each case starts on a fresh registered adapter. The property callback leaves
    # its exact payload at FMT for the subsequent stream methods on that object.
    for name in ('intersection', 'sample-size-zero', 'mask-unspecified', 'pcm16', 'pcm18',
                 'family-header', '44100', 'mono', '24-bit', 'other-stereo-mask'):
        pin = Pin()
        h = pin.h
        negotiated = pin.intersect()
        legacy = ks_format(legacy=True)
        def u32(data, off, value):
            return data[:off] + struct.pack('<I', value) + data[off+4:]
        formats = {'intersection': negotiated, 'sample-size-zero': u32(negotiated, 8, 0),
                   'mask-unspecified': u32(negotiated, 84, 0), 'pcm16': legacy,
                   'pcm18': u32(legacy + bytes(2), 0, 82), 'family-header': header,
                   '44100': ks_format(rate=44100), 'mono': u32(ks_format(channels=1), 84, 4),
                   '24-bit': ks_format(bits=24), 'other-stereo-mask': u32(negotiated, 84, 0x30)}
        fmt = formats[name]
        need(int.from_bytes(fmt[:4], 'little') == len(fmt), 'Wrong wire length')
        valid = name in ('intersection', 'sample-size-zero', 'mask-unspecified', 'pcm16', 'pcm18')
        short = name == 'family-header'
        wire_status = 0 if valid else mod.NO_MATCH
        def query():
            q = mod.CoupledReplay(mm, crt, dos, fmt, pin)
            hr, supported = q.run()
            expected_prop = mod.NOT_SUPPORTED if short else wire_status
            need((hr, supported, q.proposal) == (0, int(short or valid), expected_prop), 'Host decision: ' + name)
            need(len(q.calls) == 1 and q.calls[0]['format_sha256'] == mod.digest(fmt) and
                 q.io == ([mod.host.P, mod.host.RSIZE, mod.host.RDATA] if short else [mod.host.P]), 'Unexpected host path')
            return q
        q = query()
        obj = pin.open(PORT_A, FMT, wire_status)
        if not obj:
            h.u.mem_write(good, negotiated)
            obj = pin.open(PORT_A, good, 0)  # Obtain a real stream for the negative SetFormat control.
        set_rc = h.method(obj, 3, FMT)
        need(set_rc == wire_status, 'SetFormat disagrees: ' + name)
        if valid:
            query()  # Format support must remain distinct from instance availability.
            pin.open(PORT_B, FMT, BUSY)
        need(bytes(h.u.mem_read(FMT-8, len(fmt)+16)) == guard + fmt + guard, 'Stream changed the proposed format')
        pin.close(obj)
        if valid:
            pin.close(pin.open(PORT_B, FMT, 0))
        rows.append(dict(case=name, bytes=len(fmt), sha256=mod.digest(fmt), proposal=hex(q.proposal),
                         host_support=valid or short, host_io=q.io, new_stream=hex(wire_status), set_format=hex(set_rc),
                         while_occupied=hex(BUSY) if valid else None, reopened_after_release=valid))
    return dict(cases=rows, sys_sha256=CLOSE, canonical_map_sha256=identity['candidate_canonical_map_sha256'],
                libraries={n:mod.SHA[n] for n in g.HOST_NAMES}, physical_endpoint_observed=False,
                dma_started=False, audio_played=False, portcls_and_board_modeled=True)


def measure():
    need(__debug__, 'Run without Python optimization')
    prior = json.loads(checked(HERE/'receipt.json', RECEIPT))['identity']
    checked(HERE/'build_close.py', prior['builder_sha256'])
    checked(HERE/'rebuild.py', 'ff871c9233b58a0be39e7629947e43d690ea9758c0158c77c3ee754cc064e67e')
    with TemporaryDirectory(prefix='mocha-format-open-') as tmp:
        folder = Path(tmp)/'candidate'
        report = Path(tmp) / 'identity.json'
        # Compiler subprocesses write to stdout. Keep the typed result off the log stream.
        driver = ('from pathlib import Path; import json, sys; from rebuild import build\n'
                  'dest, report = map(Path, sys.argv[1:])\n'
                  'with report.open("x", encoding="ascii") as out: json.dump(build(dest), out)')
        subprocess.run([sys.executable, '-B', '-c', driver, str(folder), str(report)],
                       cwd=HERE, stdout=sys.stderr, check=True, timeout=360)
        identity = json.loads(report.read_bytes())
        need(identity['candidate']['unsigned/MochaAud.sys'] == prior['candidate']['unsigned/MochaAud.sys'] == CLOSE and
             identity['candidate_canonical_map_sha256'] == prior['candidate_canonical_map_sha256'], 'Wrong link or map')
        return run_cases(folder, identity)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--verify', action='store_true')
    args = cli.parse_args()
    data = json.dumps(measure(), sort_keys=True, indent=2, allow_nan=False).encode('ascii') + bytes([10])
    if args.verify:
        need(RESULT.read_bytes() == data, 'Different format/open result')
        print('PASS', sha256(data).hexdigest(), '10 query/open/set cases; no device or playback')
    else:
        sys.stdout.buffer.write(data)
