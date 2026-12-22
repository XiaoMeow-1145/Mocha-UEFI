#!/usr/bin/python3 -B
"""Check linked pin declarations against stream admission on the same adapter."""
import argparse
from hashlib import sha256
from pathlib import Path
import struct
from uuid import UUID

from compare import map_address, verified_artifact
from formats import AUDIO, PCM, SPEC, NO_MATCH, OVERFLOW, ks_format
from registration import DATA, NO_MEM, Run
from replay import Frozen, SYS_SHA, require
from route_linked import OLD_MAP, OLD_MAP_SHA

CLIENT, FMT, SIZE, OUT, IID, PORT_A, PORT_B = (DATA + 0x4000 + n * 0x200 for n in range(7))
BUSY, INVALID, NOT_IMPL = 0x80000011, 0xc000000d, 0xc0000002
NOTIFY = UUID('23759128-96f1-423b-ab4d-81635bcf8ca1')
SENTINEL = b'\xa5'


def k_range(max_channels=None, rates=(44100, 96000)):
    if max_channels is None:
        return struct.pack('<I', 64) + bytes(60)  # GUID_NULL wildcards; no audio-specific fields
    return (struct.pack('<4I', 88, 0, 0, 0) + AUDIO.bytes_le + PCM.bytes_le + SPEC.bytes_le +
            struct.pack('<5I4x', max_channels, 8, 32, *rates))


def suite(img, symbols):
    h = Run(img, symbols, 'ok')
    h.check()
    wave, topo = (h.ports[k]['mini'] for k in ('Wave', 'Topology'))
    for port in (PORT_A, PORT_B):
        # Distinct opaque IPortWaveRTStream identities; no port service is needed to admit a stream.
        h.table(port, {i: 'unexpected port stream call' for i in range(10)})

    def desc(obj):
        h.w(OUT, 0)
        require(h.method(obj, 3, OUT) == 0, 'GetDescription failed')
        return img.words(h.r(OUT), 12)

    factories = []
    for obj, expected in ((wave, [(1, 1, 0), (0, 0, 0)]), (topo, [(0, 0, 0)] * 2)):
        filt = desc(obj)
        require(filt[2:4] == (64, 2), 'wrong ARM pin stride or count')
        pins = [img.words(filt[4] + i * filt[2], 16) for i in range(filt[3])]
        require([p[:3] for p in pins] == expected, 'wrong global/filter/min instance counts')
        factories.extend(pins)
    host = factories[0]
    require(host[8] == 1, 'ambiguous host range')
    mine, = img.words(host[9], 1)
    for wire, cap, status in ((k_range(), 0, OVERFLOW), (k_range(), 128, 0),
                              (k_range(6), 128, 0), (k_range(1), 128, NO_MATCH),
                              (k_range(2, (44100, 44100)), 128, NO_MATCH)):
        h.u.mem_write(CLIENT, wire)
        h.u.mem_write(FMT-8, SENTINEL * 144)
        h.w(SIZE, 0xaaaaaaaa)
        rc = h.method(wave, 4, 0, CLIENT, mine, cap, FMT if cap else 0, SIZE)
        native = ks_format()
        require((rc, h.r(SIZE)) == (status, 0 if status == NO_MATCH else len(native)), 'range negotiation mismatch')
        want = native if not status else b''
        require(bytes(h.u.mem_read(FMT-8, 144)) == SENTINEL*8 + want + SENTINEL*(136-len(want)), 'bad range output')
        if not status:
            negotiated = bytes(h.u.mem_read(FMT, h.r(SIZE)))
    for obj, index, pin in ((wave, 1, 1), (topo, 0, 2), (topo, 1, 3)):
        analog, = img.words(factories[pin][9], 1)
        require(h.method(obj, 4, index, analog, analog, 128, FMT, SIZE) == NOT_IMPL,
                'non-host intersection not delegated to PortCls')

    twin = h.call(map_address(symbols, '?CreateWave@@YAPAUIUnknown@@PAVAdapter@@@Z', img, 'stream.obj'), h.adapter)
    require(twin != wave and twin in h.allocs and desc(twin) == desc(wave), 'second Wave view of same adapter')
    base = h.allocs.copy()

    def new(obj, port, pin, capture, payload, status):
        h.u.mem_write(FMT, payload)
        h.u.mem_write(OUT-4, SENTINEL * 12)
        live = h.allocs.copy()
        rc = h.method(obj, 6, OUT, port, pin, capture, FMT)
        stream = h.r(OUT)
        require(rc == status and h.r(OUT-4) == h.r(OUT+4) == 0xa5a5a5a5,
                f'NewStream(pin={pin},capture={capture}): {rc:#x}, expected {status:#x}')
        if status:
            require(not stream and h.allocs == live, 'refused stream retained an object')
        else:
            require(stream not in live and set(h.allocs) == set(live) | {stream}, 'success without new stream')
        return stream

    for pin, capture, wire, rc in ((1, 0, negotiated, INVALID), (0, 1, negotiated, INVALID),
                                   (0, 0, ks_format(rate=44100), NO_MATCH), (0, 0, ks_format(bits=24), NO_MATCH)):
        new(wave, PORT_A, pin, capture, wire, rc)
    # Fail the stream-object allocation, not the later audio buffer, then retry the very same factory.
    h.fault = 'alloc' + str(h.nalloc + 1)
    new(wave, PORT_A, 0, 0, negotiated, NO_MEM)
    h.fault = 'ok'
    first = new(wave, PORT_A, 0, 0, negotiated, 0)
    new(wave, PORT_B, 0, 0, negotiated, BUSY)
    new(twin, PORT_B, 0, 0, negotiated, BUSY)
    h.u.mem_write(IID, NOTIFY.bytes_le)
    h.w(OUT, 0)
    require(h.method(first, 0, IID, OUT) == 0 and h.r(OUT) == first, 'missing notification identity')
    keep = h.r(OUT)
    require(h.method(first, 2) == 1 and first in h.allocs, 'original reference was not released')
    new(twin, PORT_B, 0, 0, negotiated, BUSY)
    require(h.method(keep, 2) == 0 and h.allocs == base, 'last reference did not release the stream')
    # Legacy PCM is a different legal caller envelope for the very same wire format.
    second = new(twin, PORT_B, 0, 0, ks_format(legacy=True), 0)
    for wire, rc in ((ks_format(rate=44100), NO_MATCH), (negotiated, 0)):
        h.u.mem_write(FMT, wire)
        require(h.method(second, 3, FMT) == rc, 'SetFormat disagreed with admission')
    new(wave, PORT_A, 0, 0, negotiated, BUSY)
    require(h.method(second, 2) == 0 and h.allocs == base, 'second factory did not release the stream')
    require(h.method(twin, 2) == 0 and len(h.allocs) == 3 and not h.closes, 'unexpected registration teardown')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('build', type=Path)
    b = p.parse_args().build
    candidate, text, digest = verified_artifact(b/'unsigned/MochaAud.sys', b/'MochaAud.map', b/'build.json')
    raw = OLD_MAP.read_bytes()
    require(sha256(raw).hexdigest() == OLD_MAP_SHA, 'wrong map for the field release')
    for label, img, symbols, sha in [('signed', Frozen(), raw.decode('ascii').replace('\r\n','\n'), SYS_SHA),
                                     ('private', candidate, text, digest)]:
        suite(img, symbols)
        print(f'{label} {sha}: four pin factory limits, eight intersections, allocation retry and adapter-wide last-reference reopen OK.')
    print('Actual linked miniport methods; modeled caller/PortCls. No live pin counts, endpoint, DMA, or speaker output.')


if __name__ == '__main__':
    main()
