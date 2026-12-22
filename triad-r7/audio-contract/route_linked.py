#!/usr/bin/env python3
"""Compare linked MochaAud declarations and ARM intersection replies to the production KS reader."""
import argparse
import ctypes as C
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP)

from compare import map_address, verified_artifact
from formats import NO_MATCH, OVERFLOW, TOO_SMALL, ks_format
from replay import Frozen, ROOT, SCRATCH, SYS_SHA, require

ROUTE = ROOT / 'triad-r7/ks-route'
OLD_MAP = ROOT / 'build/windows-avwifi-15035-r6-delta/signed-replay/companions/MochaAud.map'
OLD_MAP_SHA = 'ef0164fc182f95382217f6844c22687f183ddb8c97ac3d111e18409d9e565671'
WAVE = '?WaveFilter@@3UPCFILTER_DESCRIPTOR@@A'
TOPO = '?TopologyFilter@@3UPCFILTER_DESCRIPTOR@@A'
INTERSECTION = '?WaveIntersection@@YAJKPATKSDATAFORMAT@@0KPAXPAK@Z'
UNKNOWN, DIFFERENT, MATCH = -1, 0, 1


class Answer(C.Structure):
    _fields_ = [('data', C.POINTER(C.c_ubyte)), ('bytes', C.c_size_t),
                ('error', C.c_uint32), ('ok', C.c_int)]


def classifier(tmp):
    audit = json.loads((ROUTE/'build.json').read_text())
    for name in ('route.c', 'route.h'):
        require(sha256((ROUTE/name).read_bytes()).hexdigest() == audit['sources']['triad-r7/ks-route/'+name],
                'classifier differs from audited reader: '+name)
    require(sha256((ROUTE/'KSROUTE.EXE').read_bytes()).hexdigest() == audit['sha256'], 'unexpected reader binary')
    lib = Path(tmp)/'route.so'
    subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror', '-fPIC', '-shared',
                    str(ROUTE/'route.c'), '-o', lib], check=True)
    c = C.CDLL(str(lib))
    c.kr_check.argtypes, c.kr_check.restype = [C.c_int, Answer, C.c_void_p, C.c_int], C.c_int
    c.kr_result.argtypes, c.kr_result.restype = [C.POINTER(C.c_int)], C.c_int
    return c, audit['sha256']


def check(c, item, blob):
    buf = (C.c_ubyte * len(blob)).from_buffer_copy(blob)
    return c.kr_check(item, Answer(buf, len(blob), 0, 1), None, UNKNOWN)


def read(d, va, size):
    start = d.checked_rva(va, size)
    return bytes(d.image[start:start+size])


def intersection(d, addr, pin, client, mine, capacity):
    require(len(client) <= 256 and 0 <= capacity <= 128, 'unbounded test request')
    d.checked_rva(addr, 2, executable=True)
    u = d.machine()
    u.mem_map(SCRATCH, 8192, UC_PROT_READ | UC_PROT_WRITE)
    req, out, count, sp = (SCRATCH+k for k in (128, 512, 704, 8000))
    u.mem_write(req, client)
    u.mem_write(out-8, b'\xa5'*144)
    u.mem_write(count, b'\xff'*4)
    u.mem_write(sp, struct.pack('<II', out if capacity else 0, count))
    for reg, value in ((UC_ARM_REG_R0, pin), (UC_ARM_REG_R1, req), (UC_ARM_REG_R2, mine),
                       (UC_ARM_REG_R3, capacity), (UC_ARM_REG_SP, sp), (UC_ARM_REG_LR, d.base | 1)):
        u.reg_write(reg, value)
    u.emu_start(addr | 1, d.base, count=4096)
    require(u.reg_read(UC_ARM_REG_PC) == d.base and u.reg_read(UC_ARM_REG_SP) == sp, 'intersection did not return')
    rc, size = u.reg_read(UC_ARM_REG_R0), struct.unpack('<I', u.mem_read(count, 4))[0]
    used = size if rc == 0 else 0
    require(used <= capacity and bytes(u.mem_read(out-8, 8)) == b'\xa5'*8 and
            bytes(u.mem_read(out+used, 136-used)) == b'\xa5'*(136-used), 'unexpected output write')
    return rc, size, bytes(u.mem_read(out, used)) if used else b''


def evaluate(d, text, digest, c):
    w, t = [d.words(map_address(text, sym, d), 12) for sym in (WAVE, TOPO)]
    require(w[2:4] == t[2:4] == (64, 2) and (w[8], t[8]) == (2, 1), 'unexpected filter shape')
    host, speaker = d.words(w[4], 16), d.words(t[4]+t[2], 16)
    require(host[8] == 1, 'expected a single host format range')
    mine, = d.words(host[9], 1)
    length, = d.words(mine, 1)
    require(84 <= length <= 88 and d.words(mine+64, 5) == (2, 16, 16, 48000, 48000), 'unexpected PCM range')
    client = read(d, mine, length)
    addr = map_address(text, INTERSECTION, d)
    size = len(ks_format())
    require(intersection(d, addr, 0, client, mine, 0) == (OVERFLOW, size, b''), 'bad size query')
    require(intersection(d, addr, 0, client, mine, size-1) == (TOO_SMALL, size, b''), 'bad short reply')
    rc, returned, fmt = intersection(d, addr, 0, client, mine, 128)
    require((rc, returned, fmt) == (0, size, ks_format()), 'wrong ARM intersection reply')
    other = bytearray(client)
    struct.pack_into('<II', other, 76, 44100, 44100)
    require(intersection(d, addr, 0, bytes(other), mine, 128) == (NO_MATCH, 0, b''), 'accepted 44.1 kHz')
    require(intersection(d, addr, 1, client, mine, 128) == (0xc0000002, 0, b''), 'unexpected bridge result')

    # Serialize six pin fields and two edge lists. The three physical-connection
    # properties have no offline source: they must stay UNKNOWN.
    blobs = []
    for pin in (host, speaker):
        blobs.extend((read(d, pin[12], 16), struct.pack('<I', pin[10]), struct.pack('<I', pin[11])))
    for filt in (w, t):
        edges = read(d, filt[9], filt[8]*16)
        blobs.append(struct.pack('<II', 8+len(edges), filt[8])+edges)
    blobs.append(fmt)
    states = (C.c_int * 12)(*([UNKNOWN]*3 + [check(c, i, blob) for i, blob in enumerate(blobs, 3)]))
    require(list(states)[3:] == [MATCH]*9 and c.kr_result(states) == 21, 'unknown peers must leave route incomplete')
    wrong = bytearray(fmt)
    struct.pack_into('<II', wrong, 68, 44100, 176400)
    require(check(c, 11, bytes(wrong)) == DIFFERENT and check(c, 11, fmt[:-1]) == UNKNOWN, 'invalid controls')
    return dict(sys_sha256=digest, intersection_rva=hex(addr-d.base), intersection_calls=5, format_bytes=size,
                format_sha256=sha256(fmt).hexdigest(), matched_offline_properties=9, runtime_peer_queries_observed=0,
                reader_aggregate=21, truncated_reply='unknown', wrong_rate='different')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('build', type=Path, help='full private candidate build directory')
    b = ap.parse_args().build
    raw = OLD_MAP.read_bytes()
    require(sha256(raw).hexdigest() == OLD_MAP_SHA, 'wrong map for the signed baseline')
    candidate, text, digest = verified_artifact(b/'unsigned/MochaAud.sys', b/'MochaAud.map', b/'build.json')
    with TemporaryDirectory(prefix='.linked-route-', dir=Path(__file__).parent) as tmp:
        c, reader = classifier(tmp)
        signed = evaluate(Frozen(), raw.decode('ascii').replace('\r\n', '\n'), SYS_SHA, c)
        fixed = evaluate(candidate, text, digest, c)
    print(json.dumps(dict(scope='Offline ARM intersections, serialized filter declarations, host KS reader classifier',
                          reader_build_sha256=reader, signed=signed, candidate=fixed, hardware_tested=False), indent=2))


if __name__ == '__main__':
    main()
