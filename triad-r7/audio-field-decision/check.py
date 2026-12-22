#!/usr/bin/python3
"""Join the normal ARM32 15035 host method to each field miniport's registered SET handler."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
HOST = HERE.parent / 'audio-host-decision'
sys.path[:0] = [str(HERE.parent/'audio-contract'), str(HERE.parent/'audio-field-proposal'), str(HOST)]
import field
from compare import map_address
from formats import BASIC, SET, binding
from replay import DriverImage
from route_linked import WAVE
from inputs import (NO_MATCH, NOT_SUPPORTED, OVERFLOW, RANGE_HASH, SHA, SUCCESS,
                    builder_header, digest, dll, eq, translate, words)

# Both helpers are named replay.py; keep the host method out of the driver's module namespace.
spec = importlib.util.spec_from_file_location('mocha_windows_format_decision', HOST/'replay.py')
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
PROP = '?ProposeFormat@@YAJPAU_PCPROPERTY_REQUEST@@@Z'
CANDIDATE = 'f2cdad6d897e9b78c3ba7151f429a148cadaba1fe3487a01587c1150e7a1fede'
CANDIDATE_MAP_RECORDS = 'eecc9bb64365140980fb5bca88f2e051b2b26b2e217bae9fb1ae5e4f90136cdc'


class Miniport:
    def __init__(self, raw, linkmap):
        text = linkmap.decode('ascii').replace('\r\n', '\n')
        img = self.img = DriverImage(raw)
        wave = map_address(text, WAVE, img)
        handler = map_address(text, PROP, img)
        self.cb = binding(img, wave, handler, BASIC | SET)
        pin0 = img.words(img.words(wave, 12)[4], 16)
        pointer, = img.words(pin0[9], 1)
        size, = img.words(pointer, 1)
        off = img.checked_rva(pointer, size)
        self.range = bytes(img.image[off:off + size])
        eq((pin0[8], size, digest(self.range)), (1, 88, RANGE_HASH), 'field pin 0 range')
        self.identity = dict(sys_sha256=digest(raw), map_sha256=digest(linkmap),
                             wave_rva=hex(wave-img.base), property_item_rva=hex(self.cb[0]-img.base),
                             handler_thumb_rva=hex(self.cb[1]-img.base), range_rva=hex(off),
                             range_sha256=digest(self.range))

    def submit(self, instance, verb, data):
        pin, reserved = struct.unpack('<II', instance)
        eq((pin, reserved, verb), (0, 0, SET), 'field KSP_PIN instance')
        status, size, after = self.img.call(*self.cb, pin, verb, len(data),
                                            instance_size=len(instance), initial=data)
        eq((size, after), (len(data), data), 'field handler must leave proposal intact')
        return status, size


def miniports():
    _, _, _, signed, archived = field.held()
    mp = field.checked(field.COMPANION.read_bytes(), field.MAP, 'field companion')
    pair = {}
    for label in ('control', 'candidate'):
        out = field.OUT / label
        raw, linkmap = (out/'MochaAud.sys').read_bytes(), (out/'MochaAud.map').read_bytes()
        if label == 'control':
            eq((digest(raw), raw == archived, linkmap == mp), (field.LINKED, True, True), 'original link')
        else:
            eq((digest(raw), digest(field.map_records(linkmap))), (CANDIDATE, CANDIDATE_MAP_RECORDS),
               'field candidate and all map records')
        pair[label] = Miniport(raw, linkmap)
    return {'signed': Miniport(signed, mp), **pair}


class CoupledReplay(host.Replay):
    def __init__(self, mm, crt, dos, fmt, port):
        self.port, self.calls = port, []
        # No proposal result is provided. The separate driver ARM context computes it during I/O.
        super().__init__(mm, crt, dos, fmt, None, [port.range])

    def device_io(self):
        u = self.cpu
        req, length = u.reg_read(host.R2), u.reg_read(host.R3)
        eq((u.reg_read(host.R0), u.reg_read(host.R1), self.locked),
           (host.HANDLE, 0x2f0003, True), 'synchronous KS handle')
        prop, verb = words(u, req + 16, 2)
        if prop == 14:
            eq((length, verb, bytes(u.mem_read(req, 16))), (32, SET, host.PIN), 'live property header')
            eq(self.calls, [], 'one format proposal per method call')
            instance = bytes(u.mem_read(req + 24, length - 24))
            buf, cap = words(u, u.reg_read(host.SP), 2)
            eq((buf, cap), (host.FMT, len(self.fmt)), 'live proposal buffer')
            data = bytes(u.mem_read(buf, cap))
            self.proposal, returned = self.port.submit(instance, verb, data)
            self.calls.append(dict(instance_hex=instance.hex(), format_sha256=digest(data),
                                   value_size_after=returned, ntstatus=f'0x{self.proposal:08x}'))
        else:
            eq(prop, 3, 'only linked DATARANGES may follow a proposal in this experiment')
            eq(self.proposal, NOT_SUPPORTED, 'ranges must follow a live deferral')
        super().device_io()  # Normal translated status or size/data GET with this same image's range.


def measure():
    mm, crt = dll('MMDevAPI.dll'), dll('msvcrt.dll')
    header = builder_header(dll('AudioEndpointBuilder.dll'))
    dos = translate(dll('ntdll.dll'))
    ports = miniports()
    formats = {'short-pcm': header, 'stereo-48000': host.complete(header, 48000),
               'stereo-44100': host.complete(header, 44100)}
    rows = []
    for label, port in ports.items():
        for case, fmt in formats.items():
            h = CoupledReplay(mm, crt, dos, fmt, port)
            hr, supported = h.run()
            defer = label == 'candidate' and case == 'short-pcm'
            expected = NOT_SUPPORTED if defer else SUCCESS if case == 'stereo-48000' else NO_MATCH
            eq((h.proposal, hr, supported, len(h.calls)),
               (expected, 0, int(defer or case == 'stereo-48000'), 1), label + ': ' + case)
            eq(h.calls[0]['format_sha256'], digest(fmt), 'driver received the submitted bytes')
            eq(h.io, [host.P, host.RSIZE, host.RDATA] if defer else [host.P], 'property order')
            eq(h.proposal_hr, [(0x80070000 | dos[expected]) if expected else 0], 'actual proposal HRESULT')
            eq((h.pcs[0x229f8], h.pcs[0x22af8], h.compares, h.range_results),
               (1, 1, 3, [(0, 1)]) if defer else (0, 0, 0, []), 'actual range matcher path')
            if defer:
                eq([(e['bytes_returned'], e['win32']) for e in h.events[1:]],
                   [(96, dos[OVERFLOW]), (96, 0)], 'range size and data replies')
            rows.append(dict(image=label, case=case, format_bytes=len(fmt), callback=h.calls[0],
                             io=h.events, io_hresults=[f'0x{x:08x}' for x in h.io_hr],
                             memcmp_calls=h.compares, method_hresult=hr, supported=bool(supported)))
    return dict(kind='paired-field-miniport-and-15035-host-instruction-replay',
                os_members={name:sha for name,sha in SHA.items() if name.endswith('.dll')},
                images={label:port.identity for label,port in ports.items()}, cases=rows,
                portcls_dispatch_modeled=True, range_io_modeled=True, guest_booted=False,
                device_accessed=False, active_endpoint_observed=False, audio_played=False)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--verify', action='store_true', help='compare a fresh measurement with the receipt')
    args = ap.parse_args()
    report = measure()
    if args.verify:
        eq(report, json.loads((HERE/'receipt.json').read_bytes()), 'saved integrated measurement')
        print('9 real host-method returns and linked field callbacks matched; no device or playback.')
    else:
        print(json.dumps(report, indent=2))
