#!/usr/bin/env python3
"""Exercise the actual signed and candidate Wave format callbacks, without loading a driver."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from uuid import UUID

from compare import map_address, verified_artifact
from replay import ANALOG_FORMAT, BASIC, CATEGORIES, Frozen, GET, INVALID_DEVICE_REQUEST, SYS_SHA, require

SET, OVERFLOW, TOO_SMALL, INVALID, NO_MATCH = 2, 0x80000005, 0xc0000023, 0xc000000d, 0xc0000272
PIN = UUID('8c134960-51ad-11cf-878a-94f801c10000')
DAC = UUID('507ae360-c554-11d0-8a2b-00a0c9255ac1')
AUDIO, PCM, SPEC = ANALOG_FORMAT[0], UUID('00000001-0000-0010-8000-00aa00389b71'), UUID('05589f81-c356-11ce-bf01-00aa0055595a')
F = 0xffffffff


def ks_format(*, rate=48000, channels=2, bits=16, legacy=False, subtype=PCM):
    frame = channels * (bits // 8)
    wfx = struct.pack('<HHIIHH', 1 if legacy else 0xfffe, channels, rate, rate * frame, frame, bits)
    if not legacy:
        wfx += struct.pack('<HHI', 22, bits, 3) + subtype.bytes_le
    return struct.pack('<IIII', 64 + len(wfx), 0, frame, 0) + AUDIO.bytes_le + PCM.bytes_le + SPEC.bytes_le + wfx


def binding(driver, wave, handler, flags):
    filt = driver.words(wave, 12)
    require(filt[0] == 0 and filt[2:4] == (64, 2) and filt[5:7] == (16, 1) and filt[8] == 2
            and filt[10:] == (0, 0), 'unexpected Wave filter layout')
    require(driver.guid(driver.words(filt[7], 4)[2]) == DAC and
            driver.words(filt[9], 8) == (F, 0, 0, 1, 0, 0, F, 1), 'wrong Wave path through DAC')
    for pin, flow, comm in ((0, 1, 1), (1, 2, 0)):
        p = driver.words(filt[4] + pin * filt[2], 16)
        require(p[8] == 1 and p[10:12] == (flow, comm) and driver.guid(p[12]) == CATEGORIES[0], 'wrong Wave pin')
        rng, = driver.words(p[9], 1)
        guids = tuple(driver.guid(rng + off) for off in (16, 32, 48))
        require(guids == ((AUDIO, PCM, SPEC) if pin == 0 else ANALOG_FORMAT), 'wrong Wave pin range')
        if pin == 0:
            require(driver.words(rng + 64, 5) == (2, 16, 16, 48000, 48000), 'wrong host PCM range')
    auto = driver.words(filt[1], 10)
    require(auto[:2] == (16, 1) and auto[3:] == (0,) * 7, 'wrong Wave automation table')
    item = auto[2]
    setptr, prop, access, ptr = driver.words(item, 4)
    require(driver.guid(setptr) == PIN and prop == 14 and access == flags and ptr == handler | 1,
            'wrong Wave property ID, access or registered Thumb callback')
    driver.checked_rva(handler, 2, executable=True)
    return item, ptr


def suite(driver, bound, current):
    n = 0
    flags = BASIC | SET | (GET if current else 0)
    fixed = ks_format()
    instances = ((0, 8), (0, 4), (1, 8), (2, 8), (None, 8), (0, 3))

    def check(label, pin, length, verb, cap, expect, *, initial=b'', null=False):
        nonlocal n
        got = driver.call(*bound, pin, verb, cap, instance_size=length, initial=initial, null_value=null)
        status, size, prefix = expect
        before = initial.ljust(cap, b'\xa5')
        want = status, size, prefix + before[len(prefix):]
        require(got == want, f'{label} (pin={pin} instance={length} verb={verb:#x} cap={cap}): {got!r} != {want!r}')
        n += 1
        return got[2][:size]

    for pin, length in instances:
        host = pin == 0 and length >= 4
        for cap, null in ((0, False), (3, False), (4, False), (39, False), (40, False), (44, False), (4, True)):
            if not host and current:
                expect = INVALID_DEVICE_REQUEST, cap, b''
            elif cap < 4:
                expect = (TOO_SMALL if cap else OVERFLOW), 4, b''
            elif null:
                expect = INVALID, cap, b''
            else:
                desc = struct.pack('<10I', flags, 40, *([0] * 8)) if cap >= 40 else struct.pack('<I', flags)
                expect = 0, len(desc), desc
            check('support', pin, length, BASIC, cap, expect, null=null)
        # The signed release does not register GET. Do not bypass its property table.
        if current:
            for cap, null in ((0, False), (4, False), (103, False), (104, False), (120, False), (104, True)):
                if not host:
                    expect = INVALID_DEVICE_REQUEST, cap, b''
                elif cap < len(fixed):
                    expect = (TOO_SMALL if cap else OVERFLOW), len(fixed), b''
                elif null:
                    expect = INVALID, len(fixed), b''
                else:
                    expect = 0, len(fixed), fixed
                data = check('get', pin, length, GET, cap, expect, null=null)
                if host and expect[0] == 0:
                    check('get -> set', pin, length, SET, len(data), (0, len(data), b''), initial=data)
        for label, payload, null, status in (
            ('native', fixed, False, 0), ('legacy', ks_format(legacy=True), False, 0),
            ('44.1 kHz', ks_format(rate=44100), False, NO_MATCH), ('mono', ks_format(channels=1), False, NO_MATCH),
            ('24-bit', ks_format(bits=24), False, NO_MATCH), ('non-PCM extensible', ks_format(subtype=UUID(int=3)), False, NO_MATCH),
            ('truncated', fixed[:-1], False, INVALID), ('short header', fixed[:63], False, INVALID),
            ('no buffer', fixed, True, INVALID), ('empty', b'', False, INVALID)):
            check(label, pin, length, SET, len(payload), (status if host else INVALID_DEVICE_REQUEST, len(payload), b''),
                  initial=payload, null=null)
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('build', type=Path, help='full private audio-windows build directory')
    args = ap.parse_args()
    build = args.build
    new, linkmap, sha = verified_artifact(build/'unsigned/MochaAud.sys', build/'MochaAud.map', build/'build.json')
    old = Frozen()
    new_wave = map_address(linkmap, '?WaveFilter@@3UPCFILTER_DESCRIPTOR@@A', new)
    new_handler = map_address(linkmap, '?ProposeFormat@@YAJPAU_PCPROPERTY_REQUEST@@@Z', new)
    config = ((old, False, old.base + 0x8000, old.base + 0x22a0, SYS_SHA), (new, True, new_wave, new_handler, sha))
    receipt = []
    for driver, current, wave, handler, digest in config:
        access = BASIC | SET | (GET if current else 0)
        bound = binding(driver, wave, handler, access)
        reqs = suite(driver, bound, current)
        receipt.append(dict(candidate=current, sys_sha256=digest, wave_rva=hex(wave-driver.base), callback_rva=hex(handler-driver.base),
                            declared_access=hex(access), checked_requests=reqs))
    print(json.dumps(dict(scope='Offline ARM callback replay only', implementations=receipt, format_bytes=len(ks_format()),
                          format_sha256=hashlib.sha256(ks_format()).hexdigest(), hardware_tested=False), indent=2))


if __name__ == '__main__':
    main()
