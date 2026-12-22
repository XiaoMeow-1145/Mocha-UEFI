#!/usr/bin/python3
"""Replay the discovery-only change and actual stream admission on three ARMNT drivers."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
from make_pair import BASE, DEST, FILTER, HERE, ROOT, change, sha, stage
sys.path.insert(0, str(HERE.parent / 'audio-contract'))
from compare import map_address
from formats import AUDIO, PCM, SPEC, BASIC, GET, SET, INVALID, NO_MATCH, binding, ks_format, suite as format_suite
from pin_admission import FMT, OUT, PORT_A, suite as admission_suite
from registration import Run
from replay import DriverImage, Frozen, INVALID_DEVICE_REQUEST, SYS_SHA, require
from route_linked import OLD_MAP, OLD_MAP_SHA, WAVE

DEFER = 0xc00000bb
PROP = '?ProposeFormat@@YAJPAU_PCPROPERTY_REQUEST@@@Z'
PINS = {'control': 'b51b681275787d30a96f010f8236bff1042af115aecaa990bb35065ec7af5d9d',
        'candidate': 'e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4'}
QEMU = HERE.parent / 'qemu-audio-format/measured.json'


def images(pair):
    info = json.loads((pair/'pair.json').read_bytes())
    require(info['changed_sources'] == [FILTER] and info['control_filter'] == BASE and not info['signed'] and
            sha(HERE/'pcm-discovery.patch') == info['patch_sha256'], 'Private pair source delta mismatch')
    require(sha(OLD_MAP) == OLD_MAP_SHA, 'Wrong signed companion map')
    out = [('signed', Frozen(), OLD_MAP.read_text('ascii'), SYS_SHA)]
    with tempfile.TemporaryDirectory(prefix='mocha-proposal-source-') as d:
        tree = Path(d)
        stage(tree)
        for label, digest in PINS.items():
            f = pair / label
            if label == 'candidate':
                change(tree)
            report = json.loads((f/'build.json').read_bytes())
            require(report['target'] == 'ARMNT 15035' and not report['endpoint_only'] and
                    report['sys_sha256'] == info[label+'_sys'] == digest and
                    sha(f/'MochaAud.map') == report['map_sha256'], 'Wrong private build or map: ' + label)
            require(report['sources'][FILTER]['sha256'] == info[label+'_filter'] and
                    all(sha(tree/k) == v['sha256'] for k, v in report['sources'].items()), 'Source identity: '+label)
            blob = (f/'unsigned/MochaAud.sys').read_bytes()
            require(sha256(blob).hexdigest() == digest, 'Wrong linked image: '+label)
            img = DriverImage(blob)
            sig = img.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            require(img.pe.verify_checksum() and not (sig.Size or sig.VirtualAddress), 'Expected unsigned private SYS')
            out.append((label, img, (f/'MochaAud.map').read_text('ascii'), digest))
    return out


def headers():
    require(sha(QEMU) == '17e7039a715a3a033a692c72e748413e319a540abc532a001096c81a30374c8e', 'Wrong builder replay')
    rows = json.loads(QEMU.read_bytes())['paths']
    h = {}
    for tag in (1, 0x92, 0x164):
        for fill in (0, 0xa5):
            data = (struct.pack('<I',64) + bytes([fill])*12 + AUDIO.bytes_le + struct.pack('<I',tag)
                    + PCM.bytes_le[4:] + SPEC.bytes_le)
            checks = [r for r in rows if int(r['tag'],16) == tag and r['initial_fill'] == fill]
            require(len(checks) == 2 and {r['pin'] for r in checks} == {0,1} and
                    all(r['query_sha256'] == sha256(data).hexdigest() for r in checks), 'Not a builder-format replay')
            h[tag,fill] = data
    return h


def proposals(label, img, syms, h):
    current = label != 'signed'
    flags = BASIC | SET | (GET if current else 0)
    cb = binding(img, map_address(syms, WAVE, img), map_address(syms, PROP, img), flags)
    seen = {}
    def check(name, data, expected, pin=0, size=8, null=False):
        got = img.call(*cb, pin, SET, len(data), instance_size=size, initial=data, null_value=null)
        require(got == (expected, len(data), data), f'{label} {name}: status {got[0]:#x}, expected {expected:#x} (or mutated value)')
        seen[name] = '0x%08x' % got[0]
    for (tag, fill), data in h.items():
        for pin in (0,1):
            status = INVALID_DEVICE_REQUEST if pin else DEFER if label == 'candidate' and tag == 1 else NO_MATCH
            check(f'tag-{tag:04x}-fill-{fill:02x}-pin-{pin}', data, status, pin)
    pcm = h[1,0]
    for name, offset in [('major',16), ('subtype',32), ('specifier',48)]:
        bad = bytearray(pcm); bad[offset+15] ^= 1
        check('wrong-'+name, bytes(bad), NO_MATCH)
    check('59-byte-input', pcm[:59], INVALID)
    check('size-over-capacity', struct.pack('<I',65)+pcm[4:], INVALID)
    check('undersize-declared', struct.pack('<I',63)+pcm[4:], NO_MATCH)
    check('extra-byte', pcm+b'\x00', NO_MATCH)
    check('null-value', pcm, INVALID, null=True)
    check('no-instance', pcm, INVALID_DEVICE_REQUEST, pin=None, size=0)
    check('short-instance', pcm, INVALID_DEVICE_REQUEST, size=3)
    check('absent-pin', pcm, INVALID_DEVICE_REQUEST, pin=2)
    for name, data, want in [('pcm48k',ks_format(),0), ('legacy48k',ks_format(legacy=True),0),
                             ('44100',ks_format(rate=44100),NO_MATCH), ('mono',ks_format(channels=1),NO_MATCH),
                             ('24-bit',ks_format(bits=24),NO_MATCH)]:
        check(name, data, want)
    return seen, format_suite(img, cb, current)


def streams(img, syms, h):
    env = Run(img, syms, 'ok')
    env.check()
    wave = env.ports['Wave']['mini']
    env.table(PORT_A, {i:'unexpected stream callback' for i in range(10)})
    base = env.allocs.copy()
    count = 0
    def create(data, expected, pin=0, capture=0):
        nonlocal count
        env.u.mem_write(FMT, data)
        env.u.mem_write(OUT-4, b'\xa5'*12)
        rc = env.method(wave, 6, OUT, PORT_A, pin, capture, FMT)
        stream = env.r(OUT)
        require(rc == expected and env.r(OUT-4) == env.r(OUT+4) == 0xa5a5a5a5 and
                bytes(env.u.mem_read(FMT,len(data))) == data, f'NewStream changed buffer or status: {rc:#x}')
        require((not rc and stream and set(env.allocs) == set(base) | {stream}) or
                (rc and not stream and env.allocs == base), 'Stream creation lifetime mismatch')
        count += 1
        return stream
    for data in h.values():
        create(data, NO_MATCH)
    create(ks_format(rate=44100), NO_MATCH)
    create(ks_format(), INVALID, pin=1)
    create(ks_format(), INVALID, capture=1)
    stream = create(ks_format(), 0)
    for data, status in [*((x,NO_MATCH) for x in h.values()), (ks_format(bits=24),NO_MATCH), (ks_format(),0)]:
        env.u.mem_write(FMT, data)
        require(env.method(stream, 3, FMT) == status, 'Unexpected SetFormat status')
    require(env.method(stream,2) == 0 and env.allocs == base, 'Stream release leaked an allocation')
    admission_suite(img, syms)
    return dict(new_stream_calls=count, set_format_calls=len(h)+2, all_headers_refused=True,
                complete_48k_stereo_created_and_released=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pair', type=Path, default=DEST)
    opts = p.add_mutually_exclusive_group()
    opts.add_argument('--record-new', type=Path); opts.add_argument('--verify', type=Path)
    args = p.parse_args()
    h, records = headers(), {}
    for label, img, syms, digest in images(args.pair):
        props, n = proposals(label, img, syms, h)
        stream = streams(img, syms, h)
        records[label] = dict(sys_sha256=digest, proposals=props, existing_format_checks=n, stream_checks=stream)
        print(f'{label}: {len(props)} proposal controls and {n} existing property checks; header-only NewStream and SetFormat refused; full PCM admitted.')
    a, b = (records[label]['proposals'] for label in ('control','candidate'))
    delta = sorted(k for k in a if a[k] != b[k])
    require(delta == ['tag-0001-fill-00-pin-0','tag-0001-fill-a5-pin-0'] and a == records['signed']['proposals'],
            'Unexpected discovery behavior change')
    report = dict(kind='linked-armnt-driver-replay', implementations=records, changed_cases=delta,
                  whole_windows_stack=False, hardware_tested=False, audio_played=False)
    if args.record_new:
        with args.record_new.open('x') as f: json.dump(report,f,indent=2); f.write('\n')
    if args.verify:
        require(json.loads(args.verify.read_bytes()) == report, 'Saved results do not match the fresh replay')
    print('Only the two builder-PCM host cases changed: NO_MATCH -> NOT_SUPPORTED. No real endpoint, DMA or audio.')


if __name__ == '__main__':
    main()
