#!/usr/bin/python3 -B
"""Prepare or verify immutable review inputs; never sign, install or contact a publisher."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_STORED

import intake

HERE = Path(__file__).resolve().parent
BUILD = intake.ROOT / 'build/windows-triad-r7'
OUT = BUILD / 'Mocha-15035-speaker-publisher-review.zip'
SYS_BLOB, INF_BLOB = 'MochaAud.sys.unsigned.bin', 'MochaAud.inf.reference.bin'
EVIDENCE = {
    'guard.json': '1ba4a2b556c2355101fd12708045f4504c14ef288b23a2c441fcda471096b55d',
    'guard-route.json': 'ce9a643ad5631774e3e724a7253758ae71efe683fa46785fddc2ac1d5ac6cc72',
}
NOTICE = b'''Publisher review only. This is NOT a signed driver package or installation medium.
The two .bin payloads are exact offline review inputs. No CAT, certificate, installer
or boot image is supplied. Do not place these unsigned bytes on the tablet.

The reviewed ARM32 speaker repair changes discovery of the 64-byte PCM capability
query, not the accepted stream format. It also contains a playback watchdog tested
on a peripheral model. Neither mechanism has been verified on this tablet.

A return under the current same-publisher review profile must contain only the final
MochaAud.cat, MochaAud.inf and MochaAud.sys. It must retain the field INF and the
exact reviewed program, plus a valid embedded and catalog signature under the
pinned field publisher. The catalog must cover both final named members. Review
that return with the separate audio-release-intake checker under unchanged policy.
This archive cannot supply signing authority. The original local release tool used
an ephemeral key. No private key or additional trust anchor is requested.
'''


def digest(data):
    return sha256(data).hexdigest()


def inputs():
    program = intake.guarded_reference()
    inf = (intake.GUARDED_DIR / intake.INF).read_bytes()
    intake.require(digest(inf) == intake.PINS[intake.INF], 'reference INF changed')
    for name, pin in EVIDENCE.items():
        intake.require(digest((HERE / name).read_bytes()) == pin, 'evidence changed: '+name)
    info = {
        'schema': 'mocha-15035-speaker-publisher-review-v1',
        'scope': 'offline publisher review only; unsigned; not for device use',
        'target': {'hardware_id': intake.field.HWID, 'machine': 'ARMNT', 'windows_build': 15035},
        'payloads': {name: {'bytes': len(data), 'sha256': digest(data)}
                     for name, data in ((SYS_BLOB, program), (INF_BLOB, inf))},
        'unsigned_program_sip_sha256': intake.GUARDED_SIP,
        'model_evidence_sha256': EVIDENCE,
        'current_intake_profile': {'reference_certificate_der_sha256': intake.LEAF,
                                   'signed_return_names': list(intake.NAMES)},
    }
    return {'REVIEW.txt': NOTICE, 'manifest.json': (json.dumps(info, indent=2, sort_keys=True)+chr(10)).encode(),
            SYS_BLOB: program, INF_BLOB: inf}


def archive(members):
    out = BytesIO()
    with ZipFile(out, 'w', compression=ZIP_STORED) as z:
        for name, data in sorted(members.items()):
            entry = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            z.writestr(entry, data)
    return out.getvalue()


def verify(raw, members):
    intake.require(raw == archive(members), 'review archive bytes do not match canonical inputs')
    with ZipFile(BytesIO(raw)) as z:
        intake.require(z.namelist() == sorted(members), 'unexpected review members')
        for name, data in members.items():
            intake.require(z.read(name) == data, 'changed review payload: '+name)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--create', action='store_true', help='exclusively create the fixed review archive')
    group.add_argument('--verify', action='store_true', help='verify the existing fixed archive')
    args = p.parse_args()
    members = inputs()
    if args.create:
        raw = archive(members)
        verify(raw, members)
        with OUT.open('xb') as f:
            f.write(raw)
    raw = OUT.read_bytes()
    verify(raw, members)
    print(f'Publisher review only, {len(members)} members, {len(raw)} bytes, SHA-256 {digest(raw)}')


if __name__ == '__main__':
    main()
