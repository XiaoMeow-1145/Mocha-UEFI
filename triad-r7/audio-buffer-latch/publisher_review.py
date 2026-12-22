#!/usr/bin/python3 -B
"""Prepare or verify immutable review inputs for the buffer-latch speaker repair; never sign, install or contact a publisher."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from zipfile import ZipFile, ZipInfo, ZIP_STORED

HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
sys.path.insert(0, str(TRIAD / 'audio-release-intake'))
sys.path.insert(0, str(TRIAD / 'audio-field-proposal'))

import intake

BUILD = intake.ROOT / 'build/windows-triad-r7'
LATCH_DIR = BUILD / 'audio-buffer-latch-1/unsigned'
OUT = BUILD / 'Mocha-15035-speaker-buffer-latch-publisher-review.zip'
SYS_BLOB, INF_BLOB = 'MochaAud.sys.unsigned.bin', 'MochaAud.inf.reference.bin'
LATCH_SHA = '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35'
LATCH_SIP = '911b807bbe1e5ad820134cc4a50240da9335fc9e41cad84d1db4cec4b982cfe3'
EVIDENCE = {
    'comparison.json': 'e5da48db27900192d4c41fc7848032eb10e4693b9e2105a65a95e250cdbe081b',
    'lifecycle.json': '9043b1ca908aac7a73fbe7bae5f5773d9733df01f6a9fb84ed041a21425cb3aa',
}
NOTICE = b'''Publisher review only. This is NOT a signed driver package or installation medium.
The two .bin payloads are exact offline review inputs. No CAT, certificate, installer
or boot image is supplied. Do not place these unsigned bytes on the tablet.

The reviewed ARM32 speaker repair extends the earlier format-discovery and playback
watchdog fix with a buffer-latch correction. When a stream stop or buffer return
fails to quiesce the board, the fault is now latched and preserved even if a later
cleanup succeeds. Allocating a new buffer after a latched fault returns 0xc0000185
instead of silently restarting play. Recovery requires an explicit client STOP that
succeeds. Neither mechanism has been verified on this tablet.

A return under the current same-publisher review profile must contain only the final
MochaAud.cat, MochaAud.inf and MochaAud.sys. It must retain the field INF and the
exact reviewed program, plus a valid embedded and catalog signature under the
pinned field publisher. The catalog must cover both final named members. Review
that return with the separate audio-buffer-latch return checker under unchanged policy.
This archive cannot supply signing authority. The original local release tool used
an ephemeral key. No private key or additional trust anchor is requested.
'''


def digest(data):
    return sha256(data).hexdigest()


def latch_reference():
    """Read and verify the unsigned buffer-latch SYS."""
    import field as _field
    raw = (LATCH_DIR / intake.SYS).read_bytes()
    info = _field.pe_info(raw)
    intake.require(
        (digest(raw), info['sip'], info['cert']) == (LATCH_SHA, LATCH_SIP, (0, 0)),
        'unexpected latch reference'
    )
    intake.require(
        intake.file_sha(LATCH_DIR / intake.INF) == intake.PINS[intake.INF],
        'latch reference INF differs from field INF'
    )
    return raw


def inputs():
    program = latch_reference()
    inf = (LATCH_DIR / intake.INF).read_bytes()
    intake.require(digest(inf) == intake.PINS[intake.INF], 'reference INF changed')
    for name, pin in EVIDENCE.items():
        intake.require(digest((HERE / name).read_bytes()) == pin, 'evidence changed: ' + name)
    info = {
        'schema': 'mocha-15035-speaker-buffer-latch-publisher-review-v1',
        'scope': 'offline publisher review only; unsigned; not for device use',
        'target': {'hardware_id': intake.field.HWID, 'machine': 'ARMNT', 'windows_build': 15035},
        'payloads': {name: {'bytes': len(data), 'sha256': digest(data)}
                     for name, data in ((SYS_BLOB, program), (INF_BLOB, inf))},
        'unsigned_program_sip_sha256': LATCH_SIP,
        'model_evidence_sha256': EVIDENCE,
        'current_intake_profile': {'reference_certificate_der_sha256': intake.LEAF,
                                   'signed_return_names': list(intake.NAMES)},
    }
    return {'REVIEW.txt': NOTICE, 'manifest.json': (json.dumps(info, indent=2, sort_keys=True) + chr(10)).encode(),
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
            intake.require(z.read(name) == data, 'changed review payload: ' + name)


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
