#!/usr/bin/python3 -B
"""Prepare or verify immutable review inputs for the audio CAR-split repair; never sign, install or contact a device."""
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
SPLIT_DIR = BUILD / 'audio-car-split-1/unsigned'
OUT = BUILD / 'Mocha-15035-speaker-car-split-publisher-review.zip'
SYS_BLOB, INF_BLOB = 'MochaAud.sys.unsigned.bin', 'MochaAud.inf.reference.bin'
EVIDENCE = {
    'verification.json': '618841a27916e91b5b00f4940778b5f813cfbc1409ae34ed06c9d880817e4f25',
    'table-pair.json': 'cf32d81da97602397b9d489e96f550da9ede4b5dc92510c99488a266152716b4',
}
SPLIT_SHA = 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05'
SPLIT_SIP = 'a199469bb03ca216bb64464fab91fadfb7bbda891dbcbfff13c218c1c23ac997'
INF_SHA = '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d'
NOTICE = b'''Publisher review only. This is NOT a signed driver package or installation medium.
The unsigned driver and field INF are exact offline review inputs. No CAT, certificate,
installer or boot image is supplied. Do not place these unsigned bytes on the tablet.

The reviewed ARM32 speaker repair splits the audio CAR resource declaration around the
six GPU clock/reset words at offsets [0x280, 0x298). It independently validates low and
high CAR ranges, rejects overlapping or incomplete layouts before the first mapping, and
keeps register access bounded to the audio-owned words. The paired table-pair receipt
records the required DSDT/ASL change; verification.json records resource, register,
playback and failure-path replay evidence. These are host/model checks only and do not
prove Windows startup, speaker output, GPU operation, or hardware compatibility.

A returned package under the current same-publisher policy must still contain only the
final MochaAud.cat, MochaAud.inf and MochaAud.sys. This archive is unsigned review
material and cannot supply signing authority or authorize installation.
'''


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def split_reference():
    import field
    raw = (SPLIT_DIR / intake.SYS).read_bytes()
    info = field.pe_info(raw)
    require((digest(raw), info['sip'], info['cert']) == (SPLIT_SHA, SPLIT_SIP, (0, 0)),
            'unexpected split reference')
    require(intake.file_sha(SPLIT_DIR / intake.INF) == INF_SHA,
            'split reference INF differs from field INF')
    return raw


def inputs():
    program = split_reference()
    inf = (SPLIT_DIR / intake.INF).read_bytes()
    evidence = {}
    for name, pin in EVIDENCE.items():
        data = (HERE / name).read_bytes()
        require(digest(data) == pin, 'evidence changed: ' + name)
        evidence[name] = data
    pair = json.loads(evidence['table-pair.json'])
    verification = json.loads(evidence['verification.json'])
    require(pair['input_sha256']['driver_receipt'] == EVIDENCE['verification.json'],
            'table pair does not reference verification receipt')
    require(verification['driver_artifacts']['split']['unsigned/MochaAud.sys'] == SPLIT_SHA,
            'verification does not reference split SYS')
    info = {
        'schema': 'mocha-15035-speaker-car-split-publisher-review-v1',
        'scope': 'offline publisher review only; unsigned; not for device use',
        'target': {'hardware_id': intake.field.HWID, 'machine': 'ARMNT', 'windows_build': 15035},
        'payloads': {name: {'bytes': len(data), 'sha256': digest(data)}
                     for name, data in ((SYS_BLOB, program), (INF_BLOB, inf))},
        'unsigned_program_sip_sha256': SPLIT_SIP,
        'model_evidence_sha256': EVIDENCE,
        'repair_contract': {'car_base': '0x60006000', 'gpu_gap': '[0x280, 0x298)',
                           'dsdt_required': True, 'first_mapping_rejects_invalid_layouts': True},
        'current_intake_profile': {'reference_certificate_der_sha256': intake.LEAF,
                                   'signed_return_names': list(intake.NAMES)},
    }
    return {'REVIEW.txt': NOTICE, 'manifest.json': (json.dumps(info, indent=2, sort_keys=True) + chr(10)).encode(),
            SYS_BLOB: program, INF_BLOB: inf, **evidence}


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
    require(raw == archive(members), 'review archive bytes do not match canonical inputs')
    with ZipFile(BytesIO(raw)) as z:
        require(z.namelist() == sorted(members), 'unexpected review members')
        for name, data in members.items():
            require(z.read(name) == data, 'changed review payload: ' + name)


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
