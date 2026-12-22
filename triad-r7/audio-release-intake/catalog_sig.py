#!/usr/bin/env python3
"""Offline primary-signature check for existing Mocha audio catalogs, not Windows trust.

verify_catalog_signature(path_or_bytes) returns a JSON-ready report. Accept only
status == "verified". A claimed_signer is unverified SignerInfo metadata; only
verified_signers identifies certificates whose public keys verified the message.
This does not check INF/SYS membership, signer authorization, validity dates,
time-stamps, chain policy, revocation, or guest acceptance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

# Reuse the public-only routines underpinning avwifi-package/catalogs.py without
# importing its package-building/signing dependencies or permanently moving sys.path.
_ROOT = Path(__file__).resolve().parents[2]
_path, _bytecode = sys.path[:], sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(_ROOT / 'windows-desktop/sdmmc3-driver'), str(_ROOT / 'touch-platform')]
    from catalog_trial import CTL, SHA256_OID, SIGNED_DATA, der_fields
    from return_preflight import CAT_LIST, CONTENT_TYPE, MESSAGE_DIGEST, attribute_map, verified_signers
finally:
    sys.path[:] = _path
    sys.dont_write_bytecode = _bytecode

MAX_CATALOG_BYTES = 2 << 20
RSA_ENCRYPTION = bytes.fromhex('2a864886f70d010101')


class UnsupportedProfile(ValueError):
    """A signing flavor this verifier does not claim to handle."""


def _support(ok, reason):
    if not ok:
        raise UnsupportedProfile(reason)


def _algorithm(encoded, oid):
    fields = der_fields(encoded)
    return fields in ([(6, oid)], [(6, oid), (5, b'')])


def _signed_content(raw, report):
    outer, = der_fields(raw, [0x30])
    oid, wrapper = der_fields(outer, [6, 0xa0])
    _support(oid == SIGNED_DATA, 'not PKCS#7 SignedData')
    signed, = der_fields(wrapper, [0x30])
    fields = der_fields(signed)
    tags = [tag for tag, _ in fields]
    if tags[-1:] == [0x31] and not fields[-1][1]:
        raise ValueError('unsigned catalog: no primary signer')
    _support(tags == [2, 0x31, 0x30, 0xa0, 0x31] and fields[0][1] == b'\x01',
             'expected v1 SignedData with an embedded certificate and no CRLs')
    _, algorithms, content, certs, signers = (v for _, v in fields)
    digests = der_fields(algorithms)
    _support(len(digests) == 1 and digests[0][0] == 0x30 and _algorithm(digests[0][1], SHA256_OID),
             'only SHA-256 SignedData is supported')
    encapsulated = der_fields(content)
    _support([t for t, _ in encapsulated] == [6, 0xa0], 'detached or unsupported content encoding')
    kind, wrapper = (v for _, v in encapsulated)
    wrapped = der_fields(wrapper)
    _support(kind == CTL and len(wrapped) == 1 and wrapped[0][0] == 0x30,
             'expected the native Microsoft CTL SEQUENCE, not detached or OCTET STRING content')
    ctl = wrapped[0][1]  # Authenticode hashes the SEQUENCE value (no tag or length).
    ctl_fields = der_fields(ctl)
    _support(ctl_fields and ctl_fields[0][0] == 0x30 and der_fields(ctl_fields[0][1]) == [(6, CAT_LIST)],
             'not a Microsoft catalog-list CTL')
    entries = der_fields(signers)
    _support(len(entries) == 1 and entries[0][0] == 0x30 and [t for t, _ in der_fields(certs)] == [0x30],
             'only one primary signer and one embedded certificate are supported')
    signer = der_fields(entries[0][1])
    _support([tag for tag, _ in signer] == [2, 0x30, 0x30, 0xa0, 0x30, 4] and signer[0][1] == b'\x01',
             'expected issuer+serial and signed attributes; nested signatures/timestamps are unsupported')
    _, sid, digest_alg, attrs, sig_alg, signature = (v for _, v in signer)
    _support(_algorithm(digest_alg, SHA256_OID) and _algorithm(sig_alg, RSA_ENCRYPTION),
             'only SHA-256 and RSA PKCS#1 v1.5 primary signatures are supported')
    if not signature:
        raise ValueError('empty primary signature')
    issuer, serial = der_fields(sid, [0x30, 2])
    report['claimed_signer'] = {'issuer_name_value_hex': issuer.hex(), 'serial_hex': serial.hex(),
                                'embedded_certificate_sha256': hashlib.sha256(certs).hexdigest()}
    signed_attrs = attribute_map(attrs)
    if der_fields(signed_attrs.get(CONTENT_TYPE, b'')) != [(6, CTL)]:
        raise ValueError('signed contentType does not identify the encapsulated CTL')
    digest = hashlib.sha256(ctl).digest()
    report['ctl_content_sha256'] = digest.hex()
    report['content_digest_matches'] = der_fields(signed_attrs.get(MESSAGE_DIGEST, b'')) == [(4, digest)]
    if not report['content_digest_matches']:
        raise ValueError('signed messageDigest does not match the encapsulated CTL')
    return ctl


def _read_catalog(path):
    # Opening nonblocking lets us reject a FIFO without hanging on a writer.
    with open(path, 'rb', opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError('catalog path is not a regular file')
        return stream.read(MAX_CATALOG_BYTES + 1)


def verify_catalog_signature(source: bytes | str | os.PathLike[str]) -> dict:
    """Check one DER CAT (bounded regular path, or bytes already read by the caller)."""
    is_bytes = isinstance(source, bytes)
    report = {'input_type': 'bytes' if is_bytes else 'path', 'path': None if is_bytes else os.fsdecode(source),
              'catalog_sha256': None, 'ctl_content_sha256': None, 'status': 'error', 'reason': None,
              'claimed_signer': None, 'content_digest_matches': None, 'cms_signature_valid': None,
              'verified_signers': [], 'member_bytes_evaluated': False, 'guest_trust_evaluated': False}
    try:
        raw = source if is_bytes else _read_catalog(source)
        _support(len(raw) <= MAX_CATALOG_BYTES, 'catalog exceeds the 2 MiB verifier limit')
        report['catalog_sha256'] = hashlib.sha256(raw).hexdigest()
        ctl = _signed_content(raw, report)
        # -binary -noverify skips only chain validation. OpenSSL checks the primary
        # signature using the signer cert and must return exactly our CTL octets.
        identities = verified_signers(raw, ctl, 1)
        if identities[0]['certificate_sha256'] != report['claimed_signer']['embedded_certificate_sha256']:
            raise ValueError('verified signer does not match the embedded certificate')
        report.update(status='verified', cms_signature_valid=True, verified_signers=identities)
    except UnsupportedProfile as exc:
        report.update(status='unsupported', reason=str(exc))
    except ValueError as exc:
        report.update(status='invalid', cms_signature_valid=False, reason=str(exc))
    except (OSError, subprocess.SubprocessError) as exc:
        report.update(status='error', reason=str(exc))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('catalog', help='path to a DER .cat, or - to read catalog bytes from stdin')
    name = parser.parse_args().catalog
    result = verify_catalog_signature(sys.stdin.buffer.read(MAX_CATALOG_BYTES + 1) if name == '-' else name)
    print(json.dumps(result, indent=2))
    return {'verified': 0, 'invalid': 1, 'unsupported': 2, 'error': 3}[result['status']]


if __name__ == '__main__':
    raise SystemExit(main())
