#!/usr/bin/env python3
"""Read-only content preflight for a signed return of this exact Mocha candidate.

Not a Windows trust verifier, package installer, catalog generator or OEM matcher.
Requires Python 3 and the OpenSSL CLI; never installs a certificate or driver.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import struct
import subprocess
import tempfile

from package_review import AUTH, CAT, INF, RAW, SYS, V2_INF_SHA256
from catalog_trial import (CTL, INDIRECT_DATA, INF_SIP, PE_SIP, SHA256_OID, SIGNED_DATA,
                           der_fields, image_hashes)

CONTENT_TYPE = bytes.fromhex('2a864886f70d010903')
MESSAGE_DIGEST = bytes.fromhex('2a864886f70d010904')
CAT_LIST = bytes.fromhex('2b0601040182370c0101')
CAT_MEMBER_V2 = bytes.fromhex('2b0601040182370c0103')
MAX_SIZE = {INF: 1 << 20, SYS: 1 << 20, CAT: 2 << 20}
REVIEWED_INF_SHA256 = {'v1': RAW[INF], 'v2': V2_INF_SHA256}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def flat_files(folder):
    """Only read the three flat regular files, bounded in size. No archive extraction."""
    root = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        names = os.listdir(root)
        require(sorted(n.casefold() for n in names) == sorted(MAX_SIZE),
                'expected only the three named INF/SYS/CAT files (no duplicates or extras)')
        data = {}
        for name in names:
            key = name.casefold()
            meta = os.stat(name, dir_fd=root, follow_symlinks=False)
            require(stat.S_ISREG(meta.st_mode), 'expected regular file: ' + name)
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
            with os.fdopen(fd, 'rb') as f:
                st = os.fstat(fd)
                require(stat.S_ISREG(st.st_mode) and os.path.samestat(st, meta)
                        and 0 < st.st_size <= MAX_SIZE[key], 'unexpected size or file: ' + name)
                data[key] = f.read(MAX_SIZE[key] + 1)
                require(len(data[key]) == st.st_size, 'changed size while reading: ' + name)
        return data
    finally:
        os.close(root)


def sha256(data):
    return hashlib.sha256(data).digest()


def member_specs(files):
    specs = {}
    for name, raw in files.items():
        if name.endswith('.inf'):
            specs[name] = (sha256(raw), INF_SIP)
        elif name.endswith('.sys'):
            specs[name] = (image_hashes(raw)['sha256'], PE_SIP)
        else:
            raise ValueError('not a supported driver member: ' + name)
    return specs


def attribute_map(data):
    result = {}
    for tag, attr in der_fields(data):
        require(tag == 0x30, 'invalid attribute')
        oid, values = der_fields(attr, [6, 0x31])
        require(oid not in result, 'duplicate attribute')
        result[oid] = values
    return result


def alg_oid(algorithm):
    fields = der_fields(algorithm)
    require(fields and fields[0][0] == 6 and fields[1:] in ([], [(5, b'')]),
            'unsupported algorithm identifier')
    return fields[0][1]


def openssl(args, data):
    proc = subprocess.run(['openssl', *args], input=data, capture_output=True, timeout=20)
    if proc.returncode:
        raise ValueError('OpenSSL ' + args[0] + ' failed: ' +
                         proc.stderr.decode(errors='replace').strip().split('\n')[0][:300])
    return proc.stdout


def verified_signers(raw, ctl, count):
    # MS PKCS#7 encapsulates a CTL SEQUENCE, not a CMS OCTET STRING. Its value
    # octets (no tag/length) are exactly the detached content for OpenSSL smime.
    # -noverify skips the chain, not the signatures; PKCS#7 signers are required.
    with tempfile.TemporaryDirectory(prefix='sd3-content-') as d:
        content, signers = Path(d) / 'ctl.bin', Path(d) / 'signers.pem'
        content.write_bytes(ctl)
        recovered = openssl(['smime', '-verify', '-binary', '-inform', 'DER', '-content',
                             str(content), '-noverify', '-signer', str(signers)], raw)
        require(recovered == ctl, 'OpenSSL did not verify the exact encapsulated CTL')
        pems = re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                          signers.read_bytes(), re.S)
    require(len(pems) == count, 'OpenSSL signer count does not match PKCS#7')
    result = []
    for pem in pems:
        lines = openssl(['x509', '-noout', '-subject', '-issuer', '-nameopt', 'RFC2253'], pem)
        names = dict(line.split('=', 1) for line in lines.decode(errors='replace').splitlines())
        result.append({'subject': names['subject'], 'issuer': names['issuer'],
                       'certificate_sha256': sha256(ssl.PEM_cert_to_DER_cert(pem.decode('ascii'))).hex()})
    return result


def verify_catalog(raw, specs):
    """Verify primary signatures and the named expected SHA-256 members, NOT trust.

    Narrow v1 PKCS#7 / Microsoft catalog-v2 / SHA-256 profile. A different
    but valid format can be declined. A servicing catalog may have other members.
    """
    require(specs and 0 < len(raw) <= MAX_SIZE[CAT], 'empty member list or unsupported catalog size')
    outer, = der_fields(raw, [0x30])
    kind, wrapper = der_fields(outer, [6, 0xa0])
    signed, = der_fields(wrapper, [0x30])
    fields = der_fields(signed)
    tags = [t for t, _ in fields]
    require(kind == SIGNED_DATA and tags[:3] == [2, 0x31, 0x30] and tags[-1:] == [0x31]
            and tags[3:-1] in ([], [0xa0], [0xa0, 0xa1]) and fields[0][1] == b'\x01',
            'unsupported PKCS#7 SignedData')
    signers = der_fields(fields[-1][1])
    require(signers, 'CAT has no primary signer (unsigned)')
    require(0xa0 in tags[3:-1] and len(signers) <= 8, 'missing certificates or too many signers')
    require(any(t == 0x30 and alg_oid(a) == SHA256_OID for t, a in der_fields(fields[1][1])),
            'missing SHA-256 SignedData algorithm')
    kind, wrapped = der_fields(fields[2][1], [6, 0xa0])
    require(kind == CTL, 'signed content is not a Microsoft CTL')
    ctl, = der_fields(wrapped, [0x30])
    for t, info in signers:
        sf = der_fields(info)
        st = [k for k, _ in sf]
        require(t == 0x30 and st[:6] == [2, 0x30, 0x30, 0xa0, 0x30, 4] and st[6:] in ([], [0xa1])
                and sf[0][1] == b'\x01' and alg_oid(sf[2][1]) == SHA256_OID, 'unsupported primary signer profile')
        attrs = attribute_map(sf[3][1])
        require(der_fields(attrs.get(CONTENT_TYPE, b'')) == [(6, CTL)] and
                der_fields(attrs.get(MESSAGE_DIGEST, b'')) == [(4, sha256(ctl))],
                'signed attributes do not match the encapsulated CTL')
    identities = verified_signers(raw, ctl, len(signers))
    cf = der_fields(ctl)
    ct = [k for k, _ in cf]
    require(len(ct) >= 5 and ct[:2] == [0x30, 4] and ct[2] in (0x17, 0x18)
            and ct[3:5] == [0x30, 0x30] and ct[5:] in ([], [0xa0])
            and der_fields(cf[0][1]) == [(6, CAT_LIST)] and alg_oid(cf[3][1]) == CAT_MEMBER_V2,
            'unsupported CTL member format')
    found = {}
    for tag, entry in der_fields(cf[4][1]):
        require(tag == 0x30, 'invalid CTL member entry')
        subject, attr_set = der_fields(entry, [4, 0x31])
        for name, (expected, sip_type) in specs.items():
            if subject != expected:
                continue
            attrs = attribute_map(attr_set)
            indirect, = der_fields(attrs.get(INDIRECT_DATA, b''), [0x30])
            sip, digest_info = der_fields(indirect, [0x30, 0x30])
            algorithm, digest = der_fields(digest_info, [0x30, 4])
            require(der_fields(sip)[:1] == [(6, sip_type)] and alg_oid(algorithm) == SHA256_OID
                    and digest == expected, 'incorrect SHA-256 indirect digest or type: ' + name)
            require(name not in found, 'ambiguous catalog member: ' + name)
            found[name] = expected.hex()
    missing = sorted(set(specs) - set(found))
    require(not missing, 'missing signed SHA-256 members: ' + ', '.join(missing))
    return {'primary_signers': identities, 'ctl_content_sha256': sha256(ctl).hex(),
            'member_sha256': found}


def check(folder, *, revision='v1'):
    require(isinstance(revision, str) and revision in REVIEWED_INF_SHA256,
            f'unknown reviewed revision: {revision!r}')
    data = flat_files(folder)
    raw = {n: sha256(v).hex() for n, v in data.items()}
    require(raw[INF] == REVIEWED_INF_SHA256[revision],
            'INF differs from the reviewed revision; review as a different package')
    specs = member_specs({INF: data[INF], SYS: data[SYS]})
    require(specs[SYS][0].hex() == AUTH[SYS], 'SYS image digest differs from the reviewed ARMNT revision')
    evidence = verify_catalog(data[CAT], specs)
    return {'status': 'signed_content_matches_reviewed_candidate', 'reviewed_revision': revision,
            'target_policy_trust': 'not_tested',
            'deployment_authorized': False, 'raw_sha256': raw, 'sys_raw_matches_original': raw[SYS] == RAW[SYS],
            'scope': 'No chain, revocation, timestamp, embedded SYS signature, target CI, PnP or boot check.',
            **evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path, help='local flat directory of final mochasd3 INF/SYS/CAT')
    # Validate in check() so even an unknown revision gets a JSON rejection.
    parser.add_argument('--revision', default='v1', metavar='{' + ','.join(REVIEWED_INF_SHA256) + '}',
                        help='reviewed candidate revision (default: v1; never auto-detected)')
    args = parser.parse_args()
    try:
        result = check(args.folder, revision=args.revision)
    except (ValueError, OSError, KeyError, struct.error, subprocess.TimeoutExpired) as exc:
        print(json.dumps({'status': 'preflight_not_accepted', 'reviewed_revision': args.revision,
                          'reason': str(exc),
                          'target_policy_trust': 'not_tested', 'deployment_authorized': False}, indent=2))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
