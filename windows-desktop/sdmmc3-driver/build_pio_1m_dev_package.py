#!/usr/bin/python3
"""Build or verify the local-development SDMMC3 package for the 1 MiB PIO variant."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pefile

from build_local_dev_control_v2 import NOTICE, REVIEW_SHA, SG, run
from package_review import ARCHIVES, CAT, HERE, INF, ROOT, STEM, SYS, V2_INF_SHA256, digest
from catalog_trial import CTL, INDIRECT_DATA, PE_SIP, SHA256_OID, SIGNED_DATA, der_fields, generate, verify
from return_preflight import CONTENT_TYPE, MESSAGE_DIGEST, alg_oid, attribute_map, member_specs, require, verify_catalog

UTC = timezone.utc
UNSIGNED = ROOT / 'build/mocha15035-storage/pio-1m/unsigned'
ARCHIVE = UNSIGNED.parent / 'local-dev-signing/Mocha-SDMMC3-PIO-1MiB-LOCAL-DEV-TEST-ONLY.zip'
RAW_SYS = '7df82e74806c9f01915bce05c7e6e646014ede0148d98485c43c087ccb4f78d7'
AUTH_SYS = '8e2431d139bd30fb42203d5767d3aaf98ad24877d4510dca1d57de43f60a2adc'
CDF_SHA = '37fd7209cd81b5dc877da1f02b4584056301db56423f501c12275ccd1dc4ee25'
NOTICE_SHA = '07639618c7b94ab9953cc61715f6325877e1854dca611ed9b1bd54497cf5e93a'
MEMBERS = {INF: V2_INF_SHA256, SYS: AUTH_SYS}
CERT = 'Mocha-SDMMC3-LOCAL-DEV.cer'
UNSIGNED_CAT = 'review/mochasd3-unsigned.cat'
RECEIPT = 'HOST-CHECK.json'
SUBJECT = 'Mocha SDMMC3 PIO 1MiB local development test only'
SIGNING_TIME = bytes.fromhex('2a864886f70d010905')
RSA_ENCRYPTION = bytes.fromhex('2a864886f70d010101')
BOARD = {'driver/' + n: n.upper() for n in (INF, SYS, CAT)} | {CERT: 'DEV.CER'}
LIMIT = 1 << 20
REVIEWED_DRIVER_VER = '11/25/2026,0.2.0.0'


@dataclass(frozen=True)
class SigningProfile:
    label: str
    subject: str
    unsigned_sha256: str
    unsigned_bytes: int
    linker_checksum: int
    image_sip_sha256: str
    driver_ver: str = REVIEWED_DRIVER_VER
    inf_sha256: str = V2_INF_SHA256

    @property
    def members(self):
        return {INF: self.inf_sha256, SYS: self.image_sip_sha256}

    def release_inf(self, reviewed):
        previous = ('DriverVer=' + REVIEWED_DRIVER_VER + '\r\n').encode('utf-16-le')
        release = ('DriverVer=' + self.driver_ver + '\r\n').encode('utf-16-le')
        require(digest(reviewed) == V2_INF_SHA256 and reviewed.count(previous) == 1,
                'unexpected reviewed INF or DriverVer')
        inf = reviewed.replace(previous, release, 1)
        require(digest(inf) == self.inf_sha256, 'release INF differs from its signing profile')
        return inf


PIO_PROFILE = SigningProfile('Mocha SDMMC3 1 MiB PIO ARMNT local development', SUBJECT,
                             RAW_SYS, 11264, 0x11cba, AUTH_SYS)


def read_archive(archive, expected_sha256):
    with Path(archive).open('rb') as stream:
        blob = stream.read(LIMIT + 1)
    require(len(blob) <= LIMIT and isinstance(expected_sha256, str) and
            digest(blob) == expected_sha256.lower(), 'unexpected development package SHA-256 or size')
    names = set(BOARD) | {UNSIGNED_CAT, RECEIPT, NOTICE}
    with ZipFile(BytesIO(blob)) as z:
        entries = z.infolist()
        require(len(entries) == len(names) and set(z.namelist()) == names, 'wrong or duplicate archive members')
        require(all(0 < e.file_size <= LIMIT for e in entries), 'unexpected archive member size')
        return {name: z.read(name) for name in names}


def certificate(der, subject=SUBJECT):
    cert = x509.load_der_x509_certificate(der)
    require(cert.public_bytes(serialization.Encoding.DER) == der and cert.issuer == cert.subject ==
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]), 'unexpected development certificate')
    cert.verify_directly_issued_by(cert)
    key = cert.public_key()
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    require(isinstance(key, rsa.RSAPublicKey) and key.key_size == 3072 and cert.signature_hash_algorithm.name == 'sha256' and
            constraints.critical and not constraints.value.ca and usage.critical and
            usage.value == x509.KeyUsage(True, False, False, False, False, False, False, False, False) and
            list(eku) == [ExtendedKeyUsageOID.CODE_SIGNING], 'wrong local end-entity signing profile')
    dates = (cert.not_valid_before.replace(tzinfo=UTC), cert.not_valid_after.replace(tzinfo=UTC))
    require(dates[0] <= datetime.now(UTC) <= dates[1], 'local signing certificate outside validity at actual UTC')
    return cert, dates


def embedded_signature(image, profile=PIO_PROFILE):
    # The original linker checksum and empty security directory are the only replaced bytes.
    pe = pefile.PE(data=image, fast_load=True)
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    start, size = security.VirtualAddress, security.Size
    require(pe.verify_checksum() and start == profile.unsigned_bytes and size >= 16 and size % 8 == 0 and start + size == len(image),
            'invalid signed driver checksum or trailing security directory')
    raw = bytearray(image[:start])
    struct.pack_into('<I', raw, pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'), profile.linker_checksum)
    struct.pack_into('<II', raw, security.get_file_offset(), 0, 0)
    require(digest(raw) == profile.unsigned_sha256, 'signed driver does not reproduce the pinned unsigned ARMNT image')
    length, revision, cert_type = struct.unpack_from('<IHH', image, start)
    require((length, revision, cert_type) == (size, 0x200, 2), 'expected one WIN_CERTIFICATE PKCS#7 record')
    # The signer includes up to seven zero alignment bytes in dwLength.
    blob = image[start + 8:]
    require(blob[0] == 0x30 and 0x81 <= blob[1] <= 0x84, 'invalid embedded SignedData length')
    count = blob[1] & 0x7f
    end = 2 + count + int.from_bytes(blob[2:2 + count], 'big')
    require(0 <= len(blob) - end < 8 and not any(blob[end:]), 'invalid WIN_CERTIFICATE padding')
    return blob[:end]


def pkcs7(raw):
    outer, = der_fields(raw, [0x30])
    kind, wrapper = der_fields(outer, [6, 0xa0])
    require(kind == SIGNED_DATA, 'expected PKCS#7 SignedData')
    signed, = der_fields(wrapper, [0x30])
    return signed


def signature(raw, content_type, der, dates, image_sip_sha256=AUTH_SYS):
    version, algorithms, content, certs, signers = der_fields(pkcs7(raw), [2, 0x31, 0x30, 0xa0, 0x31])
    algorithm, = der_fields(algorithms, [0x30])
    kind, wrapper = der_fields(content, [6, 0xa0])
    payload, = der_fields(wrapper, [0x30])
    require(version == b'\x01' and kind == content_type and certs == der and alg_oid(algorithm) == SHA256_OID,
            'wrong SignedData profile, content type or embedded leaf')
    signer, = der_fields(signers, [0x30])
    # Both records have exactly one primary signer and no nested signatures or countersignatures.
    version, _, hash_alg, attrs, sig_alg, _ = der_fields(signer, [2, 0x30, 0x30, 0xa0, 0x30, 4])
    signed_attrs = attribute_map(attrs)
    require(version == b'\x01' and alg_oid(hash_alg) == SHA256_OID and alg_oid(sig_alg) == RSA_ENCRYPTION and
            der_fields(signed_attrs[CONTENT_TYPE]) == [(6, kind)] and
            der_fields(signed_attrs[MESSAGE_DIGEST]) == [(4, bytes.fromhex(digest(payload)))],
            'wrong signed attributes or primary signer algorithm')
    if kind == INDIRECT_DATA:
        sip, digest_info = der_fields(payload, [0x30, 0x30])
        alg, member_hash = der_fields(digest_info, [0x30, 4])
        require(der_fields(sip)[:1] == [(6, PE_SIP)] and alg_oid(alg) == SHA256_OID and member_hash.hex() == image_sip_sha256,
                'wrong signed PE indirect-data digest')
    [(tag, value)] = der_fields(signed_attrs[SIGNING_TIME])
    text = value.decode('ascii')
    require((tag, len(text)) in ((0x17, 13), (0x18, 15)), 'unexpected Authenticode signing time')
    if tag == 0x17:
        text = ('20' if text[:2] < '50' else '19') + text
    signed_at = datetime.strptime(text, '%Y%m%d%H%M%SZ').replace(tzinfo=UTC)
    require(dates[0] <= signed_at <= min(datetime.now(UTC), dates[1]), 'signature outside actual UTC bounds')
    return content, signed_at.isoformat()


def inspect(data, profile=PIO_PROFILE):
    files = {dst: data[src] for src, dst in BOARD.items()}
    inf, image, catalog = (files[n.upper()] for n in (INF, SYS, CAT))
    der = files['DEV.CER']
    require(digest(inf) == profile.inf_sha256 and digest(data[NOTICE]) == NOTICE_SHA, 'wrong release INF or sample notice')
    cert, dates = certificate(der, profile.subject)
    specs = member_specs({INF: inf, SYS: image})  # Includes ARMNT/PE32/native and contiguous section checks.
    require({n: spec[0].hex() for n, spec in specs.items()} == profile.members, 'wrong Authenticode member digests')
    _, sys_time = signature(embedded_signature(image, profile), INDIRECT_DATA, der, dates, profile.image_sip_sha256)
    content, cat_time = signature(catalog, CTL, der, dates)
    unsigned = data[UNSIGNED_CAT]
    _, _, original_content, _ = der_fields(pkcs7(unsigned), [2, 0x31, 0x30, 0x31])
    require(content == original_content, 'signed CTL differs from original WDK catalog')
    proof = verify_catalog(catalog, specs)
    require(proof['member_sha256'] == profile.members and
            [s['certificate_sha256'] for s in proof['primary_signers']] == [digest(der)], 'wrong signed CTL or signer')
    with tempfile.TemporaryDirectory(prefix='mocha-pio1m-verify-') as temp:
        w = Path(temp)
        (w / INF).write_bytes(inf)
        (w / SYS).write_bytes(image)
        (w / CAT).write_bytes(unsigned)
        # Also enforces all four named SIP records (two files, SHA-1 and SHA-256), no extras.
        require(verify(w, stem=STEM) == profile.members, 'WDK catalog filename or member mismatch')
        (w / CAT).write_bytes(catalog)
        pem = w / 'leaf.pem'
        pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        for name in (SYS, CAT):
            run([SG, 'verify', '-ignore-cdp', '-require-leaf-hash', 'SHA256:' + digest(der), '-CAfile', pem, '-in', w / name])
    receipt = {'profile': profile.label, 'review_zip_sha256': REVIEW_SHA,
               'cdf_sha256': CDF_SHA, 'unsigned_sys_sha256': profile.unsigned_sha256, 'unsigned_cat_sha256': digest(unsigned),
               'catalog_member_sha256': profile.members, 'signed_ctl_content_sha256': proof['ctl_content_sha256'],
               'board_file_sha256': {n: digest(v) for n, v in files.items()}, 'certificate_subject': profile.subject,
               'not_before_utc': dates[0].isoformat(), 'not_after_utc': dates[1].isoformat(),
               'signing_time_utc': {SYS: sys_time, CAT: cat_time}, 'primary_signer_count': {SYS: 1, CAT: 1},
               'trusted_timestamp': False, 'verification_trust_anchor': 'archive public leaf only'}
    return files, dates, receipt


def load_board_package(archive, expected_sha256, *, profile=PIO_PROFILE):
    """Return the four verified RAM payloads and the development certificate's aware UTC bounds."""
    data = read_archive(archive, expected_sha256)
    files, dates, receipt = inspect(data, profile)
    require(json.loads(data[RECEIPT]) == receipt, 'archive verification receipt mismatch')
    return files, dates


def sign_package(archive, image, profile):
    require(digest(image) == profile.unsigned_sha256 and len(image) == profile.unsigned_bytes,
            'unsigned driver differs from its signing profile')
    review = ARCHIVES['v2'].read_bytes()
    require(digest(review) == REVIEW_SHA, 'unexpected v2 review archive')
    with ZipFile(BytesIO(review)) as source:
        inf, notice, cdf = (source.read(n) for n in ('driver/' + INF, NOTICE, 'review/mochasd3.cdf'))
    inf = profile.release_inf(inf)
    require(digest(cdf) == CDF_SHA and cdf == (HERE / 'mochasd3.cdf').read_bytes(), 'wrong reviewed v2 CDF')
    with tempfile.TemporaryDirectory(prefix='mocha-pio1m-sign-', dir='/tmp') as temp:
        w = Path(temp)
        (w / INF).write_bytes(inf)
        (w / SYS).write_bytes(image)
        definition = w / 'mochasd3.cdf'
        definition.write_bytes(cdf)
        flat = w / 'wdk'
        require(generate(w / INF, w / SYS, flat, definition=definition) == profile.members, 'wrong WDK member digests')
        key, pem = w / 'key.pem', w / 'public.pem'
        run(['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:3072', '-nodes', '-sha256', '-days', '30',
             '-subj', '/CN=' + profile.subject, '-addext', 'basicConstraints=critical,CA:FALSE',
             '-addext', 'keyUsage=critical,digitalSignature', '-addext', 'extendedKeyUsage=codeSigning',
             '-keyout', key, '-out', pem])
        require(key.stat().st_mode & 0o077 == 0, 'unexpected temporary private-key permissions')
        der = x509.load_pem_x509_certificate(pem.read_bytes()).public_bytes(serialization.Encoding.DER)
        data = {'driver/' + INF: inf, UNSIGNED_CAT: (flat / CAT).read_bytes(), NOTICE: notice, CERT: der}
        for name in (SYS, CAT):
            signed = w / ('signed-' + name)
            run([SG, 'sign', '-h', 'sha256', '-certs', pem, '-key', key, '-in', flat / name, '-out', signed])
            data['driver/' + name] = signed.read_bytes()
    # Publication starts after the one-use key has been removed. Never replace an existing ZIP.
    _, _, receipt = inspect(data, profile)
    data[RECEIPT] = (json.dumps(receipt, indent=2, sort_keys=True) + '\n').encode('ascii')
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.publish-', dir=archive.parent) as temp:
        stage = Path(temp) / archive.name
        with ZipFile(stage, 'x') as z:
            for name in sorted(data):
                info = ZipInfo(name)
                info.external_attr = 0o100644 << 16
                z.writestr(info, data[name], compress_type=ZIP_DEFLATED)
        sha = digest(stage.read_bytes())
        load_board_package(stage, sha, profile=profile)
        try:
            os.link(stage, archive)
        except FileExistsError:
            sha = digest(archive.read_bytes())
            load_board_package(archive, sha, profile=profile)
    return sha


def build(archive=ARCHIVE):
    if archive.exists():
        sha = digest(archive.read_bytes())
        load_board_package(archive, sha)
        return sha
    image = (UNSIGNED / SYS).read_bytes()
    evidence = json.loads((UNSIGNED / 'build.json').read_bytes())
    require(digest(image) == RAW_SYS and evidence['independent_link_sha256'] == [RAW_SYS, RAW_SYS] and
            evidence['pio_threshold_bytes'] == 1048576, 'wrong double-built 1 MiB PIO image')
    return sign_package(archive, image, PIO_PROFILE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', type=Path, help='verify an existing development ZIP')
    mode.add_argument('--replay', action='store_true', help='repeat MakeCat, sign and verify in disposable storage')
    parser.add_argument('--sha256', help='required expected ZIP SHA-256 for --check')
    args = parser.parse_args()
    if bool(args.check) != bool(args.sha256):
        parser.error('--check and --sha256 must be supplied together')
    if args.replay:
        with tempfile.TemporaryDirectory(prefix='mocha-pio1m-replay-') as temp:
            scratch = Path(temp) / ARCHIVE.name
            sha = build(scratch)
            files, dates = load_board_package(scratch, sha)
            print(json.dumps({'private_replay_sha256': sha, 'unsigned_sys_sha256': RAW_SYS,
                              'catalog_member_sha256': MEMBERS, 'leaf_sha256': digest(files['DEV.CER']),
                              'not_before_utc': dates[0].isoformat(), 'not_after_utc': dates[1].isoformat()}, indent=2))
        return
    path, sha = (args.check, args.sha256) if args.check else (ARCHIVE, build())
    files, dates = load_board_package(path, sha)
    print(json.dumps({'archive': str(path), 'zip_sha256': sha.lower(), 'bytes': path.stat().st_size,
                      'board_file_sha256': {n: digest(v) for n, v in files.items()},
                      'not_before_utc': dates[0].isoformat(), 'not_after_utc': dates[1].isoformat()}, indent=2))


if __name__ == '__main__':
    main()
