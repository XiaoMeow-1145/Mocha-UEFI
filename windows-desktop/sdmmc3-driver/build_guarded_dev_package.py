#!/usr/bin/python3 -B
"""Sign or verify the frozen guarded SDMMC3 development driver for Windows ARM32 15035."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
import pefile

import build_pio_1m_dev_package as signing
from build_pio_1m_dev_package import BOARD, read_archive  # Same WinPE archive interface as the PIO package.
from catalog_trial import image_hashes
from return_preflight import require

ROOT = signing.UNSIGNED.parent / 'guarded'
UNSIGNED = ROOT / 'unsigned'
ARCHIVE = ROOT / 'local-dev-signing/Mocha-SDMMC3-GUARDED-LOCAL-DEV-TEST-ONLY.zip'
PREVIOUS_PACKAGE_SHA256 = '250db558f5c1cea6ce200514a1a905a7e4a76cf9663aa70ddac1fe9348eed0ac'
PREVIOUS_LEAF = '30f999155c75f6c4efe6bb71e5f7e28a6d99ca0c617d3d520bba3a042a2f26aa'
BOARD_SOURCE_SHA256 = 'efd6fa9360686b5bd87643b9cc5fd5dce588e78dcdf212149c6b22c15ec7c132'
BUILD_SHA256 = '21d05ac21ddf8e7070f973e907cd86cf600d68589e2e7d2aeba0f31e8a7b84a7'
PROFILE = signing.SigningProfile('Mocha SDMMC3 guarded 1 MiB PIO ARMNT local development',
                                'Mocha SDMMC3 guarded local development test only',
                                'e2e72a6aa961dfa772bdb814569b7218481e4ba68c4038b3e5f87fee91c7df2d',
                                11776, 0x1245f, '31ab7a21d028c603860f5a6b88f26f63fd74cfa281619633d4695b3667adf6c3',
                                driver_ver='11/25/2026,0.2.0.1',
                                inf_sha256='05d9f76526bba1487794e71072422f6e7b72802845b928b481c07ab8c74c2019')


def load_board_package(archive, expected_sha256):
    """Return verified INF/SYS/CAT/DER bytes and the aware UTC validity interval."""
    return signing.load_board_package(archive, expected_sha256, profile=PROFILE)


def frozen_build():
    image = (UNSIGNED / signing.SYS).read_bytes()
    receipt = (UNSIGNED / 'build.json').read_bytes()
    raw_hash = signing.digest(image)
    require(signing.digest(receipt) == BUILD_SHA256 and raw_hash == PROFILE.unsigned_sha256,
            'Guarded SYS or sealed double-build receipt differs')
    build = json.loads(receipt)
    require(build['sha256'] == raw_hash and build['independent_link_sha256'] == [raw_hash, raw_hash]
            and build['build_count'] == 2 and build['signed'] is False and build['bytes'] == len(image)
            and build['machine'] == 'ARMNT' and build['pio_threshold_bytes'] == 1048576
            and build['variant'] == 'guarded' and build['base_source_sha256']['mochasd3.c'] == BOARD_SOURCE_SHA256,
            'Guarded candidate does not match both independent ARMNT links')
    pe = pefile.PE(data=image, fast_load=True)
    header = pe.OPTIONAL_HEADER
    sec = header.DATA_DIRECTORY[4]
    require(len(image) == PROFILE.unsigned_bytes and (sec.VirtualAddress, sec.Size) == (0, 0)
            and header.CheckSum == PROFILE.linker_checksum
            and image_hashes(image)['sha256'].hex() == PROFILE.image_sip_sha256,
            'Unexpected unsigned PE layout or Authenticode digest')
    return image


def build():
    unsigned = frozen_build()
    if ARCHIVE.exists():
        sha = signing.digest(ARCHIVE.read_bytes())
        load_board_package(ARCHIVE, sha)
        return sha
    return signing.sign_package(ARCHIVE, unsigned, PROFILE)


def audit_inf(inf, catalog):
    previous_package = read_archive(signing.ARCHIVE, PREVIOUS_PACKAGE_SHA256)
    previous = previous_package['driver/' + signing.INF]
    require(len(previous) == len(inf) == 2600 and signing.digest(previous) == signing.V2_INF_SHA256,
            'The preceding signed INF differs from the reviewed source')
    changes = [i for i, (old, new) in enumerate(zip(previous, inf)) if old != new]
    lines = inf.decode('utf-16').splitlines()
    require(changes == [300] and (previous[300], inf[300]) == (ord('0'), ord('1'))
            and lines.count('DriverVer=' + PROFILE.driver_ver) == 1
            and lines.count(r'%SD3%=MochaSD3,ACPI\MOCH0003') == 1
            and signing.digest(inf) == PROFILE.inf_sha256, 'Unexpected guarded INF version delta or matching ID')
    # Each signed catalog must reject the other release's INF with the same date and hardware ID.
    cross_checks = {}
    for label, cat, other_inf in (('guarded_cat_previous_inf', catalog, previous),
                                  ('previous_cat_guarded_inf', previous_package['driver/' + signing.CAT], inf)):
        try:
            signing.verify_catalog(cat, signing.member_specs({signing.INF: other_inf}))
        except ValueError as error:
            require(str(error) == 'missing signed SHA-256 members: ' + signing.INF,
                    'Cross-version catalog check failed for an unexpected reason')
            cross_checks[label] = str(error)
        else:
            raise ValueError('Catalog accepts the INF from both releases')
    return {'previous_driver_ver': signing.REVIEWED_DRIVER_VER, 'driver_ver': PROFILE.driver_ver,
            'previous_inf_sha256': signing.digest(previous), 'release_inf_sha256': signing.digest(inf),
            'file_bytes': len(inf), 'changed_byte_offsets': changes, 'matching_id': r'ACPI\MOCH0003',
            'cross_version_catalog_checks': cross_checks}


def audit(archive, expected_sha256):
    """Compare the published signed image to the frozen linker bytes, and verify the catalog with osslsigncode."""
    archive = Path(archive)
    unsigned = frozen_build()
    files, dates = load_board_package(archive, expected_sha256)
    data = read_archive(archive, expected_sha256)
    signed = files['MOCHASD3.SYS']
    pe = pefile.PE(data=signed, fast_load=True)
    header = pe.OPTIONAL_HEADER
    security = header.DATA_DIRECTORY[4]
    checksum = header.get_field_absolute_offset('CheckSum')
    directory = security.get_file_offset()
    end = security.VirtualAddress
    ranges = ((0, checksum), (checksum + 4, directory), (directory + 8, end))
    require(len(unsigned) == end and end + security.Size == len(signed) and pe.verify_checksum()
            and all(unsigned[start:stop] == signed[start:stop] for start, stop in ranges),
            'Public signed SYS differs from the frozen linker bytes outside the signing fields')
    length, revision, kind = struct.unpack_from('<IHH', signed, end)
    require((length, revision, kind) == (security.Size, 0x200, 2), 'Unexpected WIN_CERTIFICATE')
    der = files['DEV.CER']
    leaf_sha = signing.digest(der)
    require(leaf_sha != PREVIOUS_LEAF, 'The guarded archive must use its separately issued development leaf')
    with tempfile.TemporaryDirectory(prefix='guarded-public-check-') as scratch:
        work = Path(scratch)
        driver = work / 'mochasd3.sys'
        driver.write_bytes(signed)
        catalog = work / 'mochasd3.cat'
        catalog.write_bytes(files['MOCHASD3.CAT'])
        sys_signature = work / 'sys.p7'
        sys_signature.write_bytes(signed[end + 8:])
        for p7 in (sys_signature, catalog):
            output = signing.run(['openssl', 'pkcs7', '-inform', 'DER', '-in', p7, '-print_certs'])
            embedded, = x509.load_pem_x509_certificates(output.encode('ascii'))
            require(embedded.public_bytes(serialization.Encoding.DER) == der, 'Signer DER differs from the shipped leaf')
        pem = work / 'public.pem'
        pem.write_bytes(embedded.public_bytes(serialization.Encoding.PEM))
        report = signing.run([signing.SG, 'verify', '-ignore-cdp', '-CAfile', pem,
                              '-require-leaf-hash', 'SHA256:' + leaf_sha, '-catalog', catalog, '-in', driver])
        lines = [s.partition(':')[2].split('(')[0].strip().lower() for s in report.splitlines()
                 if s.startswith('Calculated message digest')]
        require(PROFILE.image_sip_sha256 in lines, 'External catalog verifier did not report the frozen SYS digest')
    inner = json.loads(data[signing.RECEIPT])
    return {'profile': PROFILE.label, 'zip_name': archive.name, 'zip_sha256': expected_sha256,
            'archive_members': sorted(data), 'zip_bytes': archive.stat().st_size,
            'inf_version_change': audit_inf(files['MOCHASD3.INF'], files['MOCHASD3.CAT']),
            'board_source_sha256': BOARD_SOURCE_SHA256, 'unsigned_build_json_sha256': BUILD_SHA256,
            'unsigned_sys_sha256': signing.digest(unsigned),
            'independent_link_sha256': [PROFILE.unsigned_sha256] * 2, 'unsigned_sys_bytes': len(unsigned),
            'signed_sys_bytes': len(signed), 'pe_signing_fields': {'checksum_offset': checksum,
                'security_directory_entry_offset': directory, 'certificate_offset': end, 'certificate_bytes': length},
            'exact_unsigned_ranges_compared': ranges, 'sys_catalog_sha256_by_osslsigncode': PROFILE.image_sip_sha256,
            'catalog_member_sha256': inner['catalog_member_sha256'], 'unsigned_wdk_cat_sha256': inner['unsigned_cat_sha256'],
            'signed_ctl_content_sha256': inner['signed_ctl_content_sha256'],
            'board_file_sha256': {name: signing.digest(value) for name, value in files.items()},
            'leaf_sha1_store_thumbprint': hashlib.sha1(der).hexdigest(), 'leaf_sha256': leaf_sha,
            'certificate_subject': embedded.subject.rfc4514_string(), 'not_before_utc': dates[0].isoformat(),
            'not_after_utc': dates[1].isoformat(), 'signing_time_utc': inner['signing_time_utc'],
            'primary_signer_count': inner['primary_signer_count'], 'trusted_timestamp': inner['trusted_timestamp'],
            'verified_signatures': ['SYS embedded', 'CAT primary', 'SYS membership in signed CAT'],
            'verified_inf_membership': 'exact named INF SIP SHA-256 within verified WDK CTL',
            'trust_anchor': 'archive public code-signing leaf', 'private_key_in_archive': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--check', type=Path, help='verify the specified development ZIP for WinPE')
    modes.add_argument('--audit', type=Path, help='also compare the signed image against both frozen link results')
    parser.add_argument('--sha256', help='expected archive SHA-256 for --check or --audit')
    args = parser.parse_args()
    path = args.audit or args.check
    if bool(path) != bool(args.sha256):
        parser.error('provide --sha256 together with --check or --audit')
    if args.audit:
        result = audit(path, args.sha256)
    else:
        digest = args.sha256 if path else build()
        path = path or ARCHIVE
        files, dates = load_board_package(path, digest)
        result = dict(archive=str(path), zip_sha256=digest, bytes=path.stat().st_size,
                      board_file_sha256={n: signing.digest(v) for n, v in files.items()},
                      not_before_utc=dates[0].isoformat(), not_after_utc=dates[1].isoformat())
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
