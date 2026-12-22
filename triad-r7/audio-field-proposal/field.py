#!/usr/bin/python3
"""Pinned field inputs, catalog member digests and link proof; no signing or certificate operations."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from zipfile import ZipFile

import pefile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / 'build/windows-triad-r7/audio-field-proposal-1'
R6 = ROOT / 'build/windows-avwifi-15035-r6-delta'
RELEASE = R6 / 'r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip'
HOST = R6 / 'r6-avwifi-8e2ed51f-r1-evidence/HOST-INPUTS.zip'
COMPANION = R6 / 'signed-replay/companions/MochaAud.map'
PATCH = HERE.parent / 'audio-host-proposal/pcm-discovery.patch'
FILTER = 'audio-windows/filters.cpp'
UNITS = ('audio-windows/adapter.cpp', FILTER, 'audio-windows/stream.cpp',
         'audio-speaker/board.c', 'audio-speaker/codec.c', 'audio-speaker/tegra.c')
HEADERS = ('audio-speaker/mocha_speaker.h', 'audio-speaker/ring.h', 'audio-speaker/profiles.h',
           'audio-windows/endpoint.h', 'audio-windows/board.h')
RELEASE_SHA = 'c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886'
HOST_SHA = '975642319b96ce4f7c6f9f4cba44f5b1037097514623aad07e928c551d537962'
SIGNED = '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'
LINKED = '23a7e2e286e152de054a95b70b67ea454c4497d6e7210f6691eafffd87c92acc'
MAP = 'ef0164fc182f95382217f6844c22687f183ddb8c97ac3d111e18409d9e565671'
INF = '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d'
SIP = '7e76b16376de2f94cfa525a1bf0fc129f00f34d022261b5b51cc19149d9eee81'
PATCH_SHA = 'ca8c44f25d3d412d032c764d6fb6b1bd1fdf69676976151813d80efe188867b7'
FILTER_NEW = '3e4859671576808ab415844acfd065e2510eda3bad8d0ae86e189997c1459bb7'
DRIVERVER = '03/02/2017,0.2.0.0'
HWID = r'ACPI\MOCH0002'
SYS_MEMBER = 'drivers/audio/MochaAud.sys'
INF_MEMBER = 'drivers/audio/MochaAud.inf'
BUILD_MEMBER = 'receipts/audio-build.json'

sys.path.insert(0, str(ROOT / 'windows-desktop/avwifi-package'))
import catalogs as ctl  # local DER/PE byte readers only, no certificate/IsTrusted or signing calls
from catalogs import sip_hash


def sha(raw):
    return sha256(raw).hexdigest()


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def checked(raw, pin, name):
    need(sha(raw) == pin, name + ' SHA-256: ' + sha(raw) + ' != ' + pin)
    return raw


def member(z, name):
    need(z.namelist().count(name) == 1, 'Expected one ' + name)
    return z.read(name)


def named_audio_members(raw):
    # Use the content only. Do not validate signers, open a certificate or emit a catalog.
    payload, _ = ctl.cat_fields(raw)
    entries = ctl.der_fields(payload)[-1]
    need(entries[0] == 0x30, 'catalog member sequence')
    members = {}
    for _, entry in ctl.der_fields(entries[1]):
        subject, attributes = ctl.der_fields(entry, [4, 0x31])
        attrs = ctl.attribute_map(attributes)
        if ctl.INDIRECT_DATA not in attrs:
            continue
        indirect, = ctl.der_fields(attrs[ctl.INDIRECT_DATA], [0x30])
        sip, info = ctl.der_fields(indirect, [0x30, 0x30])
        algorithm, digest = ctl.der_fields(info, [0x30, 4])
        need(subject == digest and ctl.alg_oid(algorithm) == ctl.SHA256_OID, 'catalog digest')
        for _, label in ctl.der_fields(attrs[ctl.NAME_VALUE]):
            key, _, value = ctl.der_fields(label, [0x1e, 2, 4])
            if key.decode('utf-16-be') == 'File':
                name = value.decode('utf-16-le').rstrip(chr(0))
                need(name not in members, 'duplicate named member: ' + name)
                if name == 'MochaAud.sys':
                    need(ctl.der_fields(sip)[0][1] == ctl.PE_SIP, 'catalog PE member')
                members[name] = digest.hex()
    return members


def held():
    with (ZipFile(BytesIO(checked(RELEASE.read_bytes(), RELEASE_SHA, 'field archive'))) as z,
          ZipFile(BytesIO(checked(HOST.read_bytes(), HOST_SHA, 'host inputs'))) as h):
        manifest = json.loads(member(z, 'UPDATE.json'))
        need(manifest['target'] == 'Windows 10 Enterprise ARM32 15035', 'field target')
        leg, = [p for p in manifest['packages'] if p['new']['role'] == 'audio']
        pkg = leg['new']
        need(pkg['hardware_id'] == HWID and pkg['driver_ver'] == DRIVERVER and
             pkg['files']['MochaAud.sys'] == SIGNED and pkg['files']['MochaAud.inf'] == INF and
             leg['source_sip_sha256'] == SIP, 'field release package metadata')
        catalog = checked(member(z, 'drivers/audio/MochaAud.cat'), pkg['files']['MochaAud.cat'], 'field catalog')
        need(named_audio_members(catalog) == {'MochaAud.sys': SIP, 'MochaAud.inf': INF},
             'named CTL members do not match the field SYS/INF')
        inf = checked(member(z, INF_MEMBER), INF, 'field INF')
        need(inf == member(h, INF_MEMBER) and 'DriverVer=' + DRIVERVER in inf.decode('utf-16').splitlines()
             and HWID in inf.decode('utf-16'), 'actual INF/version/ID')
        signed = checked(member(z, SYS_MEMBER), SIGNED, 'field SYS')
        linked = checked(member(h, SYS_MEMBER), LINKED, 'archived unsigned SYS')
        hist = json.loads(member(h, BUILD_MEMBER))
        need(hist['sys_sha256'] == LINKED and hist['target'] == 'ARMNT 15035' and not hist['endpoint_only']
             and set(hist['sources']) == set(UNITS + HEADERS), 'historical build inventory')
        src = {k: checked(member(h, 'source/' + k), v['sha256'], k) for k, v in hist['sources'].items()}
    return manifest, hist, src, signed, linked


def proposed(src):
    # Apply the *same* hunk bytes; the earlier field TU has no GET branch so its line number differs.
    patch = checked(PATCH.read_bytes(), PATCH_SHA, 'discovery patch').splitlines(keepends=True)
    need(patch[:2] == [b'--- a/audio-windows/filters.cpp\n', b'+++ b/audio-windows/filters.cpp\n']
         and patch[2].startswith(b'@@ ') and all(l[:1] in (b' ', b'+') for l in patch[3:]), 'unexpected patch')
    old = b''.join(l[1:] for l in patch[3:] if l[:1] == b' ')
    new = b''.join(l[1:] for l in patch[3:])
    need(src.count(old) == 1, 'patch context is not unique')
    return checked(src.replace(old, new), FILTER_NEW, 'patched historical filter')


def pe_info(raw):
    with pefile.PE(data=raw) as pe:
        need(pe.FILE_HEADER.Machine == 0x1c4 and pe.OPTIONAL_HEADER.Magic == 0x10b and
             pe.OPTIONAL_HEADER.Subsystem == 1 and pe.verify_checksum(), 'ARMNT PE32 native/checksum')
        cert = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        sections = [(s.Name.rstrip(b'\0').decode('ascii'), s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData, s.Characteristics, s.get_data()) for s in pe.sections]
        imports = {entry.dll.decode().lower(): sorted(i.name.decode() for i in entry.imports)
                   for entry in pe.DIRECTORY_ENTRY_IMPORT}
        return dict(sip=sip_hash(raw, pe, 'sha256').hex(), cert=(cert.VirtualAddress, cert.Size),
                    fields=(pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'), cert.get_file_offset()),
                    sections=sections, imports=imports)


def map_records(raw):
    """Ignore only symbol row order within each table; retain each entire raw row, including duplicates."""
    import re
    from itertools import groupby
    symbol = re.compile(rb'^ +[0-9a-fA-F]{4}:[0-9a-fA-F]{8} +\S+ +[0-9a-fA-F]{8} +')
    groups = groupby(raw.splitlines(keepends=True), key=lambda row: bool(symbol.match(row)))
    return b''.join(row for is_symbol, rows in groups for row in (sorted(rows) if is_symbol else rows))


def proof(signed, linked, built, linkmap, manifest):
    need(built == linked, 'rebuilt and historical unsigned SYS differ: ' + sha(built))
    refmap = checked(COMPANION.read_bytes(), MAP, 'historical companion map')
    need(map_records(linkmap) == map_records(refmap), 'field map symbol, section or metadata differs: ' + sha(linkmap))
    s, u = pe_info(signed), pe_info(built)
    need(s['sip'] == u['sip'] == SIP, 'field/control SIP digest mismatch')
    need(s['cert'] == (len(built), 2032) and len(signed) == len(built) + 2032 and u['cert'] == (0, 0),
         'signature directory/overlay')
    need(s['fields'] == u['fields'] and s['sections'] == u['sections'], 'control mapped sections differ')
    checksum, directory = s['fields']
    allowed = set(range(checksum, checksum + 4)) | set(range(directory, directory + 8))
    diffs = [i for i, (a, b) in enumerate(zip(signed, built)) if a != b]
    need(set(diffs) <= allowed and signed[:len(built)] != built, 'non-signature field bytes differ')
    imports = {dll: sorted(v['imports']) for dll, v in manifest['resolved_imports']['audio'].items()}
    need(imports == s['imports'] == u['imports'], 'imports differ from field resolution')
    return dict(field_sha256=sha(signed), archived_unsigned_sha256=sha(linked), rebuilt_sha256=sha(built),
                unsigned_byte_identical=True, field_bytes=len(signed), unsigned_bytes=len(built),
                field_sip_sha256=s['sip'], control_sip_sha256=u['sip'], changed_prefix_byte_offsets=diffs,
                checksum_offset=checksum, security_directory_entry_offset=directory,
                field_security_offset=s['cert'][0], field_security_size=s['cert'][1], map_sha256=sha(linkmap),
                map_byte_identical=linkmap == refmap, all_section_metadata_and_bytes_equal=True,
                sections=[dict(name=n, rva=r, virtual_size=v, raw_offset=o, raw_bytes=size,
                               characteristics=c, raw_sha256=sha(b)) for n,r,v,o,size,c,b in u['sections']],
                imports_matching_released_resolution=sum(map(len, imports.values())))
