#!/usr/bin/env python3
"""Build or verify a two-member unsigned Windows catalog for the ARM32 VHF trial."""
import argparse
import hashlib
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from stage_catalog_tools import RUNTIME_ROOT, TOOL_ROOT, verified_inputs

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
INF = 'MochaTouchVhf.inf'
SYS = 'MochaTouchVhf.sys'
CAT = 'MochaTouchVhf.cat'
DEFAULT_OUTPUT = BASE / '.deps/wdk-rs5-catalog-trial'

# Microsoft CTL and Authenticode object identifiers, encoded as DER OID values.
SIGNED_DATA = bytes.fromhex('2a864886f70d010702')
CTL = bytes.fromhex('2b0601040182370a01')
NAME_VALUE = bytes.fromhex('2b0601040182370c0201')
INDIRECT_DATA = bytes.fromhex('2b060104018237020104')
INF_SIP = bytes.fromhex('2b060104018237020119')
PE_SIP = bytes.fromhex('2b06010401823702010f')
SHA256_OID = bytes.fromhex('608648016503040201')


def der_fields(data, expected=None):
    """Read one level of the finite-length DER structures emitted by MakeCat."""
    fields = []
    offset = 0
    while offset < len(data):
        if offset + 2 > len(data):
            raise ValueError('truncated DER header')
        tag, length = data[offset:offset + 2]
        offset += 2
        if length & 0x80:
            count = length & 0x7f
            if not 1 <= count <= 4 or offset + count > len(data) or data[offset] == 0:
                raise ValueError('invalid DER length')
            length = int.from_bytes(data[offset:offset + count], 'big')
            offset += count
            if length < 128:
                raise ValueError('noncanonical DER length')
        end = offset + length
        if end > len(data):
            raise ValueError('truncated DER value')
        fields.append((tag, data[offset:end]))
        offset = end
    if expected is not None and [tag for tag, _ in fields] != expected:
        raise ValueError('unexpected DER structure')
    return [value for _, value in fields] if expected is not None else fields


def image_hashes(data):
    """Authenticode hashes of the normal, contiguous ARMNT driver image layout."""
    pe = struct.unpack_from('<I', data, 60)[0]
    optional = pe + 24
    if data[:2] != b'MZ' or data[pe:pe + 4] != b'PE\0\0':
        raise ValueError('invalid DOS or PE signature')
    machine, count = struct.unpack_from('<HH', data, pe + 4)
    magic = struct.unpack_from('<H', data, optional)[0]
    subsystem = struct.unpack_from('<H', data, optional + 68)[0]
    if (machine, magic, subsystem) != (0x1c4, 0x10b, 1):
        raise ValueError('expected an ARMNT PE32 native driver')
    header_size = struct.unpack_from('<I', data, optional + 60)[0]
    optional_size = struct.unpack_from('<H', data, pe + 20)[0]
    directory_count = struct.unpack_from('<I', data, optional + 92)[0]
    if optional_size < 136 or directory_count < 5 or not optional + optional_size + 40 * count <= header_size <= len(data):
        raise ValueError('invalid PE header or certificate directory')
    cert_at, cert_size = struct.unpack_from('<II', data, optional + 128)
    image_end = len(data)
    if cert_size:
        if cert_at + cert_size != image_end or cert_at % 8:
            raise ValueError('invalid trailing certificate table')
        image_end = cert_at
    elif cert_at:
        raise ValueError('invalid empty certificate table')
    ranges = []
    for index in range(count):
        section = optional + optional_size + 40 * index
        length, start = struct.unpack_from('<II', data, section + 16)
        if length:
            ranges.append((start, length))
    end = header_size
    for start, length in sorted(ranges):
        if start != end or start + length > image_end:
            raise ValueError('unexpected driver section layout')
        end += length
    # The checksum, certificate directory and optional certificate blob are
    # outside the Authenticode hash. Raw sections and trailing image data count.
    chunks = (data[:optional + 64], data[optional + 68:optional + 128], data[optional + 136:image_end])
    result = {}
    for algorithm in ('sha1', 'sha256'):
        digest = hashlib.new(algorithm)
        for chunk in chunks:
            digest.update(chunk)
        result[algorithm] = digest.digest()
    return result


def package_names(stem):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*', stem):
        raise ValueError('expected a simple driver package stem')
    return (stem + '.inf', stem + '.sys', stem + '.cat')


def verify(package, *, stem='MochaTouchVhf'):
    inf_name, sys_name, cat_name = package_names(stem)
    inf = (package / inf_name).read_bytes()
    image = (package / sys_name).read_bytes()
    catalog = (package / cat_name).read_bytes()
    hashes = {inf_name: {a: hashlib.new(a, inf).digest() for a in ('sha1', 'sha256')}, sys_name: image_hashes(image)}
    sip_types = {inf_name: INF_SIP, sys_name: PE_SIP}
    outer, = der_fields(catalog, [0x30])
    kind, wrapper = der_fields(outer, [6, 0xa0])
    signed, = der_fields(wrapper, [0x30])
    version, algorithms, content, signers = der_fields(signed, [2, 0x31, 0x30, 0x31])
    if kind != SIGNED_DATA or version != b'\x01' or algorithms or signers:
        raise ValueError('expected unsigned PKCS#7 SignedData')
    kind, wrapper = der_fields(content, [6, 0xa0])
    if kind != CTL:
        raise ValueError('expected Microsoft certificate trust list')
    ctl, = der_fields(wrapper, [0x30])
    fields = der_fields(ctl)
    if [tag for tag, _ in fields] not in ([0x30, 4, 0x17, 0x30, 0x30], [0x30, 4, 0x18, 0x30, 0x30]):
        raise ValueError('unexpected manual catalog CTL layout')
    seen = set()
    for tag, entry in der_fields(fields[-1][1]):
        if tag != 0x30:
            raise ValueError('invalid catalog member')
        subject, attrs = der_fields(entry, [4, 0x31])
        attributes = {}
        for tag, attr in der_fields(attrs):
            if tag != 0x30:
                raise ValueError('invalid member attribute')
            oid, values = der_fields(attr, [6, 0x31])
            if oid in attributes:
                raise ValueError('duplicate member attribute')
            attributes[oid] = values
        record, = der_fields(attributes[NAME_VALUE], [0x30])
        key, flags, value = der_fields(record, [0x1e, 2, 4])
        if key.decode('utf-16-be') != 'File' or int.from_bytes(flags, 'big') != 0x10010001 or not value.endswith(b'\0\0'):
            raise ValueError('invalid catalog member filename attribute')
        name = value[:-2].decode('utf-16-le')
        algorithm = {20: 'sha1', 32: 'sha256'}.get(len(subject))
        if name not in hashes or algorithm not in hashes[name] or hashes[name][algorithm] != subject:
            raise ValueError(f'catalog member hash mismatch for {name}')
        if (name, algorithm) in seen:
            raise ValueError('duplicate catalog member')
        seen.add((name, algorithm))
        if algorithm == 'sha256':
            indirect, = der_fields(attributes[INDIRECT_DATA], [0x30])
            sip, digest_info = der_fields(indirect, [0x30, 0x30])
            if der_fields(sip)[0] != (6, sip_types[name]):
                raise ValueError(f'incorrect subject interface package for {name}')
            alg, digest = der_fields(digest_info, [0x30, 4])
            if der_fields(alg, [6, 5]) != [SHA256_OID, b''] or digest != subject:
                raise ValueError('SHA-256 indirect-data mismatch')
    if seen != {(name, algorithm) for name in hashes for algorithm in hashes[name]}:
        raise ValueError('incomplete package catalog')
    return {name: hashes[name]['sha256'].hex() for name in hashes}


def generate(inf, image, output, *, definition=HERE / 'MochaTouchVhf.cdf'):
    # Use a project-controlled CDF. Its stem names all three flat package files.
    stem = definition.stem
    inf_name, sys_name, cat_name = package_names(stem)
    output = output.resolve()
    if output.exists():
        if (output / inf_name).read_bytes() != inf.read_bytes() or (output / sys_name).read_bytes() != image.read_bytes():
            raise FileExistsError(f'different existing package at {output}')
        return verify(output, stem=stem)
    verified_inputs()
    with tempfile.TemporaryDirectory(prefix='mocha-makecat-') as scratch:
        temp = Path(scratch)
        tool = temp / 'kit'
        package = temp / 'pkg'
        tool.mkdir()
        package.mkdir()
        for path in sorted((TOOL_ROOT / 'x64').iterdir()):
            (tool / path.name).symlink_to(path)
        for name in ('crypt32.dll', 'msasn1.dll'):
            (tool / name).symlink_to(RUNTIME_ROOT / name)
        shutil.copyfile(inf, package / inf_name)
        shutil.copyfile(image, package / sys_name)
        image_hashes((package / sys_name).read_bytes())
        cdf = package / 'package.cdf'
        cdf.write_bytes(definition.read_text(encoding='ascii').replace(chr(10), chr(13) + chr(10)).encode('ascii'))
        xdg = temp / 'xdg'
        (xdg / 'applications').mkdir(parents=True)
        env = dict(os.environ, WINEPREFIX=str(temp / 'wine'), WINEARCH='win64', WINEDEBUG='-all',
                   WINEESYNC='0', WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=',
                   XDG_DATA_HOME=str(xdg), XDG_CACHE_HOME=str(temp / 'cache'), XDG_CONFIG_HOME=str(temp / 'conf'))
        try:
            with (temp / 'prefix.log').open('wb') as log:
                subprocess.run(['wine', 'cmd', '/d', '/c', 'exit /b 0'], env=env, cwd=temp,
                               stdout=log, stderr=subprocess.STDOUT, check=True, timeout=90)
            env['WINEDLLOVERRIDES'] += ';wintrust,crypt32,msasn1,appxsip,appxpackaging,msisip=n'
            command = ['wine', str(tool / 'makecat.exe'), '-v', '-r', '-o', 'members.txt',
                       'Z:' + str(cdf).replace('/', chr(92))]
            with (temp / 'makecat.log').open('wb') as log:
                completed = subprocess.run(command, env=env, cwd=package, stdout=log, stderr=subprocess.STDOUT, timeout=60)
            if completed.returncode:
                raise RuntimeError((temp / 'makecat.log').read_text(errors='replace'))
        finally:
            subprocess.run(['wineserver', '-k'], env=env, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=10, check=False)
        members = verify(package, stem=stem)
        makecat_pairs = {name: digest.lower() for name, digest in
                         (line.split(' - ', 1) for line in (package / 'members.txt').read_text().splitlines())}
        if makecat_pairs != members:
            raise ValueError('MakeCat reported differing member hashes')
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='.mocha-cat-', dir=output.parent) as staging:
            flat = Path(staging) / 'package'
            flat.mkdir()
            for name in (inf_name, sys_name, cat_name):
                shutil.copyfile(package / name, flat / name)
            flat.rename(output)
    return members


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', type=Path, metavar='PACKAGE', help='verify an existing flat package')
    parser.add_argument('--inf', type=Path, default=BASE / 'touch/vhf' / INF)
    parser.add_argument('--sys', type=Path, default=BASE / '.deps/MochaTouchVhf-trial.sys')
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT, help='new flat package directory')
    args = parser.parse_args()
    package = (args.check or args.output).resolve()
    members = verify(package) if args.check else generate(args.inf, args.sys, package)
    for name, digest in members.items():
        print(f'{name} catalog member SHA-256 {digest}')
    print(f'{CAT} {len((package / CAT).read_bytes())} bytes, SHA-256 {hashlib.sha256((package / CAT).read_bytes()).hexdigest()}')
    print(f'Unsigned Microsoft CTL with two matched filenames. Flat package: {package}')


if __name__ == '__main__':
    main()
