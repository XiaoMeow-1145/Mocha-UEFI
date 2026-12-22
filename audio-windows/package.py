#!/usr/bin/python3
"""Publish the verified audio members of the existing unified development release."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from verify_native import get_package
from build import OUT, ROOT, digest


def export(archive, expected):
    # The shared signer checks the final embedded SYS, catalog signature and named members.
    tool = ROOT/'windows-desktop/avwifi-package/package.py'
    subprocess.run(['/usr/bin/python3','-B',tool,'verify',archive,'--sha256',expected],check=True)
    files, origin = get_package(archive)
    if origin['archive_sha256'] != expected:
        raise ValueError('Release file changed during verification')
    cert_name = Path(origin['members']['DEV.CER']).name
    cert = x509.load_der_x509_certificate(files['DEV.CER'])
    files[cert_name] = files.pop('DEV.CER')
    byte_hashes = {name:hashlib.sha256(data).hexdigest() for name,data in files.items()}
    destination = OUT/'package'/expected
    destination.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as scratch:
        stage = Path(scratch)/'package'
        stage.mkdir()
        for name, data in files.items():
            (stage/name).write_bytes(data)
        if not destination.exists():
            stage.rename(destination)
    if {p.name:digest(p) for p in destination.iterdir() if p.is_file()} != byte_hashes:
        raise ValueError('Existing release extraction is inconsistent')
    receipt = dict(archive=str(archive.relative_to(ROOT)) if archive.is_relative_to(ROOT) else str(archive),
                   archive_sha256=expected, package=str(destination.relative_to(OUT)),
                   members=origin['members'], files=byte_hashes,
                   unsigned_sys_sha256=origin['unsigned_sys_sha256'],
                   catalog=origin['signed_catalog'], certificate_sha1=cert.fingerprint(hashes.SHA1()).hex(),
                   certificate_subject=cert.subject.rfc4514_string(), certificate_kind='local development',
                   target_import_count=json.loads((OUT/'target-15035.json').read_text())['import_count'])
    with tempfile.NamedTemporaryFile(mode='w',dir=OUT,encoding='utf-8',delete=False) as output:
        output.write(json.dumps(receipt,indent=2)+'\n')
        temp = Path(output.name)
    temp.replace(OUT/'package.json')
    print(destination)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive',type=Path,help='existing unified release ZIP')
    parser.add_argument('--sha256',required=True,help='release identity provided by the shared signer')
    args = parser.parse_args()
    export(args.archive.resolve(),args.sha256.lower())
