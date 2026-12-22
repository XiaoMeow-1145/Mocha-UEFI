#!/usr/bin/python3
"""Make a local-signature control from the pinned Mocha v2 archive; never install or trust it."""
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from package_review import ARCHIVES, AUTH, CAT, INF, RAW, ROOT, SYS, V2_INF_SHA256
from return_preflight import check, require

REVIEW_SHA = '39fb7da879efc90d232d050213ae1ca0afce97a48f90f6a2adb841380b9d8105'
CAT_SHA = '56ff5ad4417360394adedddaa5185dfcbb89ac83f5d023b357d9588899bf7657'
OUT = ARCHIVES['v2'].parent/'local-dev-signing'
ZIP_NAME = 'Mocha-SDMMC3-v2-LOCAL-DEV-TEST-ONLY.zip'
SG = ROOT/'.deps/windows-tools/sysroot/usr/bin/osslsigncode'
NOTICE = 'notices/Microsoft-Sample-LICENSE.txt'


def run(args, rc=0):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60,
                       env={**os.environ, 'LC_ALL':'C', 'TZ':'UTC'})
    data = p.stdout.decode(errors='replace')
    require(p.returncode == rc, 'unexpected exit '+str(p.returncode)+' from '+Path(args[0]).name+' '+str(args[1])+': '+data[-850:])
    return data


def digest(b):
    return sha256(b).hexdigest()


def build():
    final = OUT/ZIP_NAME
    require(not final.exists(), 'output exists: this tool never replaces a signed artifact')
    raw = ARCHIVES['v2'].read_bytes()
    require(digest(raw) == REVIEW_SHA, 'wrong review archive')
    with ZipFile(BytesIO(raw)) as z:
        inputs = {n:z.read('driver/'+n) for n in (INF, SYS, CAT)}
        notice = z.read(NOTICE)
    require({n:digest(b) for n,b in inputs.items()} == {INF:V2_INF_SHA256, SYS:RAW[SYS], CAT:CAT_SHA}, 'wrong input files')
    with tempfile.TemporaryDirectory(prefix='mocha-local-sign-',dir='/tmp') as temp:
        w = Path(temp); src = w/'source'; pkg = w/'driver'; src.mkdir(); pkg.mkdir()
        key, pem = w/'test-key.pem', w/'public.pem'
        for n,v in inputs.items(): (src/n).write_bytes(v)
        (pkg/INF).write_bytes(inputs[INF])
        run(['openssl','req','-new','-x509','-newkey','rsa:3072','-nodes','-sha256','-days','30',
             '-subj','/CN=Mocha SDMMC3 local development test only','-addext','basicConstraints=critical,CA:FALSE',
             '-addext','keyUsage=critical,digitalSignature','-addext','extendedKeyUsage=codeSigning','-keyout',key,'-out',pem])
        require(key.stat().st_mode & 0o077 == 0, 'unsafe temporary key permissions')
        cert = x509.load_pem_x509_certificate(pem.read_bytes()); der = cert.public_bytes(serialization.Encoding.DER)
        require(not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
                list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.CODE_SIGNING], 'not the expected end-entity code signing certificate')
        verifies = {}
        for n in (SYS, CAT):
            run([SG,'sign','-h','sha256','-certs',pem,'-key',key,'-in',src/n,'-out',pkg/n])
            run([SG,'verify','-CAfile',pem,'-in',pkg/n])
            rejected = run([SG,'verify','-in',pkg/n],1)
            require('self-signed certificate' in rejected.lower(), 'unexpected default-store diagnostic: '+n)
            verifies[n] = {'with_explicit_end_entity_certificate':0,'host_default_store':1,'host_reason':'self-signed certificate'}
        proof = check(pkg, revision='v2')
        require(proof['member_sha256'] == {INF:V2_INF_SHA256,SYS:AUTH[SYS]} and not proof['sys_raw_matches_original'] and
                [s['certificate_sha256'] for s in proof['primary_signers']] == [digest(der)], 'final members or signer changed')
        files = {n:(pkg/n).read_bytes() for n in (INF,SYS,CAT)}
        require(files[INF] == inputs[INF] and all(files[n] != inputs[n] for n in (SYS,CAT)), 'unexpected signing changes')
        receipt = {'purpose':'Local development signature control; not a production or Microsoft/OEM-signed driver.',
                   'created_utc':datetime.now(timezone.utc).isoformat(),'source_review_zip_sha256':REVIEW_SHA,
                   'osslsigncode':run([SG,'--version']).splitlines()[0], 'openssl':run(['openssl','version']).strip(),
                   'public_certificate_der_sha256':digest(der),'subject':cert.subject.rfc4514_string(),
                   'not_before_utc':cert.not_valid_before.replace(tzinfo=timezone.utc).isoformat(),
                   'not_after_utc':cert.not_valid_after.replace(tzinfo=timezone.utc).isoformat(),
                   'trusted_timestamp':False,'private_key_included':False,'certificates_installed':False,
                   'driver_or_boot_configuration_changed':False,'deployment_authorized':False,
                   'host_authenticode':verifies,'host_content_preflight':proof}
    # Temp directory, including the only signing key, is gone before publishing anything.
    guide = ('Mocha SDMMC3 v2 — LOCAL DEVELOPMENT TEST SIGNATURE ONLY\n\n'
             'This is not an OEM/Microsoft-signed return. No original card, system trust store or boot settings were modified.\n'
             'driver/ contains the board INF, the embedded-signed ARM32 SYS and the signed member CAT.\n'
             'The .cer is the PUBLIC code-signing certificate, not a root CA or private key. No private key or timestamp is supplied.\n'
             'HOST-CHECK.json records verification with this explicitly supplied certificate, NOT authorization to install or load.\n'
             'Use only as a development artifact. To deploy under stock Windows policy a signer acceptable to that target is still required.\n')
    expected = {'driver/'+n:v for n,v in files.items()}
    expected.update({'Mocha-SDMMC3-LOCAL-DEV.cer':der,'HOST-CHECK.json':(json.dumps(receipt,indent=2)+'\n').encode(),
                     'README.txt':guide.encode(),NOTICE:notice})
    buf = BytesIO()
    with ZipFile(buf,'w',compression=ZIP_DEFLATED) as z:
        for n,b in expected.items(): z.writestr(n,b)
    output = buf.getvalue()
    with ZipFile(BytesIO(output)) as z:
        require(z.testzip() is None and len(z.namelist()) == len(expected) and {n:z.read(n) for n in z.namelist()} == expected, 'publication self-check failed')
    require(digest(ARCHIVES['v2'].read_bytes())==REVIEW_SHA,'input changed')
    OUT.mkdir(exist_ok=True)
    with final.open('xb') as f: f.write(output)
    return {'archive':str(final.relative_to(ROOT.parent)), 'zip_sha256':digest(output),'zip_bytes':len(output),
            'certificate_sha256':digest(der),'valid_from':receipt['not_before_utc'],'valid_to':receipt['not_after_utc'],
            'signed_file_bytes':{n:len(v) for n,v in files.items()},'member_hashes':proof['member_sha256'],'host_authenticode':verifies}


if __name__ == '__main__':
    print(json.dumps(build(),indent=2))
