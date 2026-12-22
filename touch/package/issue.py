#!/usr/bin/python3
"""Issue or recheck a pinned MochaTouchVhf ARMNT local-development release."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pefile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT/'touch-platform'), str(ROOT/'windows-desktop/sdmmc3-driver')]
import build_pio_1m_dev_package as sd
from catalog_trial import CTL, INDIRECT_DATA, der_fields, image_hashes, verify
from make_catalog import generate
from return_preflight import member_specs, require, verify_catalog
from stage_catalog_tools import TOOL_MANIFEST_SHA256, TOOL_ROOT
from target_15035 import inspect_target

STEM = 'MochaTouchVhf'
INF, SYS, CAT = (STEM + e for e in ('.inf', '.sys', '.cat'))
CERT = 'Mocha-Touch-15035-LOCAL-DEV.cer'
BUILD = ROOT/'touch/vhf/.build/15035'
CDF = ROOT/'touch-platform/MochaTouchVhf.cdf'


@dataclass(frozen=True)
class Release:
    version: str
    driver_date: str
    inf_sha256: str
    sys_sha256: str

    @property
    def pins(self):
        return {INF: self.inf_sha256, SYS: self.sys_sha256}

    @property
    def subject(self):
        return f'Mocha Touch VHF {self.version} ARM32 15035 local development test only'

    @property
    def zip_name(self):
        return f'Mocha-Touch-VHF-{self.version}-ARM32-15035-LOCAL-DEV.zip'


RELEASES = {
    '0.2.0.0': Release('0.2.0.0', '06/01/2024',
                       '28eabbe7650c97ba6a38736c648b0f24bf68b21099dac5f35553cc53a49e2178',
                       '69e35733d970159d117adb48d645140e18aeac16a3d5c89730a079a3f5d95aee'),
    '0.2.1.0': Release('0.2.1.0', '06/02/2024',
                       '5dfcdade4869502f549778bac1349cf8ddd39398a2b0f811e74d3cfc89fe5368',
                       '13a598d91d4dfe619a8764929d3c0c848390f5fc3e0f34d7ae9a07d14669691e'),
}
DEFAULT = RELEASES['0.2.0.0']
ZIP = DEFAULT.zip_name
DEST = HERE/f'release-{DEFAULT.version}'
EARLIEST = datetime(2017, 2, 9, tzinfo=timezone.utc)
GUEST_CLOCK = datetime(2017, 3, 1, 20, 0, tzinfo=timezone.utc)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(data):
    return (json.dumps(data,sort_keys=True,indent=2)+'\n').encode()


def make_key(release):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, release.subject)])
    public = key.public_key()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(public)
            .serial_number(x509.random_serial_number()).not_valid_before(EARLIEST).not_valid_after(now+timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
            .add_extension(x509.KeyUsage(True,False,False,False,False,False,False,False,False),critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]),critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public),critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public),critical=False)
            .sign(key,hashes.SHA256()))
    return key,cert


def signing_profile(files, release):
    require({n:sha(raw) for n,raw in files.items()} == release.pins, 'Final build inputs changed')
    driver_ver = f'{release.driver_date},{release.version}'
    versions = [line for line in files[INF].decode('ascii').splitlines() if line.startswith('DriverVer=')]
    require(versions == ['DriverVer=' + driver_ver], 'Unexpected DriverVer')
    pe = pefile.PE(data=files[SYS],fast_load=True)
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    require((pe.FILE_HEADER.Machine,pe.OPTIONAL_HEADER.Magic,pe.OPTIONAL_HEADER.Subsystem,sec.VirtualAddress,sec.Size)
            == (0x1c4,0x10b,1,0,0) and pe.verify_checksum(), 'Unsigned ARMNT input or linker checksum mismatch')
    return sd.SigningProfile('Mocha VHF ARMNT 15035 local development', release.subject, release.sys_sha256,
                             len(files[SYS]), pe.OPTIONAL_HEADER.CheckSum,
                             image_hashes(files[SYS])['sha256'].hex(), driver_ver, release.inf_sha256)


def recover_unsigned(image):
    # A signed release can be audited after the unsigned build has been replaced.
    pe = pefile.PE(data=image, fast_load=True)
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    start = security.VirtualAddress
    require(0 < start < len(image) and start + security.Size == len(image), 'Invalid signed PE extent')
    unsigned = bytearray(image[:start])
    struct.pack_into('<II', unsigned, security.get_file_offset(), 0, 0)
    offset = pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I', unsigned, offset, pefile.PE(data=bytes(unsigned), fast_load=True).generate_checksum())
    return bytes(unsigned)


def sign(work,files,release):
    source = work/'source'
    source.mkdir()
    for name,raw in files.items():
        (source/name).write_bytes(raw)
    flat = work/'makecat'
    members = generate(source/INF,source/SYS,flat,definition=CDF)
    require(members == {INF:release.inf_sha256,SYS:image_hashes(files[SYS])['sha256'].hex()},'MakeCat member mismatch')
    key,cert = make_key(release)
    pem = work/'leaf.pem'
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    data = {'driver/'+INF:files[INF], CERT:cert.public_bytes(serialization.Encoding.DER),
            'review/unsigned.cat':(flat/CAT).read_bytes()}
    with os.fdopen(os.memfd_create('mocha-touch-once',os.MFD_CLOEXEC),'w+b') as secret:
        secret.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        del key
        for name in (SYS,CAT):
            secret.seek(0)
            output = work/('signed-'+name)
            subprocess.run([sd.SG,'sign','-h','sha256','-certs',pem,'-key',f'/proc/self/fd/{secret.fileno()}',
                            '-in',flat/name,'-out',output],pass_fds=(secret.fileno(),),capture_output=True,timeout=60,check=True)
            data['driver/'+name] = output.read_bytes()
    return data


def audit(data, work, release):
    image, inf, catalog = (data['driver/'+n] for n in (SYS,INF,CAT))
    profile = signing_profile({INF: inf, SYS: recover_unsigned(image)}, release)
    der = data[CERT]
    cert,dates = sd.certificate(der,release.subject)
    require(dates[0] == EARLIEST and dates[0] <= GUEST_CLOCK <= dates[1],'Guest clock outside certificate validity')
    flat = work/'audit'; flat.mkdir()
    for name in (SYS,INF,CAT):
        (flat/name).write_bytes(data['driver/'+name])
    expected = {INF:release.inf_sha256,SYS:profile.image_sip_sha256}
    _, stime = sd.signature(sd.embedded_signature(image,profile),INDIRECT_DATA,der,dates,profile.image_sip_sha256)
    content, ctime = sd.signature(catalog,CTL,der,dates)
    original = data['review/unsigned.cat']
    _,_,unsigned_content,_ = der_fields(sd.pkcs7(original),[2,0x31,0x30,0x31])
    require(content == unsigned_content,'Signed CTL differs from original WDK CTL')
    (flat/CAT).write_bytes(original)
    require(verify(flat,stem=STEM) == expected,'Complete MakeCat named records changed')
    (flat/CAT).write_bytes(catalog)
    proof = verify_catalog(catalog,member_specs({INF:inf,SYS:image}))
    require(proof['member_sha256'] == expected and [s['certificate_sha256'] for s in proof['primary_signers']] == [sha(der)],
            'Wrong signed catalog member or primary signer')
    pem = work/'verify-leaf.pem'; pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    command = [sd.SG,'verify','-ignore-cdp','-CAfile',pem,'-require-leaf-hash','SHA256:'+sha(der)]
    for extra in ([],['-time',str(int(GUEST_CLOCK.timestamp()))]):
        for args in (['-in',flat/SYS],['-in',flat/CAT],['-catalog',flat/CAT,'-in',flat/SYS]):
            sd.run(command+extra+args)
    for name in (SYS,CAT):
        require('self-signed certificate' in sd.run([sd.SG,'verify','-ignore-cdp','-in',flat/name],1).lower(),
                'Unexpected default trust store result')
    for name,raw in ((SYS,image),(INF,inf)):
        wrong = bytearray(raw)
        wrong[pefile.PE(data=image,fast_load=True).sections[0].PointerToRawData if name == SYS else 0] ^= 1
        try:
            verify_catalog(catalog, member_specs({name:bytes(wrong)}))
        except ValueError as exc:
            require(str(exc) == 'missing signed SHA-256 members: '+name, 'Unexpected negative control failure')
        else:
            raise ValueError('Altered catalog member accepted: '+name)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    return dict(target='Windows 10 ARM32 build 15035', release_version=release.version,
                unsigned_input_sha256=release.pins, signed_package_sha256={n:sha(data['driver/'+n]) for n in (INF,SYS,CAT)},
                member_sha256=expected, signed_ctl_content_sha256=proof['ctl_content_sha256'],
                makecat_named_records=['INF SHA1','INF SHA256','SYS SHA1','SYS SHA256'],
                changed_INF_and_PE_content_rejected=True, certificate_der_sha256=sha(der),
                certificate_sha1_thumbprint=hashlib.sha1(der).hexdigest(), public_key_spki_sha256=sha(spki),
                certificate_subject=release.subject, valid_utc=[t.isoformat() for t in dates],
                signature_utc={SYS:stime,CAT:ctime}, verified_guest_utc=GUEST_CLOCK.isoformat(),
                unsigned_ARMNT_image_recovered=True, trusted_timestamp=False,
                leaf_rsa_bits=cert.public_key().key_size, tool_manifest_sha256=TOOL_MANIFEST_SHA256,
                wdk_makecat_sha256=sha((TOOL_ROOT/'x64/makecat.exe').read_bytes()),
                wdk_cdf_sha256=sha(CDF.read_bytes()), osslsigncode=sd.run([sd.SG,'--version']).splitlines()[0])


def guest_text(report):
    template = (HERE/'GUEST.txt').read_text()
    return (template.replace('Mocha Touch VHF 0.2.0.0 |', f"Mocha Touch VHF {report['release_version']} |", 1)
            .replace('@CERT_SHA256@',report['certificate_der_sha256'])
            .replace('@THUMBPRINT@',report['certificate_sha1_thumbprint']).replace('\n','\r\n').encode('utf-8'))


def bundle(data):
    out = BytesIO()
    with ZipFile(out,'w') as archive:
        for name,raw in sorted(data.items()):
            item = ZipInfo(name); item.external_attr = 0o100644<<16
            archive.writestr(item,raw,compress_type=ZIP_DEFLATED)
    return out.getvalue()


def verify_release(stage,work,release):
    archive = release.zip_name
    expected = {'driver/'+n for n in (INF,SYS,CAT)} | {CERT,'HOST-CHECK.json','TARGET-15035.json','review/unsigned.cat','GUEST.txt'}
    blob = (stage/archive).read_bytes(); require(len(blob) < 2**20,'Unexpected ZIP size')
    with ZipFile(BytesIO(blob)) as z:
        require(len(z.namelist()) == len(expected) and set(z.namelist()) == expected and all(e.file_size < 2**20 for e in z.infolist()),'Unexpected ZIP entries')
        data = {n:z.read(n) for n in expected}
    for n in expected:
        require((stage/n).read_bytes() == data[n], 'Standalone file differs from ZIP: '+n)
    report = audit(data,work,release)
    require(data['HOST-CHECK.json'] == encoded(report),'Verification report differs')
    require(data['TARGET-15035.json'] == encoded(inspect_target(data['driver/'+SYS])), 'Target verification differs')
    require(data['GUEST.txt'] == guest_text(report) and bundle(data) == blob,'Guest guide or archive differs')
    sums = ''.join(sha((stage/n).read_bytes())+'  '+n+'\n' for n in sorted(expected | {archive}))
    require((stage/'SHA256SUMS').read_text() == sums,'SHA256SUMS mismatch')
    return dict(zip=archive, zip_sha256=sha(blob), **report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--issue',action='store_true',help='Issue only if the release directory is absent')
    parser.add_argument('--version', choices=RELEASES, default=DEFAULT.version)
    parser.add_argument('--build',type=Path,default=BUILD,help='Pinned unsigned build directory for a new issue')
    parser.add_argument('--output',type=Path,help='New or already published release directory')
    args = parser.parse_args()
    release = RELEASES[args.version]
    dest = (args.output or HERE/f'release-{release.version}').resolve()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='.issue-',dir=dest.parent) as temp:
        work = Path(temp)
        lock = os.open(dest.parent,os.O_DIRECTORY|os.O_RDONLY)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX)
            if dest.exists():
                result = verify_release(dest,work,release)
            else:
                require(args.issue,'No published release to verify')
                files = {name:(args.build/name).read_bytes() for name in release.pins}
                signing_profile(files, release)
                target = inspect_target(files[SYS])
                data = sign(work,files,release)
                first = work/'first'; first.mkdir(); report = audit(data,first,release)
                data['HOST-CHECK.json'] = encoded(report); data['TARGET-15035.json'] = encoded(target); data['GUEST.txt'] = guest_text(report)
                staged = work/'release'; staged.mkdir()
                for n,b in data.items():
                    path = staged/n; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(b)
                archive = release.zip_name
                (staged/archive).write_bytes(bundle(data))
                (staged/'SHA256SUMS').write_text(''.join(sha((staged/n).read_bytes())+'  '+n+'\n' for n in sorted(set(data)|{archive})))
                result = verify_release(staged,work,release)
                staged.rename(dest)
            print(json.dumps(result,indent=2))
        finally:
            os.close(lock)

if __name__ == '__main__':
    main()
