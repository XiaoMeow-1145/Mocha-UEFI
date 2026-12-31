#!/usr/bin/python3 -B
"""Sign mochatmr.dll for the package that others make themselves (../../flash-tool). Host only: writes no card.

  sign.py --issue     sign once, write sign-receipt.json
  sign.py --verify    check the signed file and its input against sign-receipt.json again

As for the drivers, the key is only in memory and the certificate, made for this one file, goes into no store: Windows takes the file only in
test-signing mode. One thing is different: the loader of Windows wants the purpose "HAL extension" (1.3.6.1.4.1.311.61.5.1) in the certificate of
such a file, as Microsoft's documentation of test signing says.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for folder in ('windows-desktop/avwifi-package', 'touch/package', 'windows-desktop/sdmmc3-driver', 'windows-desktop', 'touch-platform', 'triad-r7/wifi-card-1'):
    sys.path.insert(0, str(ROOT / folder))
NAME, CERT, SUBJECT = 'mochatmr.dll', 'Mocha-Timer-15035-LOCAL-DEV.cer', 'Mocha Timer 15035 local development timer-ext-2'
UNSIGNED, RELEASE = ROOT / 'build/windows-triad-r7/timer-ext-2' / NAME, ROOT / 'build/windows-triad-r7/timer-ext-2-release'
RECEIPT, HAL_EXTENSION = HERE / 'sign-receipt.json', '1.3.6.1.4.1.311.61.5.1'
sha = lambda data: hashlib.sha256(data).hexdigest()


def need(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


def unsigned():
    data = UNSIGNED.read_bytes()
    built, checks = (json.loads((HERE / n).read_text()) for n in ('receipt.json', 'checks.json'))
    need(built['sha256'] == checks['file_sha256'] == sha(data) and all(checks['checks'].values()), 'not the file that was checked')
    kernel = json.loads((HERE / 'kernel-checks.json').read_text())
    need(kernel['files']['ours']['sha256'] == sha(data) and all(kernel['checks'].values()), 'not the file that the kernel accepted')
    return data


def issue(data):
    import package
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, SUBJECT)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(package.EARLIEST).not_valid_after(datetime.now(timezone.utc) + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CODE_SIGNING, x509.ObjectIdentifier(HAL_EXTENSION)]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False).sign(key, hashes.SHA256()))
    RELEASE.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=RELEASE.parent, prefix='.release-') as tmp, os.fdopen(os.memfd_create('mocha-timer', os.MFD_CLOEXEC), 'w+b') as secret:
        secret.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        secret.flush()
        secret.seek(0)
        del key
        tmp = Path(tmp)
        (tmp / 'leaf.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (tmp / 'in').write_bytes(data)
        out = tmp / 'release'
        out.mkdir()
        subprocess.run([package.SG, 'sign', '-h', 'sha256', '-certs', tmp / 'leaf.pem', '-key', f'/proc/self/fd/{secret.fileno()}', '-in', tmp / 'in', '-out', out / NAME],
                       pass_fds=(secret.fileno(),), check=True, capture_output=True, timeout=120)
        (out / CERT).write_bytes(cert.public_bytes(serialization.Encoding.DER))
        out.rename(RELEASE)


def describe(data):
    import package
    import importlib.util
    spec = importlib.util.spec_from_file_location('mocha_wifi_card_1_sign', ROOT / 'triad-r7/wifi-card-1/sign.py')
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    signed, der = (RELEASE / NAME).read_bytes(), (RELEASE / CERT).read_bytes()
    cert = x509.load_der_x509_certificate(der)
    cert.verify_directly_issued_by(cert)
    uses = [u.dotted_string for u in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value]
    need(uses == ['1.3.6.1.5.5.7.3.3', HAL_EXTENSION], 'the purposes of the certificate are wrong')
    image = lambda raw: package.sip_hash(raw, package.pe_image(NAME, raw), 'sha256').hex()
    need(image(data) == image(signed), 'the image changed during signing')
    with tempfile.TemporaryDirectory() as tmp:
        pem = Path(tmp) / 'leaf.pem'
        pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        r = subprocess.run([package.SG, 'verify', '-ignore-cdp', '-CAfile', str(pem), '-time', str(int(package.GUEST_CLOCK.timestamp())), '-require-leaf-hash', 'SHA256:' + sha(der),
                            '-in', str(RELEASE / NAME)], capture_output=True, text=True)
        need(r.returncode == 0, 'the signature does not verify: ' + (r.stdout + r.stderr)[-600:])
    return dict(label='离线', directory=RELEASE.relative_to(ROOT).as_posix(), certificate=dict(file=CERT, der_sha256=sha(der), subject=SUBJECT, purposes=uses,
                valid_utc=[cert.not_valid_before.isoformat(), cert.not_valid_after.isoformat()]),
                drivers={NAME: dict(sha256=sha(signed), unsigned_sha256=sha(data), image_hash_before_and_after_signing=image(signed), **base.only_signed(data, signed))},
                sign_py_sha256=sha(Path(__file__).read_bytes()), card='not written', limits='Accepted by Windows only in test-signing mode; not tried on the tablet yet')


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    how = cli.add_mutually_exclusive_group(required=True)
    how.add_argument('--issue', action='store_true')
    how.add_argument('--verify', action='store_true')
    a = cli.parse_args()
    data = unsigned()
    if a.issue:
        need(not RELEASE.exists() and not RECEIPT.exists(), 'this release was already issued')
        issue(data)
    text = json.dumps(describe(data), indent=1, sort_keys=True, ensure_ascii=False) + '\n'
    if a.issue:
        RECEIPT.write_text(text)
    need(RECEIPT.read_text() == text, 'the release differs from sign-receipt.json')
    print('issued' if a.issue else 'verify OK', json.loads(text)['drivers'][NAME]['sha256'])


if __name__ == '__main__':
    main()
