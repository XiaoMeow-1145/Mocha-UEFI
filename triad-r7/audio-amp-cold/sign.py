#!/usr/bin/python3 -B
"""Sign the amplifier-cold-flag link with a fresh one-release local development leaf and
bundle it with the project's shared packer. Host only: writes no card, boots nothing."""
import argparse
import json
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILD = ROOT / 'build/windows-triad-r7/audio-amp-cold-1'
RELEASES = ROOT / 'build/windows-triad-r7/audio-amp-cold-release'
LABEL = 'aud-9de8dfd8-r1'
SYS = '9de8dfd8397a9b8650f688def4802a39bda6c19e3208006136317475448ae78d'
PACKER = ROOT / 'windows-desktop/avwifi-package/package.py'
PACKER_SHA = '319ccefec170938add50b401218c445e7cb3b228990fc38b420c46c555292423'
ARCHIVE = 'Mocha-AVWiFi-15035-ARM32.zip'
CERT = 'Mocha-AVWiFi-15035-LOCAL-DEV.cer'
RECEIPT = HERE / 'sign-receipt.json'


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def need(ok, message):
    if not ok:
        raise ValueError(message)


def packer(*args):
    need(digest(PACKER) == PACKER_SHA, 'unexpected shared packer')
    done = subprocess.run(['xvfb-run', '-a', '/usr/bin/python3', '-B', str(PACKER), *map(str, args)],
                          cwd=ROOT, check=True, capture_output=True, text=True, timeout=1800)
    return json.loads(done.stdout[done.stdout.index('{'):])


def inputs(folder):
    unsigned = BUILD / 'unsigned'
    need(digest(unsigned / 'MochaAud.sys') == SYS, 'unexpected unsigned SYS')
    audio = folder / 'audio'
    audio.mkdir(parents=True)
    for name in ('MochaAud.inf', 'MochaAud.sys'):
        (audio / name).write_bytes((unsigned / name).read_bytes())
    return folder


def describe():
    release = RELEASES / LABEL
    archive = release / ARCHIVE
    pin = (release / 'SHA256SUMS').read_text().split()[0]
    need(digest(archive) == pin, 'archive differs from SHA256SUMS')
    with tempfile.TemporaryDirectory() as temp:
        result = packer('verify', archive, '--sha256', pin, '--input', inputs(Path(temp) / 'in'), '--package', 'audio')
    need(result['archive_sha256'] == pin and result['release'] == LABEL and
         result['install_order'] == ['audio'], 'unexpected verification result')
    from zipfile import ZipFile
    with ZipFile(archive) as z:
        manifest = json.loads(z.read('RELEASE.json'))
        members = {n: sha256(z.read(n)).hexdigest() for n in sorted(z.namelist())}
    package, = manifest['packages']
    need(package['embedded_local_sys'] == {'MochaAud.sys': package['embedded_local_sys']['MochaAud.sys']} and
         package['input_sha256']['MochaAud.sys'] == SYS, 'manifest does not describe this SYS')
    return dict(release=LABEL, directory=release.relative_to(ROOT).as_posix(), archive=ARCHIVE, archive_sha256=pin,
                certificate_file=CERT, certificate_der_sha256=digest(release / CERT),
                certificate=manifest['certificate'], unsigned_sys_sha256=SYS,
                sys_image_hash_before_and_after_signing=package['embedded_local_sys']['MochaAud.sys'],
                final_sha256=package['final_sha256'], catalogs=package['catalogs'],
                inf_details=package['inf_details'], zip_members=members,
                shared_packer_sha256=PACKER_SHA,
                limits='Self-signed local development leaf; the private key existed only in memory during signing. '
                       'Checked on the host only. Windows will accept it only in test-signing mode with this '
                       'certificate added to its trusted stores. Not installed, never loaded by Windows, no sound.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--issue', action='store_true', help='sign once and write sign-receipt.json')
    mode.add_argument('--verify', action='store_true', help='recheck the release against sign-receipt.json')
    args = cli.parse_args()
    if args.issue:
        need(not (RELEASES / LABEL).exists() and not RECEIPT.exists(), 'this release was already issued')
        with tempfile.TemporaryDirectory() as temp:
            packer('pack', inputs(Path(temp) / 'in'), '--release', LABEL, '--output-root', RELEASES, '--package', 'audio')
    text = (json.dumps(describe(), indent=2, sort_keys=True) + '\n').encode()
    if args.issue:
        RECEIPT.write_bytes(text)
        print('issued; sign-receipt.json', sha256(text).hexdigest())
    else:
        need(RECEIPT.read_bytes() == text, 'release differs from sign-receipt.json')
        print('verify OK:', sha256(text).hexdigest())
