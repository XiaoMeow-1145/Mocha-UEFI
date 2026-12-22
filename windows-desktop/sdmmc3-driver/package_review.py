#!/usr/bin/env python3
"""Build/check the unsigned Mocha SDMMC3 review ZIP, never a boot or disk image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CANDIDATE = ROOT / 'build/mocha15035-storage/wp-native-candidate'
BUILT = CANDIDATE / 'sdmmc3-driver'
ARCHIVE = CANDIDATE / 'mochasd3-15035-ARM32-UNSIGNED-review.zip'
sys.path.insert(0, str(ROOT / 'touch-platform'))
from catalog_trial import generate, verify

STEM = 'mochasd3'
INF, SYS, CAT = (STEM + ext for ext in ('.inf', '.sys', '.cat'))
RAW = {INF: 'eb727e83d7eb9e97edb4a11a990df7691393f401a781165b3e8854b41859af75',
       SYS: 'b4c8918ad08acd1f3d0cc09a0b761007dce4ac3f44851d9703c0d0edbe2fb730'}
V2_INF_SHA256 = '4a551070b619d19b06cd444947c2929a31eee198f91b926c1c51ec8e71b4f869'
AUTH = {INF: RAW[INF], SYS: 'c0d846b91ff369ac3acea432d767742db6350290638f256d8428db27f28a9f11'}
PORT = 'ac5249a865f1a233eb975d51d4abea867f160d16e0be019caaad02a484782b6b'
REVIEW = {'SIGNING_REVIEW.md': HERE / 'SIGNING_REVIEW.md', 'review/mochasd3.cdf': HERE / 'mochasd3.cdf',
          'notices/Microsoft-Sample-LICENSE.txt': CANDIDATE / 'sdport-audit/inputs/microsoft-1607/LICENSE',
          **{'review/' + n: BUILT / n for n in ('build.json', 'functional.json', 'target-15035.json')}}
V2_ROOT = CANDIDATE / 'cmd-policy-v2'
ARCHIVES = {'v1': ARCHIVE, 'v2': V2_ROOT / 'mochasd3-15035-ARM32-v2-UNSIGNED-review.zip'}
# Unmodified stdout from the frozen, delivered-input regressions.
V2_EVIDENCE = {
    'review/wp-replay-15035.json': 'd100b1661bfc669b2ced9d90a77a18e1782203552606e1d3a7cb342824ff6b65',
    'review/sdport-policy-15035.json': '61cb2b18d06123c2c6651dc3da07c58db990116eb08aa4a01b4eb90d9a504a7b',
    'review/policy-sources.json': '6d61c7c6c3dd0b2c99633f22dd0fc2ea601272ae2bd34a169f9e62928b4b12a9',
}
V2_REVIEW = {n: p for n, p in REVIEW.items() if n not in ('SIGNING_REVIEW.md', 'review/build.json')}
V2_REVIEW.update({
    'SIGNING_REVIEW.md': HERE / 'cmd-policy-v2/SIGNING_REVIEW.md',
    'review/build-v1.json': BUILT / 'build.json',  # The binary is shared; the old INF is not.
    'review/wp-replay-15035.json': CANDIDATE / 'wp-replay-15035.json',
    'review/sdport-policy-15035.json': V2_ROOT / 'sdport-policy-15035.json',
    'review/policy-sources.json': V2_ROOT / 'policy-sources.json',
})
REVIEWS = {'v1': REVIEW, 'v2': V2_REVIEW}
COMMON = {'driver/' + n for n in (INF, SYS, CAT)} | {'SHA256SUMS', 'review/catalog.json'}
FILES = set(REVIEW) | COMMON  # Backward-compatible v1 manifest.


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(test, why):
    if not test:
        raise ValueError(why)


def sums(data):
    return ''.join(f'{digest(data[n])}  {n}\n' for n in sorted(data) if n != 'SHA256SUMS').encode('ascii')


def expected_raw(revision):
    require(revision in REVIEWS, 'unknown review revision')
    return RAW if revision == 'v1' else {INF: V2_INF_SHA256, SYS: RAW[SYS]}


def catalog_record(flat, *, revision='v1'):
    expected = expected_raw(revision)
    raw = {n: digest((flat / n).read_bytes()) for n in (INF, SYS, CAT)}
    require(all(raw[n] == h for n, h in expected.items()), 'not the tested INF/SYS revision')
    members = verify(flat, stem=STEM)  # Checks empty SignerInfos and the CTL member records.
    require(members == {INF: expected[INF], SYS: AUTH[SYS]}, 'not the tested catalog members')
    return {**({'reviewed_revision': 'v2', 'driver_ver': '11/25/2026,0.2.0.0'} if revision == 'v2' else {}),
            'target': 'Windows 10 ARM32 10.0.15035.0', 'hardware_id': r'ACPI\MOCH0003',
            'status': 'unsigned_review_only', 'pkcs7_signer_count': 0,
            'raw_sha256': raw, 'catalog_member_sha256': members}


def check(path, *, revision='v1'):
    expected = expected_raw(revision)
    names = set(REVIEWS[revision]) | COMMON
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        require(len(entries) == len(names) and set(z.namelist()) == names, 'unexpected or duplicate ZIP members')
        require(all(i.file_size < 1024 * 1024 for i in entries), 'unexpectedly large review member')
        data = {n: z.read(n) for n in names}
    require(data['SHA256SUMS'] == sums(data), 'archive checksum manifest mismatch')
    with tempfile.TemporaryDirectory(prefix='sd3-check-') as t:
        flat = Path(t)
        for n in (INF, SYS, CAT):
            (flat / n).write_bytes(data['driver/' + n])
        record = catalog_record(flat, revision=revision)
    require(record == json.loads(data['review/catalog.json']), 'catalog report mismatch')
    build = json.loads(data['review/build-v1.json' if revision == 'v2' else 'review/build.json'])
    tests = json.loads(data['review/functional.json'])
    target = json.loads(data['review/target-15035.json'])
    require(build['hardware_id'] == record['hardware_id'] and build['target'] == '10.0.15035.0'
            and build['machine'] == 'ARMNT' and build['signed'] is False and build['sha256'] == RAW[SYS]
            and build['inf_sha256'] == RAW[INF] and tests['sha256'] == RAW[SYS], 'inconsistent build/test evidence')
    require(build['port_sha256'] == tests['joint_15035']['port_sha256'] == target['sdport_sha256'] == PORT
            and target['child_id_from_ARM_format_arguments'] == r'SD\CLASS_STORAGE'
            and (len(tests['arm_callback_groups']), len(tests['joint_15035']['cases']), tests['aml_cases']) == (12, 7, 7),
            'inconsistent target/functional evidence')
    if revision == 'v2':
        require(all(digest(data[n]) == h for n, h in V2_EVIDENCE.items()), 'not the reviewed v2 regression evidence')
        loader = json.loads(data['review/sdport-policy-15035.json'])
        require(loader['status'] == 'PASS' and loader['sha256'] == {
            'sdport.sys': PORT, SYS: expected[SYS], 'v1_inf': RAW[INF], 'v2_inf': expected[INF]},
            'policy regression is not for the delivered inputs')
    return record


def prepare_v2():
    """Produce or strictly reuse the v2 flat unsigned driver for its regression and ZIP."""
    text = (HERE / 'cmd-policy-v2' / INF).read_text(encoding='utf-8')
    raw = bytes.fromhex('fffe') + text.replace(chr(10), chr(13) + chr(10)).encode('utf-16le')
    require(digest(raw) == V2_INF_SHA256 and digest((BUILT / SYS).read_bytes()) == RAW[SYS], 'unexpected v2 source or SYS')
    flat = V2_ROOT / 'driver'
    with tempfile.TemporaryDirectory(prefix='sd3-v2-inf-') as temp:
        source = Path(temp) / INF
        source.write_bytes(raw)
        generate(source, BUILT / SYS, flat, definition=HERE / 'mochasd3.cdf')
    require({p.name for p in flat.iterdir()} == {INF, SYS, CAT}, 'expected exactly three flat driver files')
    catalog_record(flat, revision='v2')
    return flat


def make(output, *, revision='v1'):
    expected = expected_raw(revision)
    require(all(output.resolve() != p.resolve() for rev, p in ARCHIVES.items() if rev != revision),
            'refusing to use the other revision archive path')
    review = REVIEWS[revision]
    if output.exists():
        check(output, revision=revision)
        with zipfile.ZipFile(output) as z:
            require(all(z.read(n) == p.read_bytes() for n, p in review.items()),
                    'different existing review material; choose a new --output path')
            if revision == 'v2':
                flat = prepare_v2()
                require(all(z.read('driver/' + n) == (flat / n).read_bytes() for n in (INF, SYS, CAT)),
                        'different existing flat driver material')
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix='.sd3-review-') as t:
        if revision == 'v2':
            flat = prepare_v2()
        else:
            require(all(digest((BUILT / n).read_bytes()) == h for n, h in expected.items()), 'unexpected candidate inputs')
            flat = Path(t) / 'driver'
            generate(BUILT / INF, BUILT / SYS, flat, definition=HERE / 'mochasd3.cdf')
        data = {n: p.read_bytes() for n, p in review.items()}
        data.update({'driver/' + n: (flat / n).read_bytes() for n in (INF, SYS, CAT)})
        data['review/catalog.json'] = (json.dumps(catalog_record(flat, revision=revision), indent=2, sort_keys=True) + '\n').encode()
        data['SHA256SUMS'] = sums(data)
        temp = Path(t) / 'review.zip'
        with zipfile.ZipFile(temp, 'x') as z:
            for n in sorted(data):
                info = zipfile.ZipInfo(n)  # Fixed ZIP metadata; MakeCat may include a fresh time and ID.
                info.external_attr = 0o100644 << 16
                z.writestr(info, data[n], compress_type=zipfile.ZIP_DEFLATED)
        check(temp, revision=revision)
        os.link(temp, output)  # Atomic publication without replacing an existing artifact.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', choices=ARCHIVES, default='v1', help='explicit review profile (default: historical v1)')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--output', type=Path, help='new review ZIP, or verify identical existing material')
    mode.add_argument('--check', type=Path, help='read-only check of a review ZIP, not of a signed return package')
    mode.add_argument('--prepare-driver', action='store_true', help='prepare the v2 flat unsigned package before its regressions')
    args = parser.parse_args()
    if args.prepare_driver:
        if args.revision != 'v2':
            parser.error('--prepare-driver requires --revision v2')
        print(prepare_v2())
        return
    path = (args.check or args.output or ARCHIVES[args.revision]).absolute()
    if not args.check:
        make(path, revision=args.revision)
    record = check(path, revision=args.revision)
    print(json.dumps({'archive': path.name, 'bytes': path.stat().st_size, 'sha256': digest(path.read_bytes()),
                      **record}, indent=2))


if __name__ == '__main__':
    main()
