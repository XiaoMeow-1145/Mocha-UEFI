#!/usr/bin/python3
"""Observe normal drvload and present devices in two isolated original ARM32 Setup PE boots."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import zipfile

import run_native_dev_load_15035 as pair

base = pair.base
HERE = pair.HERE
LOGS = ('DEV0.LOG', 'DEV1.LOG', 'APP0.LOG', 'APP1.LOG', 'OFF0.LOG', 'OFF1.LOG')
COPIES = ('PUB.INF', 'STORE.INF', 'STORE.SYS', 'STORE.CAT')


def prepare(work):
    _, files, valid, flags, proof = pair.snapshot_inputs(work)
    guest_template = (HERE/'native_dev_pnp_guest.cmd').read_text(encoding='ascii')
    base.checked('@THUMB@' in guest_template, 'missing certificate selector')
    # Thumbprint locates the cert in the guest. snapshot_inputs pins its SHA-256 identity.
    thumb = hashlib.sha1(files['DEV.CER']).hexdigest()
    script = guest_template.replace('@THUMB@', thumb)
    inventory = work/'inventory'
    inventory.mkdir()
    files['INVENT.EXE'] = base.build_exe(inventory, source=HERE/'native_dev_pnp_inventory.c').read_bytes()
    images, meta, valid = pair.prepare_pair(work, script, files, valid, flags, proof)
    original = base.MEDIA/'sources/boot.wim'
    copied = images[0].parent/'boot.wim'
    pnp = {}
    for name in ('drvload.exe', 'setupapi.dll', 'cfgmgr32.dll'):
        data = pair.image_file(original, '2', name)
        base.checked(pair.image_file(copied, '1', name) == data, 'different 15035 PnP component '+name)
        pnp[name] = base.sha(data)
    meta['unchanged_pe_pnp_components'] = pnp
    meta['inventory_source_sha256'] = base.hash_file(HERE/'native_dev_pnp_inventory.c')
    return images, meta, valid


def archive_evidence(image, arm, archive):
    opts = ('-i', str(image)+'@@1048576')
    # List actual top-level names so a missing optional capture is distinguishable
    # from an I/O error when reading an existing file.
    entries = base.run('mdir', '-b', *opts, '::/').stdout.decode('utf-8').splitlines()
    root = {n.rstrip('/').rsplit('/', 1)[-1].upper() for n in entries}
    recorded = {}

    def save(name, data):
        archive.writestr(arm+'/'+name, data)
        recorded[name] = {'bytes': len(data), 'sha256': base.sha(data)}

    for name in (*LOGS, *COPIES, 'NATIVE.TXT', 'PEINFO.TXT', 'PROBERC.TXT'):
        if name in root:
            save(name, pair.pull(image, name))
    for name in ('PRE', 'POST'):
        if name not in root:
            continue
        with tempfile.TemporaryDirectory(dir=image.parent) as tmp:
            base.run('mcopy', '-s', *opts, '::/'+name, tmp+'/')
            for path in sorted(Path(tmp).rglob('*')):
                if path.is_file():
                    save(path.relative_to(tmp).as_posix().upper(), path.read_bytes())
    return recorded


def capture(report, archive, timeout, work):
    def arm(log, name, image, meta, validity, arm_timeout, initial_bcd=None):
        try:
            lines, ci = pair.collect_arm(log, name, image, meta, validity, arm_timeout, initial_bcd)
        finally:
            log['arms'].setdefault(name, {})['artifacts'] = archive_evidence(image, name, archive)
        return lines, {'ci_options': ci, 'verdict': 'captured'}

    pair.measure(work, report, timeout, prepare=prepare, run_arm=arm)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='new JSON report with a sibling ZIP of the raw guest evidence')
    parser.add_argument('--timeout', type=int, default=450)
    args = parser.parse_args()
    out = args.output
    raw = out.with_suffix('.zip')
    if (out.suffix != '.json' or not out.parent.is_dir() or out.exists() or raw.exists()
            or not 0 < args.timeout <= 900):
        parser.error('need new .json and sibling .zip paths and timeout 1..900')
    report = {'scope': 'Normal drvload of the pinned locally signed v2 via original 15035 Setup PE on two disposable QEMU media.',
              'physical_media_attached': False, 'production_policy_changed': False,
              'physical_ntfs_tested': False, 'deployment_authorized': False, 'arms': {}}
    with out.open('x', encoding='utf-8') as output:
        try:
            with zipfile.ZipFile(raw, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
                with tempfile.TemporaryDirectory(dir='/tmp', prefix='mocha-pnp-') as tmp:
                    capture(report, archive, args.timeout, Path(tmp))
            report['raw_evidence'] = {'name': raw.name, 'sha256': base.hash_file(raw)}
            if report['status'] == 'complete_paired_observation':
                from dev_pnp_observations import assess
                with zipfile.ZipFile(raw) as archive:
                    for name, arm in report['arms'].items():
                        arm['pnp_observation'] = assess(name, arm, report['inputs'], archive)
        except Exception as exc:
            report.update(status='incomplete_observation', error_class=type(exc).__name__, reason=str(exc))
        json.dump(report, output, indent=2)
        output.write('\n')
    print(json.dumps({'status': report['status'], 'reason': report.get('reason'), 'output': str(out),
                      'arms': {n: a.get('pnp_observation', {}).get('staging') for n, a in report['arms'].items()}}, indent=2), flush=True)
    return 0 if report['status'] == 'complete_paired_observation' else 2


if __name__ == '__main__':
    raise SystemExit(main())
