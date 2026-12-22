#!/usr/bin/env python3
"""Audit direct imports on the pre-existing R6 Setup RAM PE; do not mount/service it."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from build import CHECK, HERE, PE, PINS, ROOT, WIMTOOLS, require, sha

SETUP = ROOT / 'build/windows-touch-15035-0.2.1.0-r6/serviced/boot-r6.wim'
SETUP_SHA = 'c40746ec7567dddfeafeddf2c19f0cf9356f38039b06323a79f709a49c1fdad4'
RECEIPT = HERE / 'setup-audit.json'


def examine():
    build = json.loads((HERE / 'build.json').read_text())
    require(sha(SETUP) == SETUP_SHA, 'unexpected R6 Setup input')
    programs = {HERE / 'SPKDIAG.EXE': build['sha256'], CHECK / 'SPKCHECK.EXE': PINS['SPKCHECK.EXE']}
    imports = {}
    for p, digest in programs.items():
        require(sha(p) == digest, 'unexpected image: ' + p.name)
        pe = PE(p)
        require(pe.machine == 0x1c4, 'not ARMNT: ' + p.name)
        imports[p.name] = pe.imports()
    modules = sorted({m for per_exe in imports.values() for m in per_exe})
    providers = {}
    with tempfile.TemporaryDirectory(prefix='r6-setup-speaker-', dir='/dev/shm') as d:
        subprocess.run([WIMTOOLS / 'bin/wimlib-imagex', 'extract', SETUP, '1',
                        *['/Windows/System32/' + m for m in modules], '--dest-dir=' + d],
                       env=dict(os.environ, LD_LIBRARY_PATH=str(WIMTOOLS / 'lib/x86_64-linux-gnu')),
                       check=True, stdout=subprocess.DEVNULL)
        files = {p.name.lower(): p for p in Path(d).iterdir() if p.is_file()}
        for module in modules:
            p = files[module]
            pe = PE(p)
            require(pe.machine == 0x1c4, 'provider not ARMNT: ' + module)
            exports = pe.exports()
            for name, per_exe in imports.items():
                missing = set(per_exe.get(module, [])) - exports
                require(not missing, f'{name}: {module} missing direct exports: {sorted(missing)}')
            digest = sha(p)
            providers[module] = dict(sha256=digest, same_bytes_as_winre=(digest == build['provider_sha256'][module]))
    return dict(input=str(SETUP.relative_to(ROOT)), sha256=SETUP_SHA, index=1,
                images={p.name:dict(sha256=h, direct_imports=sum(map(len, imports[p.name].values())))
                        for p,h in programs.items()}, providers=providers,
                limit='Direct import/export names only; no dynamic loader, service, COM, device or acoustic test.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='write the audio-specific review receipt')
    args = parser.parse_args()
    result = examine()
    if args.write:
        RECEIPT.write_text(json.dumps(result, indent=2) + chr(10))
    else:
        require(result == json.loads(RECEIPT.read_text()), 'Setup audit receipt drift')
    for name,evidence in result['images'].items():
        print(f"{name}: {evidence['direct_imports']} direct ARMNT imports satisfied on R6 Setup index 1")
    print(f"{len(result['providers'])} providers inspected; no native execution")
