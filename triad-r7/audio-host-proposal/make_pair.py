#!/usr/bin/python3
"""Build a private ARMNT control and one-change candidate, never an installable package."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEST = ROOT / 'build/windows-triad-r7/audio-host-proposal-1'
FILTER = 'audio-windows/filters.cpp'
BASE = '4460fa0e06cbcf4408f3c0079b0b21e57618e2afb229a973c24784bd89e80890'
BUILDER = 'dc7a7aadb060ce9344ea236f5521707b220ac4d01d92c7e346f6f145d5e16453'


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def stage(root):
    mini = ROOT / 'audio-windows'
    board = ROOT / 'audio-speaker'
    inputs = [mini / n for n in ('filters.cpp', 'adapter.cpp', 'stream.cpp', 'endpoint.h', 'board.h',
                                   'verify_filters.cpp', 'MochaAud.inf')]
    inputs.extend([*board.glob('*.c'), *board.glob('*.h'), board / 'tests/arm_layout.c'])
    for p in inputs:
        dest = root / p.relative_to(ROOT)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, dest)


def change(root):
    require(sha(root / FILTER) == BASE, 'Unexpected control filter source')
    subprocess.run(['patch', '--batch', '--fuzz=0', '--forward', '-p1', '-i', HERE / 'pcm-discovery.patch'],
                   cwd=root, check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, default=DEST, help='new directory under build/windows-triad-r7')
    args = p.parse_args()
    dest = args.out.resolve()
    require(dest.parent == DEST.parent.resolve() and not dest.exists() and not args.out.is_symlink(),
            'Use a new, direct private R7 build directory')
    src = ROOT / 'audio-windows/build.py'
    require(sha(src) == BUILDER, 'Unexpected WDK builder')
    spec = importlib.util.spec_from_file_location('private_armnt_builder', src)
    compiler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compiler)
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix='.pcm-proposal-') as tmp:
        work = Path(tmp)
        tree = work / 'src'
        stage(tree)
        require(sha(tree / FILTER) == BASE, 'Wrong staged filter')
        compiler.ROOT, compiler.HERE = tree, tree / 'audio-windows'  # WDK and import libs remain pinned originals.
        pair = work / 'pair'
        pair.mkdir()
        reports = {}
        for label in ('control', 'candidate'):
            if label == 'candidate':
                change(tree)
            compiler.OUT = pair / label
            compiler.OUT.mkdir()
            with tempfile.TemporaryDirectory(dir=work, prefix='compiler-') as scratch:
                compiler.build(Path(scratch), False)
            report = json.loads((compiler.OUT / 'build.json').read_text())
            require(sha(compiler.OUT / 'unsigned/MochaAud.sys') == report['sys_sha256'] and
                    sha(compiler.OUT / 'MochaAud.map') == report['map_sha256'], 'Build output mismatch')
            reports[label] = report
        a, b = (reports[k] for k in ('control', 'candidate'))
        require(a['sources'].keys() == b['sources'].keys(), 'Source inventory changed')
        delta = sorted(k for k in a['sources'] if a['sources'][k] != b['sources'][k])
        require(delta == [FILTER] and a['sources'][FILTER]['sha256'] == BASE and a['sys_sha256'] != b['sys_sha256'],
                'Unexpected source or output delta')
        require((pair/'control/unsigned/MochaAud.inf').read_bytes() == (pair/'candidate/unsigned/MochaAud.inf').read_bytes(),
                'INF changed')
        evidence = dict(control_sys=a['sys_sha256'], candidate_sys=b['sys_sha256'], changed_sources=delta,
                        control_filter=BASE, candidate_filter=b['sources'][FILTER]['sha256'],
                        patch_sha256=sha(HERE / 'pcm-discovery.patch'), media_changed=False, signed=False)
        (pair / 'pair.json').write_text(json.dumps(evidence, indent=2) + '\n')
        require(not dest.exists(), 'Private destination already exists')
        pair.rename(dest)
    print(json.dumps(evidence, indent=2))


if __name__ == '__main__':
    main()
