#!/usr/bin/python3 -B
"""Build two private ARMNT links. Only the checked candidate leaves scratch space."""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

import pefile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILDS = ROOT / 'build/windows-triad-r7'
FROZEN = BUILDS / 'audio-car-split-1'
PATCH = HERE / 'close.patch'
ALLOWED = frozenset(('audio-windows/adapter.cpp', 'audio-windows/endpoint.h',
                     'audio-windows/stream.cpp', 'audio-speaker/board.c', 'audio-windows/board.h'))
RECIPE = {
    'triad-r7/audio-car-split/build_split.py': '31493c03cc7177c6b14dcd827d1b2ebbecb51a31e92e6157b55d23e4210f0c48',
    'triad-r7/audio-car-split/compare_build.py': '1bccc99cbd2520e2a018fe747a0778ef352227cf74de3a83f05c7a077a8aee72',
    'triad-r7/audio-car-split/overlay/stage.py': 'f228bc9ff25708d39ab3b2df84e6401fe51941c55204d87418d13a4d4ab5e7e9',
    'triad-r7/audio-car-split/overlay/resources.inc': 'a80aa217e0ff00e0eb9e336f13487fef2b360b40d5da4325f473a2ee70a57419',
    'triad-r7/audio-car-split/overlay/car.c': '8ad07fd5be35455ea12be9f68a247358abafcb0cd6a122f7668c73f5eecb9f50',
    'triad-r7/audio-buffer-latch/build.py': '40a76ec61436b2b012f0b714d7bf39f3f2fd1eca0095bffdaa11b49874176868',
    'triad-r7/audio-buffer-latch/cleanup.patch': '9d2da673c76ac67d854e21b013413d44c71e809f2491f5a8618017b4b59bd362',
    'triad-r7/audio-host-proposal/make_pair.py': '4b705db2b1b962d0967f0e44c17695e0ed177f42976413c4536f2125496cbad8',
    'triad-r7/audio-host-proposal/pcm-discovery.patch': 'ca8c44f25d3d412d032c764d6fb6b1bd1fdf69676976151813d80efe188867b7',
    'audio-windows/build.py': 'dc7a7aadb060ce9344ea236f5521707b220ac4d01d92c7e346f6f145d5e16453',
    'touch-platform/verify_wdk.py': '8b8be851ad704b83261268f10671982306084d1caa8a120ac1e6d9d2363ff9e0',
    '.deps/wdk-rs5/manifest.json': 'f50c9fdf176e25570b0ef351a6f14d74f4beeaec692c966f02cd13740d46d28f',
    'build/windows-triad-r7/audio-host-proposal-1/candidate/build.json': 'c1c852aab2c82539c99519293f41ca47cd7a3550ef9eced087cfed036c1c5e62',
    'build/windows-triad-r7/audio-buffer-latch-1/build.json': 'bbe20b8b4a176db24e2d230bf1b74e7ee1dc4990cacbffd36a6e2615505b8231',
    'build/windows-triad-r7/audio-car-split-1/build.json': 'abd3e038808b2bc5ee8ac9b32c9a935393d914fc8b53b075dbb88d02be94081c',
}
FROZEN_FILES = {
    'unsigned/MochaAud.sys': 'a535dab962800d20f8a8ccfc8ae037b64fa00c831134f7f92adccb89fbc68c05',
    'MochaAud.map': 'd12314cb75a4238920fe9c475bfdb72d223ffb63d09550dc9ab2f6bcaba94b90',
    'arm-layout.json': '74d009d2b3a0604a15824ad08c1a46086e424f790962840f4fca3a1ffa12f4ba',
    'unsigned/MochaAud.inf': '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d',
    'FILTERS.EXE': '58e11755c9785ab2ce868d1aac874ee2958ba0b38bbcc16a4c3be166759a162a',
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def checked(folder, pins):
    for name, expected in pins.items():
        require(digest((folder / name).read_bytes()) == expected, 'Unexpected build input: ' + name)


def source_hashes(manifest):
    return {k: v['sha256'] for k, v in manifest['sources'].items()}


def tree_hashes(tree):
    result = {}
    for path in tree.rglob('*'):
        mode = path.lstat()
        if stat.S_ISDIR(mode.st_mode):
            continue
        require(stat.S_ISREG(mode.st_mode) and mode.st_nlink == 1, 'Not a private source file: ' + str(path))
        result[path.relative_to(tree).as_posix()] = digest(path.read_bytes())
    return result


def apply_close(tree, patch):
    """Apply only ordinary edits to the allow-listed materialized source files."""
    before = tree_hashes(tree)
    args = ['git', 'apply', '--no-index', '--whitespace=error', '-p1']
    stats = subprocess.run([*args, '--numstat', '-z', '-'], input=patch, cwd=tree,
                           check=True, stdout=subprocess.PIPE).stdout
    names = {r.split(b'\t', 2)[2].decode('ascii') for r in stats.split(b'\0') if r}
    require(names and names <= ALLOWED and names <= before.keys(), 'Forbidden patch paths: ' + repr(sorted(names)))
    subprocess.run([*args, '-'], input=patch, cwd=tree, check=True)
    after = tree_hashes(tree)
    require(after.keys() == before.keys(), 'Patch changed staged inventory')
    changed = sorted(k for k in before if before[k] != after[k])
    require(set(changed) == names, 'Patch is not a set of edits to existing allowed files')
    return after, changed


@contextmanager
def single_cpu():
    # The historical MSVC link sometimes gives inconsistent .pdata map rows on many CPUs.
    old = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {min(old)})
    try:
        yield
    finally:
        os.sched_setaffinity(0, old)


def link(compiler, tree, out, work):
    compiler.ROOT, compiler.HERE, compiler.OUT = tree, tree / 'audio-windows', out
    out.mkdir()
    # Same parent and shape for both links: the split comparator knows the one
    # per-build token in the .debug$S CodeView record, never code or descriptors.
    with tempfile.TemporaryDirectory(prefix='.split-link-', dir=work) as private:
        scratch = Path(private) / 'compiler'
        scratch.mkdir()
        compiler.build(scratch, False)


def protection(path):
    with pefile.PE(str(path)) as pe:
        return dict(file_flags=pe.FILE_HEADER.Characteristics,
                    dll_flags=pe.OPTIONAL_HEADER.DllCharacteristics,
                    guard_flags=pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.GuardFlags,
                    sections={s.Name.rstrip(b'\0').decode('ascii'): s.Characteristics for s in pe.sections})


def canonical_map(compare, raw, image):
    """Sort only same-address aliases and PE-checked static unwind rows; keep all bytes of each row."""
    _, rows, _ = compare.map_rows(raw)
    functions, entries = {}, []
    with pefile.PE(data=image) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        for i, row in enumerate(rows):
            if not compare.ROW.fullmatch(row.rstrip(b'\r\n')):
                require(b' $pdata' not in row, 'Malformed unwind row')
                continue
            addr, symbol, va, *flags_owner = row.split()
            section, offset = (int(n, 16) for n in addr.split(b':'))
            owner, va = flags_owner[-1], int(va, 16)
            if not 1 <= section <= len(pe.sections):
                require(not symbol.startswith(b'$pdata'), 'Invalid unwind section')
                continue
            s = pe.sections[section - 1]
            rva = s.VirtualAddress + offset
            if s.Characteristics & 0x20000000 and va == base + rva and offset < s.Misc_VirtualSize:
                functions.setdefault((symbol, owner), set()).add(va & ~1)
            if symbol.startswith(b'$pdata'):
                index, sep, name = symbol[6:].partition(b'$')
                require(index.isdigit() and sep and name and s.Name.rstrip(b'\0') == b'.pdata' and
                        va == base + rva and offset % 8 == 0 and offset + 8 <= s.Misc_VirtualSize,
                        'Invalid unwind row: ' + repr(row))
                target = int.from_bytes(pe.get_data(rva, 4), 'little') & ~1
                entries.append((i, name, owner, base + target))
    for _, name, owner, va in entries:
        require(va in functions.get((name, owner), ()), 'Unwind target does not match named function: ' + repr(name))
    require(entries, 'Missing unwind rows')
    start, end = entries[0][0], entries[-1][0] + 1
    require(end - start == len(entries) and any(r.rstrip(b'\r\n') == compare.STATIC for r in rows[:start]),
            'Expected a contiguous group of static unwind rows')
    rows[start:end] = sorted(rows[start:end])
    return b''.join(rows)


def new_path(outdir):
    out = Path(outdir)
    require(not out.is_symlink() and not out.exists(), 'Output must be a NEW folder: ' + str(out))
    parent = out.parent.resolve(strict=True)
    require(parent.is_dir(), 'Output parent is not a directory: ' + str(parent))
    # Scratch may be anywhere outside the project; do not insert files into a
    # source tree, existing build, integration image, or published package.
    require(not parent.is_relative_to(ROOT), 'Choose a scratch output outside the project')
    return parent / out.name


def build(outdir: Path) -> dict:
    """Rebuild the frozen control, apply close.patch, and copy a verified R7 link.

    outdir must not exist and its parent must be an existing scratch directory
    outside the checkout. Output has unsigned/MochaAud.sys, MochaAud.map,
    arm-layout.json and the ordinary compiler evidence. Return hashes, not paths
    into the private temporary tree. No archive, CAT, signing, or media step.
    """
    out = new_path(outdir)
    checked(ROOT, RECIPE)
    checked(FROZEN, FROZEN_FILES)
    patch = PATCH.read_bytes()
    spec = importlib.util.spec_from_file_location('close_split_builder', HERE.parent / 'audio-car-split/build_split.py')
    split = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(split)
    latch = split.load('close_latch', HERE.parent / 'audio-buffer-latch/build.py', split.LATCH)
    overlay = split.load('close_split_stage', split.HERE / 'overlay/stage.py')
    compare = split.load('close_split_compare', split.HERE / 'compare_build.py')
    compiler = split.load('close_wdk', ROOT / 'audio-windows/build.py', split.COMPILER)
    require(Path(compiler.wdk.__file__).resolve() == ROOT / 'touch-platform/verify_wdk.py', 'Unexpected WDK verifier')
    frozen = latch.read_build(FROZEN)
    baseline_sources = source_hashes(frozen)
    # Do not feed a caller-supplied MSVC option, include directory or library
    # path into either link. The verified recipe provides them all explicitly.
    require(not any(os.environ.get(k) for k in ('CL', '_CL_', 'LINK', '_LINK_', 'LIB', 'INCLUDE')),
            'Clear ambient MSVC options and paths before building')
    with tempfile.TemporaryDirectory(prefix='mocha-close-') as tmp, single_cpu():
        work = Path(tmp).resolve()
        tree, old, new = work / 'src', work / 'original', work / 'candidate'
        # Same materialization as build_split.build(), without its fixed output,
        # temp directory or map-evidence writes in the historical builds tree.
        require(latch.stage(tree) == source_hashes(latch.read_build(split.BASE)), 'Wrong latch source set')
        require(overlay.stage(tree) == baseline_sources, 'Wrong split source set')
        link(compiler, tree, old, work)
        a, fa, objects = compare.checked_files(FROZEN)
        b, fb, old_objects = compare.checked_files(old)
        require(objects == old_objects, 'Control object inventory changed')
        # The WDK builder globs header files; ext4 and tmpfs need not enumerate
        # them in the same order. checked_files already rejected duplicate keys.
        require(json.loads(fa) == json.loads(fb), 'Rebuilt control manifest differs from frozen link')
        for name in (split.PROGRAM, split.LAYOUT, split.INF, compare.PROBE):
            compare.identical(a[name], b[name], 'Rebuilt control ' + name)
        # Distinguish reordered unwind rows from incorrect unwind addresses.
        original_map = canonical_map(compare, a[split.MAP], a[split.PROGRAM])
        rebuilt_map = canonical_map(compare, b[split.MAP], b[split.PROGRAM])
        compare.identical(original_map, rebuilt_map, 'Checked control map')
        imports = split.imports(old)
        require(imports == split.imports(FROZEN) and sum(map(len, imports.values())) == 45, 'Wrong control imports')
        pe_flags = protection(old / split.PROGRAM)
        split.probe(old)
        tree_sources, changes = apply_close(tree, patch)
        link(compiler, tree, new, work)
        c, _, new_objects = compare.checked_files(new)
        candidate = latch.read_build(new)
        actual_sources = source_hashes(candidate)
        require(objects == new_objects and actual_sources.keys() == baseline_sources.keys() and
                all(tree_sources[k] == v for k, v in actual_sources.items()), 'Candidate compiled different sources')
        for key in ('board_commit', 'target', 'endpoint_only', 'compiler', 'kit', 'extra_kit_sha256'):
            require(candidate[key] == frozen[key], 'Toolchain or target changed: ' + key)
        for name in baseline_sources:
            require(frozen['sources'][name].get('board_symbols') == candidate['sources'][name].get('board_symbols'),
                    'Board ABI references changed: ' + name)
        for name in (split.INF, split.LAYOUT, compare.PROBE):
            compare.identical(b[name], c[name], 'Candidate ' + name)
        # Stronger than source equality: compare every compiled filter/descriptor
        # object byte except the narrow COFF metadata allowed by compare_build.
        compare.compare_object(b[compare.FILTER], c[compare.FILTER], 'filters.obj')
        split.probe(new)
        require(split.imports(new) == imports and protection(new / split.PROGRAM) == pe_flags,
                'Changed imports or PE protections')
        require(b[split.PROGRAM] != c[split.PROGRAM], 'Patch did not change the linked driver')
        candidate_map = canonical_map(compare, c[split.MAP], c[split.PROGRAM])
        identity = dict(schema='mocha-close-build-v1', frozen=dict(FROZEN_FILES),
                        candidate={name: digest(c[name]) for name in FROZEN_FILES},
                        candidate_canonical_map_sha256=digest(candidate_map),
                        frozen_sources=baseline_sources, candidate_sources=actual_sources, changed_sources=changes,
                        patch_sha256=digest(patch), recipe_sha256=dict(RECIPE),
                        builder_sha256=digest(Path(__file__).read_bytes()), imports=imports, protections=pe_flags,
                        compiler=candidate['compiler'], kit=candidate['kit'], extra_kit_sha256=compiler.EXTRA,
                        target=candidate['target'])
        shutil.copytree(new, out)  # mkdir(exist_ok=False): never replace even an empty directory.
        return identity


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path, help='NEW private output folder outside checkout')
    print(json.dumps(build(parser.parse_args().out), indent=2, sort_keys=True))
