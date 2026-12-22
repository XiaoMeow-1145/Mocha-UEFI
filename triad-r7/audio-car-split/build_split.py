#!/usr/bin/python3 -B
"""Build or reproduce a private split-CAR audio link; never modify boot media."""
import argparse
import hashlib
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

import pefile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILDS = ROOT / 'build/windows-triad-r7'
BASE = BUILDS / 'audio-buffer-latch-1'
DEST = BUILDS / 'audio-car-split-1'
PROGRAM = 'unsigned/MochaAud.sys'
INF = 'unsigned/MochaAud.inf'
MAP = 'MochaAud.map'
LAYOUT = 'arm-layout.json'
BASE_SYS = '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35'
BASE_MAP = '5103ce7b3b469a5eeafdfc35513fe3265b5c5a3a4e5a64cf6f8e23ba5adc29f6'
BASE_LAYOUT = '0f63ea7d2b1f7f6275c5625a49a649d89081e7134881efa913d1b2574d6ba1f8'
LATCH = '40a76ec61436b2b012f0b714d7bf39f3f2fd1eca0095bffdaa11b49874176868'
COMPILER = 'dc7a7aadb060ce9344ea236f5521707b220ac4d01d92c7e346f6f145d5e16453'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load(name, p, pin=None):
    if pin:
        need(sha(p) == pin, 'Changed build input: ' + str(p))
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_protections(pe, required_flags, name):
    need(pe.OPTIONAL_HEADER.DllCharacteristics & required_flags == required_flags and
         all(s.Characteristics & 0xA0000000 != 0xA0000000 for s in pe.sections),
         'Missing PE protections or writable executable section: ' + str(name))


def probe(folder):
    with pefile.PE(str(folder / 'FILTERS.EXE')) as pe:
        cert = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        need(pe.FILE_HEADER.Machine == 0x1c4 and pe.OPTIONAL_HEADER.Magic == 0x10b and
             pe.OPTIONAL_HEADER.Subsystem == 3 and (cert.VirtualAddress, cert.Size) == (0, 0),
             'Not an unsigned ARMNT console filter probe')
        check_protections(pe, 0x0140, 'FILTERS.EXE')  # ASLR and NX


def imports(folder):
    with pefile.PE(str(folder / PROGRAM)) as pe:
        cert = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        need(pe.FILE_HEADER.Machine == 0x1c4 and pe.OPTIONAL_HEADER.Magic == 0x10b and
             pe.OPTIONAL_HEADER.Subsystem == 1 and pe.verify_checksum() and
             (cert.VirtualAddress, cert.Size) == (0, 0) and not pe.OPTIONAL_HEADER.DATA_DIRECTORY[13].Size,
             'Not an unsigned ARMNT native driver with the expected import contract')
        check_protections(pe, 0x41c0, PROGRAM)  # CFG, NX, integrity check and ASLR
        return {d.dll.decode('ascii').lower(): sorted(e.name.decode('ascii') for e in d.imports)
                for d in pe.DIRECTORY_ENTRY_IMPORT}


def build(verify):
    need(not DEST.is_symlink() and (DEST.is_dir() if verify else not DEST.exists()),
         'Use --verify for an existing private link; --build never replaces it')
    need([sha(BASE / n) for n in (PROGRAM, MAP, LAYOUT)] == [BASE_SYS, BASE_MAP, BASE_LAYOUT],
         'Unexpected latch baseline')
    latch = load('split_latch_build', HERE.parent / 'audio-buffer-latch/build.py', LATCH)
    compiler = load('split_wdk_build', ROOT / 'audio-windows/build.py', COMPILER)
    overlay = load('split_stage', HERE / 'overlay/stage.py')
    compare = load('split_compare', HERE / 'compare_build.py')
    manifest = latch.read_build(BASE)
    original = {p: s['sha256'] for p, s in manifest['sources'].items()}
    with tempfile.TemporaryDirectory(prefix='.split-link-', dir=BUILDS) as tmp:
        work = Path(tmp)
        tree, link, scratch = work / 'src', work / 'link', work / 'compiler'
        need(latch.stage(tree) == original, 'Staged baseline source set differs from the verified latch link')
        overlay.stage(tree)
        expected = {p: sha(tree / p) for p in [*original, 'audio-speaker/car.c']}
        need({p for p, h in expected.items() if original.get(p) != h} ==
             {'audio-speaker/car.c', 'audio-speaker/board.c', 'audio-speaker/mocha_speaker.h'},
             'Split driver changes are not confined to the resource adapter')
        link.mkdir()
        scratch.mkdir()
        compiler.ROOT, compiler.HERE, compiler.OUT = tree, tree / 'audio-windows', link
        compiler.build(scratch, False)
        linked = latch.read_build(link)
        need({p:s['sha256'] for p,s in linked['sources'].items()} == expected, 'Different sources compiled')
        need(linked['sys_sha256'] != BASE_SYS and (link / INF).read_bytes() == (BASE / INF).read_bytes(),
             'Expected a distinct driver with the same INF')
        old = json.loads((BASE / LAYOUT).read_bytes())
        new = json.loads((link / LAYOUT).read_bytes())
        need(new == dict(old, sizeof=368, carHigh=360, carHighBytes=364), 'Unexpected ARM ABI change: ' + repr(new))
        bindings = imports(BASE)
        need(imports(link) == bindings and sum(map(len, bindings.values())) == 45, 'Changed target imports')
        need(linked['filter_probe']['source_sha256'] == sha(tree / 'audio-windows/verify_filters.cpp'),
             'Compiled a different filter probe source')
        probe(link)
        proof = {name: sha(link / name) for name in (PROGRAM, MAP, INF, LAYOUT, 'FILTERS.EXE')}
        if verify:
            need(imports(DEST) == bindings, 'Frozen link imports differ')
            probe(DEST)
            proof['comparison'] = compare.compare_links(DEST, link, evidence_root=BUILDS)
        else:
            compare.checked_files(link)
            need(not DEST.exists() and not DEST.is_symlink(), 'Destination appeared during build')
            link.rename(DEST)
    print(('Reproduced' if verify else 'Built') + ' private ARMNT link:', json.dumps(proof, sort_keys=True))
    return proof


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--build', action='store_true')
    group.add_argument('--verify', action='store_true')
    build(parser.parse_args().verify)
