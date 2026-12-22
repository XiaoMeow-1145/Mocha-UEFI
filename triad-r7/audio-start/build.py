#!/usr/bin/python3 -B
"""Build one isolated, unsigned ARMNT link: buffer-latch and boot-start source plus diagnostics, one I2C1 controller reset when it arrives busy, I2C messages that no longer wait for status bit 8, amplifier enable that waits for the cold-started flag with the output stage on, no fixed amplifier attenuation, and a stream that begins at the start of the buffer when RUN returns."""
import argparse
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILDS = ROOT / 'build/windows-triad-r7'
BASE = BUILDS / 'audio-host-proposal-1/candidate'
DEST = BUILDS / 'audio-start-3'
LEVEL_SYS = 'dc9307cf1956f3446bf9523139f0537883d715eaebf3fcce01b32c33dd5c5507'
COLD_SYS = '9de8dfd8397a9b8650f688def4802a39bda6c19e3208006136317475448ae78d'
XFER_SYS = 'cb960ad6af6ced510462f43bd7de8819fbab6bd1cdc1154244b61ff78c41ee00'
RESET_SYS = 'ab70df69a3d4a2fc7630d5f32fa599c915a2d75f69410ce00cc7dd8ef55909cf'
DIAG2_SYS = '53bdfdfb8f15842592dd7165a30a24b5c8d3a3ad858f09f0f1aaba680c70edc3'
DIAG1_SYS = '4938667864e588c498c9e72f5e2f263c26b3fc7102a14feac39396bb196531f8'
BOOT_SYS = 'cd4e6c5c9933d82e3c7f4fb856c1a55c3e8c84263eb51c64200346696c28410a'
LATCH = HERE.parent / 'audio-buffer-latch'
LATCH_SYS = '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35'
PATCHES = [(LATCH / 'cleanup.patch', '9d2da673c76ac67d854e21b013413d44c71e809f2491f5a8618017b4b59bd362'),
           (HERE.parent / 'audio-boot-start/boot-start.patch', '89aaca9aefd82b129e48b9d0998723d7c0ca4f650cac1c326594267ed9e72da8'),
           (HERE.parent / 'audio-diag-1/diag.patch', '8c68144db9f65f995997113b8656e586d01d7c8586a9604d5a5635252598c84d'),
           (HERE.parent / 'audio-diag-2/diag2.patch', '4ba0d77929c96a80e5909e1b6a74f1f5a550fa60c24c24f28dc0b4cca73c79db'),
           (HERE.parent / 'audio-bus-reset/bus-reset.patch', 'da8b56ac353b1a57533484034d2cbe4f0ea2567ab928fe238a5e89e0fd65ce73'),
           (HERE.parent / 'audio-xfer/xfer.patch', '42e3fea1529fde04841f35382c97f60ae12e1ac3fab714ce411ab6d0f3aae851'),
           (HERE.parent / 'audio-amp-cold/amp-cold.patch', '28c121ed42a42ca6e8318139252faad70870e2fd8441902f5fec3eebe8c3010d'),
           (HERE.parent / 'audio-level/level.patch', 'eaa9bdf27f6e1d827817d897e418d376ae7781952906ecdc730cb4538e3d4bce'),
           (HERE / 'start.patch', '21092e911bff698962a88b7ab19daee8a9fbfd96274f87340005caa54aae8933')]
BASE_SYS = 'e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4'
BASE_MAP = 'cc36bc26e4c807fa5bb96ed50cc9374a766f0089ba1af99ee59d7489692b7260'
LAYOUT = '0f63ea7d2b1f7f6275c5625a49a649d89081e7134881efa913d1b2574d6ba1f8'
CHANGES = ['audio-speaker/board.c', 'audio-speaker/codec.c', 'audio-speaker/mocha_speaker.h', 'audio-speaker/tegra.c',
           'audio-windows/adapter.cpp']


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def need(ok, message):
    if not ok:
        raise ValueError(message)


def module(name, path, pin):
    need(digest(path) == pin, 'Unexpected helper: ' + str(path))
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_build(path):
    report = json.loads((path / 'build.json').read_bytes())
    need(report['target'] == 'ARMNT 15035' and report['endpoint_only'] is False, 'Not a full ARMNT link')
    need(digest(path/'unsigned/MochaAud.sys') == report['sys_sha256'] and
         digest(path/'MochaAud.map') == report['map_sha256'], 'Link/map do not match ' + str(path))
    return report


def stage(tree):
    old = read_build(BASE)
    need((old['sys_sha256'], old['map_sha256'], digest(BASE/'arm-layout.json')) == (BASE_SYS, BASE_MAP, LAYOUT),
         'Wrong guarded PCM baseline')
    pair = module('latch_pair', HERE.parent/'audio-host-proposal/make_pair.py',
                  '4b705db2b1b962d0967f0e44c17695e0ed177f42976413c4536f2125496cbad8')
    pair.stage(tree)
    pair.change(tree)
    for path, desc in old['sources'].items():
        need(digest(tree/path) == desc['sha256'], 'Baseline source differs: ' + path)
    for patch, pin in PATCHES:
        need(digest(patch) == pin, 'Unexpected patch: ' + str(patch))
        subprocess.run(['git', 'apply', '--whitespace=error', patch], cwd=tree, check=True)
    expected = {path: digest(tree/path) for path in old['sources']}
    need(sorted(k for k, sha in expected.items() if sha != old['sources'][k]['sha256']) == CHANGES,
         'Unexpected patch delta')
    return expected


def build(out):
    path = out.resolve()
    need(not out.is_symlink() and path.parent == BUILDS.resolve() and path.name.startswith('audio-start-')
         and not path.exists(), 'Use a NEW audio-start-* directory directly under build/windows-triad-r7')
    compiler = module('latch_wdk', ROOT/'audio-windows/build.py',
                      'dc7a7aadb060ce9344ea236f5521707b220ac4d01d92c7e346f6f145d5e16453')
    with tempfile.TemporaryDirectory(prefix='.start-', dir=BUILDS) as tmp:
        work = Path(tmp)
        tree, link, scratch = work/'src', work/'link', work/'compiler'
        expected = stage(tree)
        link.mkdir()
        scratch.mkdir()
        compiler.ROOT, compiler.HERE, compiler.OUT = tree, tree/'audio-windows', link
        compiler.build(scratch, False)
        report = read_build(link)
        need(expected == {k: v['sha256'] for k, v in report['sources'].items()}, 'Compiled different sources')
        need(report['sys_sha256'] not in (BASE_SYS, LATCH_SYS, BOOT_SYS, DIAG1_SYS, DIAG2_SYS, RESET_SYS, XFER_SYS, COLD_SYS, LEVEL_SYS) and digest(link/'arm-layout.json') == LAYOUT and
             (link/'unsigned/MochaAud.inf').read_bytes() == (BASE/'unsigned/MochaAud.inf').read_bytes(),
             'Candidate image, ABI or INF check failed')
        need(not path.exists(), 'Output appeared during build')
        link.rename(path)
    print('Private ARMNT link:', report['sys_sha256'])


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--out', type=Path, default=DEST)
    build(cli.parse_args().out)
