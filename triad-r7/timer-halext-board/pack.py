#!/usr/bin/python3 -B
"""Pack the one-CPU "Tegra timer extension" RAM PE image on this host. Never touches a device.

Run only after the owner has authorised packing in chat ("授权打包").

The image is: firmware-prefix.bin + the 256 MiB media file + firmware-suffix.bin, exactly the three
files build.py verified (receipt.json, pinned below after --write). Before packing, build.py's build()
runs again and must equal receipt.json. After packing, every byte is read back and compared with the
three parts; the Android header is checked; the image hash must not be a held image
(../EXPERIMENT-HOLDS.md) nor any earlier image listed here.
--publish creates build/windows-triad-r7/ram-timer-halext-1 once; --verify repeats everything in scratch
and compares with the published image and its verification.json.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
OUT = ROOT / 'build/windows-triad-r7/ram-timer-halext-1'
NAME = 'mocha-triad-timer-halext-1.img'
PINNED = {
    HERE / 'build.py': 'c7e4b93f893e193063c5732bf0a96386a3b7a048132ffc084e034cd0b1db3204',
    HERE / 'replay.py': '47ceaacfa816c8d017b84a42e28dc689de6b7c3def39fc341a5ce6b9b87fa6d7',
    HERE / 'receipt.json': 'a4a0fbcfd944097cd2407a6f93de292292ef2948f553c4d0f54267bc7dfa902a',
    TRIAD / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
}
HELD = {'d99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e',
        '443166a374c471af0ff0f60fa7c9b061aa3e3308fe1197839c624fe1ddc365fb'}
EARLIER = {'07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b',   # the baseline, ran 12-05 and 12-07
           '718ad9c168f1756993665a41f25f6f14e1b4e21549359e0e13427976a63031cb',   # passive PE1, ran 12-02
           '000796e6bfc0bef96776adefee6685be79bb72fb72eccbb63521479e92de95a5',   # CNTFRQ witness test, ran 12-20 22:24
           '976cf5e65876b7c05099a902d304f4570aa40220d0d882bff5434c2e5c4c49fb',   # CPU1-3 test, ran 12-20 20:07
           '360f861beda6441869f400b89277a9d982f4a29557bbe7cfd3eed77a72a2d474'}   # gated CPU1 test, ran 12-20 19:06


def need(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


for _path, _digest in PINNED.items():
    need(_path.is_file() and sha(_path) == _digest, f'pinned file changed: {_path}')

spec = importlib.util.spec_from_file_location('mocha_timer_halext_build_for_pack', HERE / 'build.py')
tb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tb)


def pack(work):
    result, out = tb.build(work)
    receipt = json.loads((HERE / 'receipt.json').read_bytes())
    need(result == receipt, 'fresh build differs from receipt.json')
    need({p.name: sha(p) for p in sorted(tb.OUT.iterdir())} == receipt['outputs'], 'published parts differ')
    prefix = (out / 'firmware-prefix.bin').read_bytes()
    suffix = (out / 'firmware-suffix.bin').read_bytes()
    gpt = tb.MEDIA / tb.GPT_NAME
    need(sha(gpt) == receipt['media']['gpt_sha256'] and gpt.stat().st_size == 256 << 20, 'media file changed')
    image = work / NAME
    whole = hashlib.sha256()
    with image.open('xb') as dest, gpt.open('rb') as src:
        dest.write(prefix)
        whole.update(prefix)
        while part := src.read(4 << 20):
            dest.write(part)
            whole.update(part)
        dest.write(suffix)
        whole.update(suffix)
    size = len(prefix) + (256 << 20) + len(suffix)
    disk = hashlib.sha256()
    with image.open('rb') as f, gpt.open('rb') as src:
        need(f.read(len(prefix)) == prefix, 'prefix readback')
        for _ in range(64):
            part = f.read(4 << 20)
            need(part == src.read(4 << 20) and len(part) == 4 << 20, 'media readback')
            disk.update(part)
        need(f.read() == suffix, 'suffix readback')
    digest = sha(image)
    need(image.stat().st_size == size and digest == whole.hexdigest() and
         disk.hexdigest() == receipt['media']['gpt_sha256'], 'image size or hash')
    sym = {k: int(v, 16) for k, v in receipt['firmware']['symbols'].items()}
    dt = (tb.mp.BASE / 'board-touch.dtb').read_bytes()
    payload, = struct.unpack_from('<I', prefix, 8)
    loc = sym['_end'] - sym['diagnostic_media_end']
    need(prefix[:8] == b'ANDROID!' and payload == sym['_end'] - sym['_start'] + len(dt) and
         len(prefix) == tb.fw.PAGE + sym['diagnostic_media'] - sym['_start'] and
         suffix[loc:loc + len(dt)] == dt and not any(suffix[loc + len(dt):]),
         'Android header, RAM disk position or device tree')
    need(size <= tb.fw.FASTBOOT_MAX_DOWNLOAD, 'larger than the board download limit')
    holds = set(re.findall(r'\b[0-9a-f]{64}\b', (TRIAD / 'EXPERIMENT-HOLDS.md').read_text()))
    need(HELD <= holds and digest not in holds | HELD | EARLIER, 'held image or an earlier image')
    proof = dict(format='mocha-timer-halext-1', image=NAME, bytes=size, sha256=digest,
                 scope='Host packing and full readback only. Not a board result.',
                 parts=dict(prefix=receipt['firmware']['prefix'], media_sha256=receipt['media']['gpt_sha256'],
                            suffix=receipt['firmware']['suffix'], disk_offset=len(prefix)),
                 link_receipt_sha256=PINNED[HERE / 'receipt.json'],
                 baseline_image_sha256=receipt['firmware']['baseline']['image_sha256'],
                 published_cpus=1, ap_launch_linked=False, gtdt_published=False,
                 acpi_root=receipt['firmware']['acpi_replay']['root'],
                 physical_block_write_erase_return_zero=True, windows_started=True,
                 hal_extension=receipt['media']['extension'], registry=receipt['media']['registry']['added_key'],
                 not_a_held_image=True, not_an_earlier_image=True, earlier_images=sorted(EARLIER),
                 hardware_executed=False)
    return image, proof


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--publish', action='store_true')
    mode.add_argument('--verify', action='store_true')
    a = ap.parse_args()
    need(a.verify == OUT.exists(), 'use --publish once, then --verify')
    with tempfile.TemporaryDirectory(prefix='mocha-timer-pack-', dir='/var/tmp') as tmp:
        image, proof = pack(Path(tmp))
        if a.publish:
            stage = OUT.parent / ('.stage-' + OUT.name)
            need(not os.path.lexists(stage), 'stale stage directory')
            stage.mkdir()
            shutil.copyfile(image, stage / NAME)
            need(sha(stage / NAME) == proof['sha256'], 'published image differs')
            shutil.copyfile(tb.OUT / 'firmware.nm', stage / 'firmware.nm')
            (stage / 'verification.json').write_text(json.dumps(proof, indent=2) + '\n')
            stage.rename(OUT)
        else:
            need(sha(OUT / NAME) == proof['sha256'] and
                 json.loads((OUT / 'verification.json').read_bytes()) == proof, 'published image differs')
    print('OK:', 'published' if a.publish else 'verified', NAME, proof['bytes'], 'bytes', proof['sha256'])


if __name__ == '__main__':
    main()
