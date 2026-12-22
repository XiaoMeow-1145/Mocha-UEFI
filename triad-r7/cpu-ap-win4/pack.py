#!/usr/bin/python3 -B
"""Pack the four-CPU Windows candidate (PLAN-HALEXT.md, stage B) on this host. Never touches a device.

Run only after the owner has authorised packing in chat ("授权打包"; given 2026-12-21).

The image is firmware-prefix.bin + the 256 MiB Tegra-timer media file (../timer-halext-board's disk,
40946db4..., the one that booted with one CPU on 2026-12-21 00:15) + firmware-suffix.bin: the parts
build.py verified. Before packing, build.py's build() runs again without the mutations and must equal
receipt.json without them, and the published parts must equal the fresh ones. After packing every byte is
read back and compared with the three parts; the Android header, the RAM disk position and the device tree
are checked; the call record sits at its address with its initial value and the trampoline constant at its
address; the image hash is not a held image (../EXPERIMENT-HOLDS.md) nor an earlier image.
On the board this image is an active AP-start experiment that also starts Windows (../EXPERIMENT-HOLDS.md).
--publish creates build/windows-triad-r7/ram-ap-win4-halext-1 once; --verify repeats everything in scratch
and compares with the published image and its verification.json.
"""
import argparse
import contextlib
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
OUT = ROOT / 'build/windows-triad-r7/ram-ap-win4-halext-1'
NAME = 'mocha-triad-ap-win4-halext-1.img'
PINNED = {
    HERE / 'build.py': '24e3a5f8d7e16bda6d787422a59a566176c64bcfe08711774edfa93516dacfea',
    HERE / 'receipt.json': '9061bb03793c335e9d427cad55dc8e718196929c53f26b25e9f2ae8bebbfb4d6',
    TRIAD / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
}
HELD = {'d99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e',
        '443166a374c471af0ff0f60fa7c9b061aa3e3308fe1197839c624fe1ddc365fb'}
EARLIER = {'07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b': 'one-CPU baseline, ran 12-05 and 12-07',
           '718ad9c168f1756993665a41f25f6f14e1b4e21549359e0e13427976a63031cb': 'passive PE1, ran 12-02',
           '360f861beda6441869f400b89277a9d982f4a29557bbe7cfd3eed77a72a2d474': 'gated CPU1 test, ran 12-20 19:06',
           '976cf5e65876b7c05099a902d304f4570aa40220d0d882bff5434c2e5c4c49fb': 'CPU1-3 test, ran 12-20 20:07',
           '000796e6bfc0bef96776adefee6685be79bb72fb72eccbb63521479e92de95a5': 'CNTFRQ witness test, ran 12-20 22:24',
           'a0b5958580b4d3e3a1a34e3aa09261859625eb7d9304b271fd5d885c4b849ab4': 'one CPU, Tegra timer, ran 12-21 00:15'}


def need(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


for _path, _digest in PINNED.items():
    need(_path.is_file() and sha(_path) == _digest, f'pinned file changed: {_path}')

spec = importlib.util.spec_from_file_location('mocha_ap_win4_build_for_pack', HERE / 'build.py')
wb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wb)
qr, ib, mp, fw = wb.qr, wb.ib, wb.mp, wb.fw


def pack(work):
    scratch = work / 'link'
    scratch.mkdir()
    with contextlib.redirect_stdout(sys.stderr):
        result, files = wb.build(scratch, mutate=False)
    receipt = json.loads((HERE / 'receipt.json').read_bytes())
    need(json.loads(json.dumps(result)) == {k: v for k, v in receipt.items() if k != 'mutations'},
         'fresh build differs from receipt.json')
    need({p.name: p.read_bytes() for p in wb.OUT.iterdir()} == files, 'published parts differ from the fresh build')
    prefix, suffix = files['firmware-prefix.bin'], files['firmware-suffix.bin']
    need(hashlib.sha256(prefix).hexdigest() == receipt['exterior']['prefix']['sha256'] and
         hashlib.sha256(suffix).hexdigest() == receipt['exterior']['suffix']['sha256'], 'parts are not the receipt\'s')
    gpt = ROOT / receipt['media']['gpt']
    need(sha(gpt) == wb.MEDIA_GPT and gpt.stat().st_size == 256 << 20, 'media file changed')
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
    need(image.stat().st_size == size and digest == whole.hexdigest() and disk.hexdigest() == wb.MEDIA_GPT,
         'image size or hash')
    sym = {k: int(v, 16) for k, v in receipt['symbols'].items()}
    dt = (mp.BASE / 'board-touch.dtb').read_bytes()
    payload, = struct.unpack_from('<I', prefix, 8)
    loc = sym['_end'] - sym['diagnostic_media_end']
    need(prefix[:8] == b'ANDROID!' and payload == sym['_end'] - sym['_start'] + len(dt) and
         len(prefix) == fw.PAGE + sym['diagnostic_media'] - sym['_start'] and
         suffix[loc:loc + len(dt)] == dt and not any(suffix[loc + len(dt):]),
         'Android header, RAM disk position or device tree')
    need(size <= fw.FASTBOOT_MAX_DOWNLOAD, 'larger than the board download limit')

    def at(name, n):
        off = fw.PAGE + sym[name] - sym['_start']
        need(fw.PAGE <= off and off + n <= len(prefix), 'symbol outside the prefix: ' + name)
        return prefix[off:off + n]
    need(at(qr.RECORD, ib.SIZE) == (bytes(4) + b'\xff' * 28) * 2, 'call record not at its initial value')
    need(at(ib.TRAMP_SYMBOL, 4 * len(qr.TRAMP)) == struct.pack('<%dI' % len(qr.TRAMP), *qr.TRAMP),
         'trampoline constant differs')
    need(at('csrt_body', len(wb.csrt_body())) == wb.csrt_body(), 'CSRT bytes not in the packed image')
    nm = {line.split()[2]: int(line.split()[0], 16) for line in files['firmware.nm'].decode().splitlines()
          if len(line.split()) == 3}
    for name in ('__wrap_blk_dwrite', '__wrap_blk_derase'):
        off = fw.PAGE + nm[name] - sym['_start']
        need(prefix[off:off + 8] == bytes.fromhex('0000a0e31eff2fe1'), 'physical block guard differs in the image')
    need(prefix.count(b'Starting signed Windows diagnostics from') == 1 and
         b'Windows will not start' not in prefix + suffix, 'launcher text')
    holds = set(re.findall(r'\b[0-9a-f]{64}\b', (TRIAD / 'EXPERIMENT-HOLDS.md').read_text()))
    need(HELD <= holds and digest not in holds | HELD | set(EARLIER), 'held image or an earlier image')
    proof = dict(format='mocha-ap-win4-halext-1', image=NAME, bytes=size, sha256=digest,
                 scope='Host packing and full readback only. Not a board result.',
                 parts=dict(prefix=receipt['exterior']['prefix'], media_sha256=wb.MEDIA_GPT,
                            suffix=receipt['exterior']['suffix'], disk_offset=len(prefix)),
                 link_receipt_sha256=PINNED[HERE / 'receipt.json'], raw_sha256=receipt['link']['raw_sha256'],
                 baseline=receipt['baseline']['note'], baseline_raw_sha256=receipt['baseline']['field_raw_sha256'],
                 acpi_root=receipt['acpi']['root'], gtdt_published=False,
                 madt_local_interrupt_controller_address='0x50042000',
                 call=receipt['call'], record=dict(symbol=qr.RECORD, address=hex(sym[qr.RECORD])),
                 trampoline=dict(symbol=ib.TRAMP_SYMBOL, address=hex(sym[ib.TRAMP_SYMBOL])),
                 active_ap_start_experiment=True, cores_powered_at_most=['CPU1', 'CPU2', 'CPU3'],
                 power_only_if_iram_intact_and_r0_zero=True,
                 pmc_writes_at_most=['PWRGATE_TOGGLE 0x109', 'PWRGATE_TOGGLE 0x10a', 'PWRGATE_TOGGLE 0x10b'],
                 published_cpus='CPU0 and each witnessed core of CPU1-3 (at most 4)', windows_started=True,
                 physical_block_write_erase_return_zero=True, signed_boot_manager_replaced=False,
                 not_a_held_image=True, not_an_earlier_image=True, earlier_images=EARLIER,
                 held_images_checked=sorted(holds), hardware_executed=False)
    return image, proof, files['firmware.nm']


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--publish', action='store_true')
    mode.add_argument('--verify', action='store_true')
    a = ap.parse_args()
    need(a.verify == OUT.exists(), 'use --publish once, then --verify')
    with tempfile.TemporaryDirectory(prefix='mocha-ap-win4-pack-', dir='/var/tmp') as tmp:
        image, proof, nm = pack(Path(tmp))
        if a.publish:
            stage = OUT.parent / ('.stage-' + OUT.name)
            need(not os.path.lexists(stage), 'stale stage directory')
            stage.mkdir()
            shutil.copyfile(image, stage / NAME)
            need(sha(stage / NAME) == proof['sha256'], 'published image differs')
            (stage / 'firmware.nm').write_bytes(nm)
            (stage / 'verification.json').write_text(json.dumps(proof, indent=2) + '\n')
            stage.rename(OUT)
        else:
            need(sha(OUT / NAME) == proof['sha256'] and (OUT / 'firmware.nm').read_bytes() == nm and
                 json.loads((OUT / 'verification.json').read_bytes()) == proof, 'published image differs')
    print('OK:', 'published' if a.publish else 'verified', NAME, proof['bytes'], 'bytes', proof['sha256'])


if __name__ == '__main__':
    main()
