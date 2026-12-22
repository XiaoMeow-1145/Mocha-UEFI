#!/usr/bin/python3
"""Join and read back the triad PE1 regular-file image. No device or guest I/O."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BASE = ROOT / 'build/windows-triad-r7'
BOARD = BASE / 'board'
PE = BASE / 'media/pe1'
OUT = BASE / 'ram-pe1'
IMAGE = 'mocha-triad-r7-pe1.img'
GPT = 'mocha-triad-r7.gpt'
DISK_SIZE = 256 << 20
PAGE = 2048
sys.path.insert(0, str(ROOT / 'windows-desktop/touch-pe'))
from media import copy_wim, digest, extract_disk, publish, regular, require, save, sha, volume
from pack_winpe import pack_span

MEDIA_PINS = {
    GPT: '46a957c57fb3a4c712ee184f548271616b32ccd8a4419d09fdda0878f107cfa0',
    'boot.wim': '51d4b423ac29b2a128248dee001813e587df6607d237d3339d335934d679e561',
    'media.json': '078aa79e45e8fbf9e6b539f9ec27ac38867dc95654f03cbb555ac3f85c8d272e',
    'readback.json': 'a55341d2bee25d395e2d366aa751eb767e9c005855f782ee247a00e924580f7a',
}
R6_DSDT = ROOT / 'build/windows-touch-15035-0.2.1.0-r6/desktop/dsdt-no-wifi.aml'
R6_DSDT_SHA = '1b46b15b22976faec878dc1e363ac159f10befc387f52024ec853663486ecca2'
GPU_SHA = 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc'


def load(p):
    return json.loads(regular(p).read_bytes())


def validate_inputs(board_pin, *, board=BOARD, board_format='mocha-triad-r7-board-v1'):
    require(sha(board / 'verification.json') == board_pin, 'Wrong board verification receipt')
    proof = load(board / 'verification.json')
    layout = load(board / 'layout.json')
    require(proof['format'] == board_format and layout == proof['layout'] and
            layout['format'] == 'mocha-winpe-touch-parts-v1' and layout['disk_bytes'] == DISK_SIZE and
            layout['page_bytes'] == PAGE, 'Wrong triad board/layout')
    require(sha(board / 'firmware.nm') == proof['nm_sha256'], 'Changed linked symbol map')
    for n, h in MEDIA_PINS.items():
        require(sha(PE / n) == h, 'Wrong PE1 input: ' + n)
    return layout


def table_bytes(prefix, *, board=BOARD):
    syms = {}
    for line in regular(board / 'firmware.nm').read_text().splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] in ('_start', 'cpu_aml', 'gpu_ssdt'):
            require(fields[2] not in syms, 'Duplicate symbol: ' + fields[2])
            syms[fields[2]] = int(fields[0], 16)
    require(set(syms) == {'_start', 'cpu_aml', 'gpu_ssdt'}, 'Missing board table symbol')

    def linked(name, size):
        pos = PAGE + syms[name] - syms['_start']
        require(PAGE <= pos <= len(prefix) - size, 'Table outside firmware prefix: ' + name)
        return prefix[pos:pos + size]

    require(sha(R6_DSDT) == R6_DSDT_SHA, 'Changed R6 board table reference')
    r6 = regular(R6_DSDT).read_bytes()
    require(r6[:4] == b'DSDT' and struct.unpack_from('<I', r6, 4)[0] == len(r6) and
            sum(r6) % 256 == 0, 'Invalid R6 reference DSDT')
    combo = linked('cpu_aml', len(r6) - 36)
    require(combo[:-227].count(b'XCID') == 1 and
            combo[:-227].replace(b'XCID', b'_CID') + combo[-227:] == r6[36:],
            'The wrapped board does not contain exactly the approved base and speaker AML')
    gpu = linked('gpu_ssdt', 133)
    require(gpu[:4] == b'SSDT' and sum(gpu) % 256 == 0 and digest(gpu) == GPU_SHA,
            'GK20A table in wrapped board differs')
    return dict(speaker_aml_bytes=227, speaker_aml_sha256=digest(combo[-227:]),
                base_and_speaker_aml_sha256=digest(combo), gpu_table_bytes=133, gpu_table_sha256=digest(gpu),
                linked_va={k: hex(v) for k, v in syms.items()})


def verify_image(image, layout, board_pin, scratch, *, board=BOARD, image_name=IMAGE,
                 image_format='mocha-triad-r7-ram-pe1-v1', exterior_review=None):
    image = regular(image)
    off, size = layout['disk_offset'], layout['image_bytes']
    require(image.stat().st_size == size and layout['suffix_offset'] == off + DISK_SIZE,
            'Incorrect disk extent or file length')
    with image.open('rb') as f:
        prefix = f.read(off)
        f.seek(off + DISK_SIZE)
        suffix = f.read()
    kernel_bytes, _, ramdisk, _, second, _, _, page, version = struct.unpack_from('<9I', prefix, 8)
    require(prefix[:8] == b'ANDROID!' and (ramdisk, second, page, version) == (0, 0, PAGE, 0) and
            size == PAGE + (kernel_bytes + PAGE - 1) // PAGE * PAGE, 'Invalid Android v0 image')
    require(digest(prefix) == layout['prefix_sha256'] == sha(board / 'firmware-prefix.bin') and
            digest(suffix) == layout['suffix_sha256'] == sha(board / 'firmware-suffix.bin') and
            len(suffix) == layout['suffix_bytes'], 'Firmware exterior changed or belongs to another build')
    tables = table_bytes(prefix, board=board)
    if exterior_review is not None:
        tables['passive_review'] = exterior_review(board, prefix)
    with tempfile.TemporaryDirectory(dir=scratch, prefix='mocha-final-readback-') as tmp:
        inside = Path(tmp)
        require(extract_disk(image, off, inside / GPT) == MEDIA_PINS[GPT], 'GPT from image differs from PE1')
        copy_wim(volume(inside / GPT), inside / 'boot.wim')
        require(sha(inside / 'boot.wim') == MEDIA_PINS['boot.wim'], 'WIM from image differs from PE1')
        # Supply only the signed-off expectations. The verifier reads both large inputs from the image.
        for name in ('media.json', 'readback.json'):
            shutil.copyfile(PE / name, inside / name)
        subprocess.run([sys.executable, '-B', str(HERE / 'media/verify.py'), str(inside),
                        '--scratch', str(scratch)], check=True)
    return dict(format=image_format, image=image_name, bytes=size, sha256=sha(image),
                board_receipt_sha256=board_pin, firmware_layout=layout, wrapped_tables=tables,
                recovered_pe=MEDIA_PINS, full_gpt_wim_reverification=True,
                hardware_executed=False, cpu_scheduled=None, gpu_acceleration=None, speaker_playback=None)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--board-proof-sha256', required=True, help='Independent reviewed board receipt pin')
    p.add_argument('--verify', action='store_true', help='Verify the published image without replacing anything')
    p.add_argument('--scratch', type=Path, default=Path('/var/tmp'))
    a = p.parse_args()
    scratch = a.scratch.resolve(strict=True)
    require(scratch.is_dir() and shutil.disk_usage(scratch).free >= 2 << 30, 'Need 2 GiB of scratch')
    layout = validate_inputs(a.board_proof_sha256)
    if a.verify:
        result = verify_image(OUT / IMAGE, layout, a.board_proof_sha256, scratch)
        require(result == load(OUT / 'verification.json'), 'Final image receipt not reproduced')
    else:
        with publish(OUT) as stage:
            packed = pack_span(BOARD, PE / GPT, 0, stage / IMAGE, MEDIA_PINS[GPT])
            result = verify_image(stage / IMAGE, layout, a.board_proof_sha256, scratch)
            require(result['sha256'] == packed['image_sha256'], 'Post-pack digest differs')
            save(stage / 'verification.json', result)
    print(f"{result['image']}  {result['bytes']} bytes  SHA256 {result['sha256']}")


if __name__ == '__main__':
    main()
