"""Regular-file reads, identity pins and baseline extraction for the Mocha touch PE."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import uuid
from xml.etree import ElementTree

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE.parent), str(HERE.parent / 'touch-board')]
from deploy_bcd import BOOTMGR, value
from deploy_media import hivex_module, run
from pack_winpe import DISK_SIZE, check_disk, copy_span, regular, require

SOURCE = Path('/var/tmp/mocha-7813-miniport-etw-v10-1000/desktop-7813-miniport-etw-v10.img')
SOURCE_SHA = '3da86dfc5f1d0dabbafd5a417908d596a6fa8a6f6ef19a7c2f10986ffe1517bc'
SOURCE_OFFSET = 948224
DISK_SHA = '9b6af0535788462c0937a1d506173f345dfafc3af450fc3b797183b46bf79771'
WIM_SHA = '0e6b26949e5f4fded84292f5f944a2109d45dccd32d8830e58b1d09043fd5c29'
BCD_SHA = '31f406b4739fe6ea01647919471255961d8c7b6a3d99835c61fba388cea52bd2'
BOOT_FILES = ('efi/boot/bootarm.efi', 'efi/microsoft/boot/bcd', 'boot/boot.sdi', 'bootmgr.efi')
OUT = ROOT / 'build/windows-touch-15035'
GUI = OUT / 'TouchCheck.exe'
GUI_SHA = '984dcf358d1f52cc17710af49a094c3107f48490c85071315c57b089d5cf81af'


def sha(path):
    with regular(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def save(path, result):
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


@contextmanager
def publish(directory):
    directory = directory.absolute()
    require(not os.path.lexists(directory), f'Choose a new output directory: {directory}')
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory.parent, prefix='.touch-pe-') as scratch:
        work = Path(scratch) / 'result'
        work.mkdir()
        yield work
        work.rename(directory)


def extract_disk(image, offset, disk):
    with regular(image).open('rb') as src, disk.open('xb') as dst:
        return copy_span(src, dst, offset, DISK_SIZE)


def fat_volume(image, disk_offset):
    """Locate the ESP within an already verified GPT or Android RAM image."""
    require(0 <= disk_offset <= regular(image).stat().st_size - DISK_SIZE, 'RAM GPT exceeds image')
    with image.open('rb') as f:
        f.seek(disk_offset + 512 + 72)
        entry_lba = struct.unpack('<Q', f.read(8))[0]
        require(2 <= entry_lba < DISK_SIZE // 512, 'Invalid GPT entry array location')
        f.seek(disk_offset + entry_lba * 512 + 32)
        start = struct.unpack('<Q', f.read(8))[0]
        require(entry_lba < start < DISK_SIZE // 512, 'Invalid GPT partition location')
    return str(image) + '@@' + str(disk_offset + start * 512)


def volume(disk):
    check_disk(disk)  # Protective MBR, both GPT headers and arrays, FAT32 BPB.
    return fat_volume(disk, 0)


def fat_read(vol, name):
    return run('mcopy', '-i', vol, '::/' + name, '-').stdout


def copy_wim(vol, path):
    require(not os.path.lexists(path), 'WIM readback destination exists')
    run('mcopy', '-i', vol, '::/sources/boot.wim', path)


def wim_file(wim, name):
    return run('wimlib-imagex', 'extract', wim, '1', '/' + name.strip('/'), '--to-stdout').stdout


def wim_index(wim):
    with regular(wim).open('rb') as f:
        header = f.read(128)
    require(header.startswith(b'MSWIM\0\0\0') and struct.unpack_from('<I', header, 120)[0] == 1, 'Wrong WIM boot index')
    xml = ElementTree.fromstring(run('wimlib-imagex', 'info', wim, '--xml').stdout)
    images = xml.findall('IMAGE')
    require(len(images) == 1 and images[0].get('INDEX') == '1', 'Expected one Setup PE image')
    windows = images[0].find('WINDOWS')
    build, arch = windows.findtext('VERSION/BUILD'), windows.findtext('ARCH')
    require((build, arch) == ('15035', '5'), 'Expected ARM Windows build 15035')
    return dict(index=1, architecture='ARM', build=build, name=images[0].findtext('NAME'))


def boot_chain(vol):
    files = {name: fat_read(vol, name) for name in BOOT_FILES}
    bcd = files['efi/microsoft/boot/bcd']
    require(digest(bcd) == BCD_SHA, 'The base private PE BCD differs')
    with tempfile.NamedTemporaryFile() as f:
        f.write(bcd)
        f.flush()
        hive = hivex_module().Hivex(f.name)
        loader = value(hive, BOOTMGR, '23000003')
        path = value(hive, loader, '12000002')
        require(value(hive, loader, '26000022') == b'\1', 'Active BCD loader is not WinPE')
        test = any(value(hive, loader, key) == b'\1' for key in ('16000049', '26000027'))
        require(test and path.lower().endswith('winload.efi'), 'Wrong test-signing policy or loader')
        device = value(hive, loader, '11000001')
        require(device == value(hive, loader, '21000001') and
                r'\sources\boot.wim'.encode('utf-16le') in device.lower(), 'BCD RAM WIM device missing')
        options = '{' + str(uuid.UUID(bytes_le=device[:16])) + '}'
        require(value(hive, options, '32000004').lower() == r'\boot\boot.sdi', 'Wrong BCD RAM SDI')
    return dict(files={k:digest(v) for k,v in files.items()}, default_loader=loader, winload=path,
                wim=r'\sources\boot.wim', sdi=r'\boot\boot.sdi', winpe=True, testsigning=True)


def prepare(source, output):
    require(sha(source) == SOURCE_SHA, 'Unexpected .10 source SHA-256')
    with publish(output) as work:
        disk, wim = work / 'base.gpt', work / 'base.wim'
        require(extract_disk(source, SOURCE_OFFSET, disk) == DISK_SHA, 'Wrong original GPT')
        vol = volume(disk)
        copy_wim(vol, wim)
        require(sha(wim) == WIM_SHA, 'Wrong WIM in original GPT')
        result = dict(source=str(source), source_sha256=SOURCE_SHA, disk_offset=SOURCE_OFFSET,
                      disk_sha256=DISK_SHA, wim_sha256=WIM_SHA, wim=wim_index(wim), boot_chain=boot_chain(vol))
        save(work / 'baseline.json', result)
    return result


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source', type=Path, default=SOURCE)
    ap.add_argument('--out', type=Path, default=OUT / 'touch-pe-base')
    args = ap.parse_args()
    print(json.dumps(prepare(args.source, args.out), indent=2))
