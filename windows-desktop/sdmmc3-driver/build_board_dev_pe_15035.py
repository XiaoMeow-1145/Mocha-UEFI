#!/usr/bin/python3
"""Build a self-contained Windows 15035 Setup PE for the Mocha SDMMC3 RAM-boot diagnostic."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

import run_native_dev_load_15035 as pair
from deploy_media import MTOOLS_BIN
from make_winprobe_disk import package as package_gpt

base = pair.base
HERE = pair.HERE
INVENTORY_SHA = '54d4946a966d3028756163d2c18c1bd4155baa83f8583eaa61bebd548d5c6b30'
BOOT_FILES = {
    'efi/boot/bootarm.efi': '38d4fe1e8b1824eeaee35a70fd993cefbdf1cb05ee6601a0534694544d5ac242',
    'bootmgr.efi': '507e324a66e018a4fe7862a50ca3c6c3955270b2aaa077eb056399777f79867f',
    'boot/boot.sdi': 'cd2c00ce027687ce4a8bdc967f26a8ab82f651c9becd703658ba282ec49702bd',
}
MARKER = b'Mocha board PE private RAM media 60ce0975-393d-4803-b5a1-61972a00ce01\r\n'
SHELL = b'[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /d /k X:\\Mocha\\START.CMD\r\n'
ORIGINAL_COMPONENTS = ('Boot/winload.efi', 'winload.efi', 'ntoskrnl.exe', 'ci.dll', 'drivers/sdport.sys',
                       'drvload.exe', 'setupapi.dll', 'cfgmgr32.dll', 'winpeshl.exe', 'cmd.exe', 'wpeinit.exe', 'find.exe')


def driver_inputs(work, pio_package, package_sha256):
    if pio_package is None:
        _, files, validity, _, _ = pair.snapshot_inputs(work)
        return files, validity, pair.DEV_SHA

    from build_pio_1m_dev_package import load_board_package
    files, validity = load_board_package(pio_package, package_sha256)
    base.checked(base.hash_file(pair.WIM) == pair.CLIENT_SHA, 'unexpected 15035 Client WIM')
    for name in ('certutil.exe', 'comctl32.dll', 'RstrtMgr.dll'):
        data = pair.image_file(pair.WIM, '1', name)
        base.checked(base.sha(data) == pair.TOOLS[name], 'unexpected Microsoft tool ' + name)
        files[name] = data
    return files, validity, package_sha256


def make_wim(work, boot, pio_package=None, package_sha256=None):
    source = base.MEDIA / 'sources/boot.wim'
    base.checked(base.hash_file(source) == base.PE_SHA, 'unexpected Windows Setup WIM')
    inputs, validity, zip_sha = driver_inputs(work, pio_package, package_sha256)
    names = ('MOCHASD3.INF', 'MOCHASD3.SYS', 'MOCHASD3.CAT', 'DEV.CER', 'certutil.exe', 'comctl32.dll', 'RstrtMgr.dll')
    files = {name: inputs[name] for name in names}
    files['en-US/certutil.exe.mui'] = pair.image_file(pair.WIM, '1', 'en-US/certutil.exe.mui')
    for dest, source_name, digest in (('OBS.EXE', 'native_dev_load_observer.c', pair.OBSERVER_SHA),
                                      ('INVENT.EXE', 'native_dev_pnp_inventory.c', INVENTORY_SHA),
                                      ('TREE.EXE', 'board_pe_storage.c', '1f95c4c34ecc98be4a8d706e41bedf66d2d5f14553b24fe82d8a31a8e4218025'),
                                      ('CLOCK.EXE', 'board_pe_clock.c', '05b06c0c1e4d86ac24f483e0c9f23fb2f0e375e5bed05d3d407375067f84d003')):
        obj = work / (dest + '.build')
        obj.mkdir()
        probe = base.build_exe(obj, source=HERE / source_name)
        base.checked(base.hash_file(probe) == digest, 'unexpected probe binary ' + dest)
        files[dest] = probe.read_bytes()
    template = (HERE / 'board_pe_start.cmd').read_text(encoding='ascii')
    substitutions = {ext + '_SHA': base.sha(files['MOCHASD3.' + ext]) for ext in ('INF', 'SYS', 'CAT')}
    # SHA-1 here is the Windows store lookup key. The certificate itself is pinned by SHA-256.
    substitutions['THUMB'] = hashlib.sha1(files['DEV.CER']).hexdigest()
    substitutions['CERT_SHA'] = base.sha(files['DEV.CER'])
    substitutions['NOT_BEFORE'], substitutions['NOT_AFTER'] = (
        t.isoformat(timespec='seconds').replace('+00:00', 'Z') for t in validity
    )
    for key, value in substitutions.items():
        marker = '@' + key + '@'
        base.checked(marker in template, 'missing startup field ' + marker)
        template = template.replace(marker, value)
    base.checked(not re.search(r'@[A-Z][A-Z_0-9]*@', template), 'unresolved board startup field')
    files['START.CMD'] = template.replace('\n', '\r\n').encode('ascii')
    payload = work / 'Mocha'
    for name, data in files.items():
        dest = payload / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    shell = work / 'winpeshl.ini'
    shell.write_bytes(SHELL)
    base.run('wimlib-imagex', 'export', source, '2', boot, '--boot', '--threads=2')
    updates = f'add "{payload}" "/Mocha"\nadd "{shell}" "/Windows/System32/winpeshl.ini"\n'
    base.run('wimlib-imagex', 'update', boot, '1', input=updates.encode())
    base.run('wimlib-imagex', 'verify', boot)
    info = base.run('wimlib-imagex', 'info', boot).stdout.decode()
    for field in ('Image Count', 'Boot Index'):
        base.checked(re.search(r'^' + field + r':\s*1\s*$', info, re.M), 'unexpected WIM ' + field)
    additions = {'/Mocha/' + n: b for n, b in files.items()}
    additions['/Windows/System32/winpeshl.ini'] = SHELL
    for name, expected in additions.items():
        raw = base.run('wimlib-imagex', 'extract', boot, '1', name, '--to-stdout').stdout
        base.checked(raw == expected, 'different embedded WIM file ' + name)
    original = {}
    for name in ORIGINAL_COMPONENTS:
        data = pair.image_file(source, '2', name)
        base.checked(data == pair.image_file(boot, '1', name), 'changed Microsoft component ' + name)
        original[name] = base.sha(data)
    base.checked(original['drivers/sdport.sys'] == pair.PORT, 'wrong SDPORT version')
    return {'source_wim_sha256': base.PE_SHA, 'source_index': 2, 'boot_index': 1,
            'client_tool_source_wim_sha256': pair.CLIENT_SHA, 'package_zip_sha256': zip_sha,
            'signer_der_sha256': substitutions['CERT_SHA'], 'certificate_valid_utc': [t.isoformat() for t in validity],
            'additions_sha256': {name: base.sha(data) for name, data in additions.items()},
            'original_microsoft_components_sha256': original}


def make_disk(work, media, test_bcd, manifest):
    for name, digest in BOOT_FILES.items():
        source = base.MEDIA / name
        base.checked(base.hash_file(source) == digest, 'unexpected Microsoft boot file ' + name)
        dst = media / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dst)
    bcd_path = 'efi/microsoft/boot/bcd'
    (media / bcd_path).parent.mkdir(parents=True)
    shutil.copyfile(test_bcd, media / bcd_path)
    manifest['bcd_delta'] = base.check_private_test_bcd(pair.SOURCE_BCD, media / bcd_path)
    (media / 'MOCHAPE.TAG').write_bytes(MARKER)
    packed = work / 'disk.gz'
    raw = work / 'board-pe.raw'
    package_gpt(media, packed, 256, MTOOLS_BIN)
    with gzip.open(packed, 'rb') as src, raw.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
    base.checked(raw.stat().st_size == 256 << 20, 'unexpected RAM disk size')
    gpt = json.loads(base.run('sfdisk', '--json', raw).stdout)['partitiontable']
    parts = gpt['partitions']
    base.checked(gpt['label'] == 'gpt' and gpt['sectorsize'] == 512 and len(parts) == 1 and
                 parts[0]['start'] == 2048 and parts[0]['type'].lower() == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b',
                 'expected one aligned GPT EFI system partition')
    media_hashes = {}
    for name in (*BOOT_FILES, bcd_path, 'sources/boot.wim', 'MOCHAPE.TAG'):
        extracted = work / ('copy-' + Path(name).name)
        base.run('mcopy', '-i', str(raw) + '@@1048576', '::/' + name, extracted)
        digest = base.hash_file(media / name)
        base.checked(base.hash_file(extracted) == digest, 'GPT file differs: ' + name)
        media_hashes[name] = digest
    manifest.update(gpt_disk_guid=gpt['id'], esp_guid=parts[0]['uuid'], esp_lba=parts[0]['start'],
                    esp_sectors=parts[0]['size'], esp_files_sha256=media_hashes,
                    raw_bytes=raw.stat().st_size, raw_sha256=base.hash_file(raw))
    return raw


def build(test_bcd, output, *, pio_package=None, package_sha256=None):
    from build_sd_diagnostic import build_board_pe
    base.checked((pio_package is None and package_sha256 is None) or
                 (pio_package is not None and isinstance(package_sha256, str) and
                  re.fullmatch(r'[0-9a-f]{64}', package_sha256)),
                 'supply the PIO package together with its lowercase SHA-256')
    output = output.absolute()
    if os.path.lexists(output):
        raise FileExistsError(output)
    base.check_private_test_bcd(pair.SOURCE_BCD, test_bcd)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='mocha-board-pe-') as temp, \
         tempfile.TemporaryDirectory(dir=output.parent, prefix='.board-pe-') as publish:
        work = Path(temp)
        media = work / 'media'
        (media / 'sources').mkdir(parents=True)
        manifest = make_wim(work, media / 'sources/boot.wim', pio_package, package_sha256)
        raw = make_disk(work, media, test_bcd, manifest)
        stage = Path(publish) / 'result'
        stage.mkdir()
        firmware = build_board_pe(raw, stage)
        image = stage / firmware['firmware']
        base.checked(firmware['raw_sha256'] == manifest['raw_sha256'] and firmware['raw_bytes'] == manifest['raw_bytes']
                     and image.is_file() and base.hash_file(image) == firmware['image_sha256'], 'wrong embedded RAM image')
        manifest.update(firmware=image.name, image_sha256=firmware['image_sha256'], disk_offset=firmware['disk_offset'],
                        image_bytes=image.stat().st_size, operating_system='Windows 10 ARM32 15035 Setup PE')
        (stage / 'media.json').write_text(json.dumps(manifest, indent=2) + '\n')
        os.rename(stage, output)
    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--test-bcd', type=Path, required=True, help='separate original Setup BCD with the Microsoft test-signing option')
    parser.add_argument('--pio-1m-package', type=Path, help='verified local development package for 1 MiB PIO')
    parser.add_argument('--package-sha256', help='expected SHA-256 of the 1 MiB development ZIP')
    parser.add_argument('output', type=Path, help='new directory for the Fastboot RAM image and its manifests')
    args = parser.parse_args()
    result = build(args.test_bcd.resolve(strict=True), args.output, pio_package=args.pio_1m_package,
                   package_sha256=args.package_sha256)
    print(json.dumps({k: result[k] for k in ('firmware', 'image_bytes', 'image_sha256', 'raw_sha256')}, indent=2))
