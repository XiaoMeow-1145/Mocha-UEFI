#!/usr/bin/env python3
"""Package and reopen a Mocha board RAM PE image. All media arguments are ordinary files."""
import argparse
from dataclasses import replace
import filecmp
import json
from pathlib import Path
import shutil
import struct
import tempfile
from media import (BOOT_FILES, DISK_SHA, HERE, OUT, ROOT, SOURCE, SOURCE_OFFSET, SOURCE_SHA, WIM_SHA,
                   boot_chain, copy_wim, digest, extract_disk, fat_read, fat_volume, publish, regular, require,
                   run, save, sha, volume, wim_file)
from pack_winpe import DISK_SIZE, check_disk, pack, pack_span
from release_inputs import MTIB, frozen_source, release_source, windows_payload
from service import (BASE, LEGACY, REV4, REVISIONS, SHELL, WINPESHL, output_root, readback, release,
                     release_options, select_inputs, wim_name)

FIRMWARE = ROOT / 'build/mocha15035-storage/pio-1m/touch-current/winpe'
BASE_DISK = OUT / 'touch-pe-base/base.gpt'
NAME = 'mocha15035-touch-winpe.img'
DISK = 'mocha15035-touch-256m.gpt'
FIRMWARE_PINS = {'layout.json':'42bae19291c674880f9ca5d40159d6aba60bd889aa9701005781395a153710cb',
                 'verification.json':'b723a70537678a8086080b4928e9d53a1524dea4132c5308c4bf56b35bf33477',
                 'board-handoff.json':'bcd41518d0a9721f7a93af7ea4264e201c99fc4321b17fcb152d1801dc29d395'}

# The Android firmware exterior, namespace replay, symbols and compiler inputs are
# pinned per release. The ELF may contain a different temporary directory in DWARF.
REV3_PARTS = {'layout.json': '198f9c3b2e4d777f88856d3e0fdbfdbb19df83f39c256194ebe661371f2cc00b',
              'board-handoff.json': '112e36e5504a1500a8c209d098a9d26ba035fab5d5e54af6201738bde4a76722',
              'firmware.nm': 'a9d03810c2db2577bbe0da6f010032f73c76637d18ee87912b33d0efaf8a1956'}
REV4_WIM_SHA = '4bdb604bb9d67300bebaa7dca8d97cb829fbc1360a03cd32c3d341b4a61e84b5'
REV4_PARTS = {'layout.json': '8a625190052708921f13e9297f803d3bed08bb7afb3a6400e79939984883ee68',
              'board-handoff.json': '112e36e5504a1500a8c209d098a9d26ba035fab5d5e54af6201738bde4a76722',
              'firmware.nm': '7c77a24128720310085a7d7af95891bf7ee205c9d2f6e686d6c723290b74a0b0'}
REV5_PARTS = {'layout.json': 'f90a307f6e74d522e0a771ed1eae6b668a5a4e98d7a314a3e34725480b870773',
              'board-handoff.json': '112e36e5504a1500a8c209d098a9d26ba035fab5d5e54af6201738bde4a76722',
              'firmware.nm': '85b6d6a44e9ca5d33689a98c4c0516470839892a66aaa01dbbd41df2f5f04954'}
REV6_PARTS = {'layout.json': '9fc41db64c081b9a757f76393b3427ae04c1fb341a17ecff2a10ce255be25863',
              'board-handoff.json': 'a6f73f1a6203a888afdba7264e7386cdb3a31690c66facaaa9fc0a01631d66cf',
              'firmware.nm': '62eda96d9d07f7796ad3c0926a3d0a999f7da256f895db0a276652222f0eadca'}
PARTS = {2: FIRMWARE_PINS, 3: REV3_PARTS, 4: REV4_PARTS, 5: REV5_PARTS, 6: REV6_PARTS}
REV6_GPT_SHA = '722f2b5f56720db27b22241fa7556ab491a49ab529971033aa5a39fb3271368a'
REV5 = replace(REV4, revision=5)
BOARD_REVISIONS = {**REVISIONS, 5: REV5}
REV4_IMAGE_SHA = '12a506b1846a197620ec710b775dd5ff29b0e57ef135abe8e067ebf48938b5d5'
REV4_RECEIPT_SHA = '34b87e1871555a7ac879f8e3f0bcd16f922a912df3f0e235407e189520c728f2'
REV4_SERVICE_SHA = '94b0b40204f1be0c58550f68d98e63c34ac084750afb9dfcbb3b0c3aa426f4eb'


def image_name(inputs):
    return f'mocha-pe-r{inputs.revision}.img' if inputs.revision >= 4 else NAME


def payload_inputs(inputs):
    return REV4 if inputs.revision == 5 else inputs


def r4_payload(directory):
    receipt = regular(directory/'receipt.json')
    require(sha(receipt) == REV4_RECEIPT_SHA, 'Wrong revision 4 board receipt')
    saved = json.loads(receipt.read_text())
    image = regular(directory/image_name(REV4))
    require(sha(image) == saved['image_sha256'] == REV4_IMAGE_SHA and saved['revision'] == 4 and
            saved['image'] == image.name and saved['image_bytes'] == image.stat().st_size and
            saved['layout']['disk_bytes'] == DISK_SIZE and saved['wim_sha256'] == REV4_WIM_SHA and
            saved['signed_zip_sha256'] == REV4.archive_sha and saved['gui_sha256'] == REV4.gui_sha,
            'Wrong revision 4 Android media or payload')
    return image, saved


def firmware_parts(directory, inputs):
    if inputs.revision >= 3:
        frozen_source(inputs.revision)
    require(inputs.revision in PARTS, f'Firmware parts for revision {inputs.revision} have not been pinned')
    pins = PARTS[inputs.revision]
    for name, expected in pins.items():
        require(sha(directory/name) == expected, 'Unexpected board firmware release: '+name)
    layout, proof, handoff = (json.loads(regular(directory/name).read_text()) for name in
                             ('layout.json', 'verification.json', 'board-handoff.json'))
    if inputs.revision >= 3:
        sources = release_source(inputs.revision, proof['staged_source_sha256'])
        if inputs.revision >= 4:
            require(proof.get('revision') == inputs.revision and proof.get('source_list_sha256') == sources,
                    'Firmware revision or source receipt differs')
        symbols = proof['symbols']
        require(proof['wire_runtime']['mtch_bytes'] == 24 and proof['wire_runtime']['mtsn_bytes'] == 64 and
                proof['wire_runtime']['snapshot_read_preserves_poll_count'] and
                symbols['file'] == 'firmware.nm' and symbols['sha256'] == pins['firmware.nm'] and
                symbols['elf_start'] == '0x80a00000' and symbols['image_code_offset'] == 2048 and
                (handoff['mapped']['verified_mask'], handoff['missing_i2c_page']['verified_mask'],
                 handoff['zero_i2c_va']['verified_mask']) == (7, 3, 3),
                f'Wrong symbols or runtime handoff for revision {inputs.revision}')
    if inputs.revision == 6:
        require(proof.get('paired_winpe') == windows_payload(), 'Firmware was linked for another Windows payload')
        records = [proof['wire_runtime'], *(handoff[case] for case in ('mapped', 'missing_i2c_page', 'zero_i2c_va'))]
        for record in records:
            evidence = record['i2c_boot']
            require(all(evidence.get(key) == value for key, value in MTIB.items()) and evidence['attributes'] == 6,
                    'Incorrect MTIB wire or runtime handoff')
    require(proof['mode'] == 'winpe' and proof['layout'] == layout and proof['boot_target'] == 'blkmap RAM GPT/ESP'
            and proof['disk_sha256'] == DISK_SHA and proof['reference_sha256'] == SOURCE_SHA and
            proof['acpi_touch']['_HID'] == 'MCHA0001' and proof['acpi_touch']['_STA'] == 15 and
            proof['wire_runtime']['mtdg_bytes'] == 16 and proof['wire_runtime']['boot_and_switched_runtime_dispatch']
            and proof['sd_cid'] == 'XCID' and proof['efi_physical_block_write_erase_return'] == 0,
            'Unexpected storage policy, ACPI, or touch ABI')
    return layout, proof, handoff, {**pins, 'verification.json': sha(directory/'verification.json')}


def firmware_readback(image, directory, layout, proof, handoff, pins):
    require(regular(image).stat().st_size == layout['image_bytes'], 'Wrong board image length')
    with image.open('rb') as f:
        prefix = f.read(layout['disk_offset']); f.seek(layout['suffix_offset']); suffix = f.read()
        require(digest(prefix) == layout['prefix_sha256'] and digest(suffix) == layout['suffix_sha256'],
                'Firmware exterior readback mismatch')
        require(prefix[:8] == b'ANDROID!' and struct.unpack_from('<I',prefix,36)[0] == 2048, 'Android header missing')
        dsdt = regular(directory/'board-touch.aml').read_bytes()
        start = proof['linked_dsdt_body_offset']
        require(digest(dsdt) == proof['dsdt_sha256'] and len(dsdt) == proof['final_aml_bytes'] and
                not sum(dsdt) % 256 and b'MCHA0001' in dsdt and prefix[start:start+len(dsdt)-36] == dsdt[36:],
                'Board image does not contain the expected linked DSDT body')
        dtb = regular(directory/'board-touch.dtb').read_bytes(); f.seek(proof['dtb_offset'])
        require(f.read(len(dtb)) == dtb and digest(dtb) == proof['dtb_sha256'] and
                struct.unpack('>II',dtb[:8]) == (0xd00dfeed,len(dtb)), 'Bad DTB in final Android image')
        names = ['MochaTouchState', 'MochaTouchDiag']
        if 'firmware.nm' in pins:
            names.append('MochaTouchSnapshot')
        if proof.get('revision') == 6:
            names.append(MTIB['name'])
        for name in names:
            require((name+'\0').encode('utf-16le') in prefix, 'EFI variable name missing from image: '+name)
    return dict(proof_sha256=pins, boot_target=proof['boot_target'], acpi=proof['acpi_touch'],
                linked_dsdt_body_offset=start, dsdt_sha256=digest(dsdt), dtb_offset=proof['dtb_offset'],
                dtb_sha256=digest(dtb), sd_cid=proof['sd_cid'], physical_block_write_erase_return=0,
                runtime=proof['wire_runtime'], handoff=handoff, hardware_tested=False)


def compare_gpt(original, source_offset, image, image_offset):
    with original.open('rb') as expected, image.open('rb') as actual:
        expected.seek(source_offset)
        actual.seek(image_offset)
        for offset in range(0, DISK_SIZE, 4 << 20):
            length = min(4 << 20, DISK_SIZE - offset)
            data = expected.read(length)
            require(len(data) == length and actual.read(length) == data,
                    f'Embedded GPT differs from the selected media at byte block {offset}')


def esp(vol):
    files = {p[3:] for p in run('mdir','-i',vol,'-b','-/','::/').stdout.decode().splitlines()
             if p.startswith('::/') and not p.endswith('/')}
    require(files == {'MOCHAPE.TAG','sources/boot.wim',*BOOT_FILES}, 'Unexpected FAT files: '+str(files))
    return {n:digest(fat_read(vol,n)) for n in sorted(files-{'sources/boot.wim'})}


def assemble(base_disk, base_wim, serviced, firmware, out, inputs=LEGACY, prepared_gpt=None):
    if prepared_gpt is not None:
        require(inputs.revision == 6 and sha(prepared_gpt) == REV6_GPT_SHA, 'Wrong prepared revision 6 RAM GPT')
    paired = windows_payload(serviced) if inputs.revision == 6 else None
    layout, proof, handoff, pins = firmware_parts(firmware, inputs)
    require(sha(base_disk) == DISK_SHA and sha(base_wim) == WIM_SHA, 'Wrong original RAM GPT/WIM')
    payload = payload_inputs(inputs)
    boot = regular(serviced/wim_name(payload))
    service_receipt = regular(serviced/'service.json')
    if inputs.revision == 5:
        require(sha(service_receipt) == REV4_SERVICE_SHA, 'Wrong frozen revision 4 WIM receipt')
    manifest = json.loads(service_receipt.read_text())
    if payload.revision == 4:
        require(manifest.get('wim_file') == boot.name and manifest.get('wim_sha256') == REV4_WIM_SHA and
                manifest.get('driver_version') == inputs.version and manifest.get('gui_sha256') == inputs.gui_sha,
                'Wrong revision 4 WIM or GUI receipt')
    package, host, target = release(inputs.archive, inputs)
    require(manifest['revision'] == payload.revision and manifest['signed_zip_sha256'] == inputs.archive_sha and
            manifest['signed_members'] == inputs.members and manifest['public_der_sha256'] == inputs.cert_sha and
            manifest['files']['MochaTouch/TouchCheck.exe'] == inputs.gui_sha and
            manifest['files'][WINPESHL] == digest(SHELL) and sha(boot) == manifest['wim_sha256'], 'Serviced WIM mismatch')
    baseline_volume = volume(base_disk)
    before = esp(baseline_volume)
    previous = r4_payload(output_root(REV4)/'board') if inputs.revision == 5 else None
    with publish(out) as result, tempfile.TemporaryDirectory(prefix='mocha-pe-readback-') as scratch:
        temp = Path(scratch)
        image = result / image_name(inputs)
        if previous:
            original, previous_receipt = previous
            packed = pack_span(firmware, original, previous_receipt['layout']['disk_offset'], image,
                               previous_receipt['disk_sha256'])
        else:
            disk = prepared_gpt
            if disk is None:
                disk = (result if inputs.revision == 2 else temp) / DISK
                shutil.copyfile(base_disk, disk)
                flags = ['-m'] if inputs.revision == 6 else []
                run('mcopy', '-o', *flags, '-i', volume(disk), boot, '::/sources/boot.wim')
            packed = pack(firmware, disk, image)
        fw = firmware_readback(image, firmware, layout, proof, handoff, pins)
        if inputs.revision >= 3:
            shutil.copyfile(regular(firmware/'firmware.nm'), result/'firmware.nm')
            require(sha(result/'firmware.nm') == pins['firmware.nm'], 'Release symbol table differs')
            fw.update(symbols=proof['symbols'], source_list_sha256=release_source(inputs.revision, proof['staged_source_sha256']))
        if previous or paired:
            source, offset = (original, previous_receipt['layout']['disk_offset']) if previous else (disk, 0)
            compare_gpt(source, offset, image, layout['disk_offset'])
            gpt = previous_receipt['gpt'] if previous else check_disk(disk)
            vol = fat_volume(image, layout['disk_offset'])
        else:
            disk_copy = temp/'packed.gpt'
            require(extract_disk(image, layout['disk_offset'], disk_copy) == sha(disk) == packed['disk_sha256'],
                    'Fresh Android image yielded a different full RAM GPT')
            gpt = check_disk(disk_copy)
            vol = volume(disk_copy)
        require(gpt == check_disk(base_disk), 'GPT IDs, entries or header geometry changed')
        files = esp(vol)
        require(files == before, 'A FAT boot file other than boot.wim changed')
        chain = boot_chain(vol); require(chain == boot_chain(baseline_volume), 'BCD or RAM boot path changed')
        retrieved = temp/'readback.wim'; copy_wim(vol,retrieved)
        if previous or paired:
            require(filecmp.cmp(boot, retrieved, shallow=False), 'Final WIM differs from its frozen source')
        require(sha(retrieved) == manifest['wim_sha256'] and sha(image) == packed['image_sha256'], 'Final readback SHA mismatch')
        run('wimlib-imagex','verify',retrieved)
        wim = readback(retrieved, manifest['files'], base_wim, target)
        for name, raw in package.items():
            require(wim_file(retrieved,'MochaTouch/Driver/'+name) == raw, 'Packed WIM differs from release: '+name)
        require(sha(SOURCE) == SOURCE_SHA, 'Original .10 image differs at final readback')
        report = dict(format='mocha-touch-ram-winpe-release-v1', revision=inputs.revision,
                      stage_argument_test=manifest['stage_argument_test'], image=image.name, disk_file=DISK if inputs.revision == 2 else None,
                      image_bytes=packed['image_bytes'], image_sha256=packed['image_sha256'], disk_sha256=packed['disk_sha256'],
                      gpt=gpt, layout=layout, firmware=fw, preserved_fat_assets=files, bcd=chain,
                      wim_sha256=manifest['wim_sha256'], wim_bytes=retrieved.stat().st_size, wim_readback=wim,
                      signed_zip_sha256=inputs.archive_sha, signed_members=inputs.members, public_der_sha256=inputs.cert_sha,
                      signer_thumbprint=host['certificate_sha1_thumbprint'], cert_valid_utc=host['valid_utc'],
                      startup=manifest['startup'], working_directory=manifest['working_directory'],
                      temporary_directory=manifest['temporary_directory'], source_image=str(SOURCE),
                      source_sha256_after=SOURCE_SHA, source_disk_offset=SOURCE_OFFSET,
                      source_mode=oct(regular(SOURCE).stat().st_mode & 0o777), evidence='ordinary files only')
        if payload.revision in (4, 6):
            report.update(wim_file=boot.name, gui_sha256=inputs.gui_sha, driver_version=inputs.version)
        if paired:
            gui = wim_file(retrieved, 'MochaTouch/TouchCheck.exe')
            require(digest(gui) == paired['gui_sha256'] and (MTIB['name'] + chr(0)).encode('utf-16le') in gui,
                    'The serviced GUI does not match the frozen MTIB reader')
            report.update(paired_winpe=paired, gpt_byte_identical=True, wim_byte_identical=True)
        if previous:
            report['reused_media'] = dict(revision=payload.revision, image=original.name,
                                          image_sha256=REV4_IMAGE_SHA, receipt_sha256=REV4_RECEIPT_SHA,
                                          disk_offset=previous_receipt['layout']['disk_offset'],
                                          disk_sha256=packed['disk_sha256'], gpt_byte_identical=True, wim_byte_identical=True)
        save(result/'receipt.json',report)
    return report


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--base-disk', type=Path, default=BASE_DISK)
    ap.add_argument('--base-wim', type=Path, default=BASE)
    release_options(ap, BOARD_REVISIONS)
    ap.add_argument('--serviced', type=Path)
    ap.add_argument('--firmware-dir', type=Path)
    ap.add_argument('--prepared-gpt', type=Path, help='Use the already verified revision 6 regular-file RAM GPT')
    ap.add_argument('--out', type=Path)
    a = ap.parse_args()
    inputs = select_inputs(ap, a, BOARD_REVISIONS)
    root = output_root(inputs)
    firmware = a.firmware_dir or (FIRMWARE if inputs.revision == 2 else root/'pe-firmware')
    out = a.out or root/'board'
    serviced = a.serviced or output_root(payload_inputs(inputs))/'serviced'
    r = assemble(a.base_disk, a.base_wim, serviced, firmware, out, inputs, a.prepared_gpt)
    print(r['image_sha256'], out/image_name(inputs))
