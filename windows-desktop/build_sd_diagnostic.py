#!/usr/bin/env python3
"""Relink the accepted external-SD UEFI for an in-memory Windows diagnostic boot."""
import argparse
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import tempfile

from card_15035_image import gpt, regular
from deploy_media import program

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BOARD = ROOT / 'build/mocha'
SOURCE = ROOT / 'build/u-boot-src'
BASE = ROOT / 'build/mocha15035-storage'
OBJECTS = BASE / 'objects'
USR = ROOT / '.deps/sysroot/usr'
WRAP = ('main_loop', 'mmc_initialize', 'mmc_send_cmd', 'blk_dwrite', 'blk_derase')
BASE_SHA = 'ecc9dc4c8ef6af751612bf0568542bde62b19e2fe4b9447a96460b76aaca9f09'
PAGE = 2048
MIB = 1024 * 1024
NAME = 'mocha15035-sd-diagnostic-ramboot.img'
BOARD_PE_NAME = 'mocha15035-sdport-pe-ramboot.img'
BOARD_MANAGER_SHA = '38d4fe1e8b1824eeaee35a70fd993cefbdf1cb05ee6601a0534694544d5ac242'
BOARD_DSDT_SHA = '2e3bc89ed1b3c10715f97534859cf25d73ae8dc0da6b6d15ab2b9dafbec3d367'
FASTBOOT_MAX_DOWNLOAD = 645_922_816  # Recorded for the Mocha that accepted BASE_SHA.
ENV = dict(os.environ, PATH=f'{USR}/bin:{os.environ["PATH"]}',
           LD_LIBRARY_PATH=f'{USR}/lib/x86_64-linux-gnu:{USR}/lib', LC_ALL='C')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def run(args):
    return subprocess.run(args, cwd=BOARD, env=ENV, check=True, stdout=subprocess.PIPE, text=True).stdout


def compile_object(reference, source, target, extra_flags=()):
    cmd = shlex.split((BOARD / reference).read_text().splitlines()[0].split(' := ', 1)[1])
    flags = [re.sub(r'/tmp/[^/]+/src', str(SOURCE), s) for s in cmd[:cmd.index('-c')]
             if not s.startswith(('-Wp,-MD', '-gdwarf', '-fstack-usage', '-DKBUILD_', '-fmacro-prefix-map='))]
    run([*flags, '-I'+str(OBJECTS/'include'), '-I'+str(ROOT), '-include', OBJECTS/'profile.h',
         *extra_flags, '-c', source, '-o', target])


def original_link(work, inputs, name, extra_wrap=()):
    args = shlex.split((BOARD / '.u-boot.cmd').read_text().split(';')[1])
    flags = args[:args.index('arch/arm/cpu/armv7/start.o')]
    flags[flags.index('-o')+1] = work / (name+'.elf')
    require(inputs[0] == 'arch/arm/cpu/armv7/start.o' and inputs[-2:] == [
        'arch/arm/lib/eabi_compat.o', 'arch/arm/lib/lib.a'], 'Unexpected board link order')
    run([flags[0], *(f'--wrap={s}' for s in (*WRAP, *extra_wrap)), *flags[1:], inputs[0], '--whole-archive',
         *inputs[1:-2], '--no-whole-archive', *inputs[-2:]])
    objcopy = shlex.split((BOARD / '.u-boot-nodtb.bin.cmd').read_text().split(' := ', 1)[1])
    run([*objcopy[:-2], work / (name+'.elf'), work / (name+'.bin')])


def board_pe_objects(work, inputs):
    # This builder also uses original_link() above. Import it after module initialization.
    from build_sdport_firmware import ROUTE, board_acpi

    aml = board_acpi(work)
    require(len(aml) == 378 and hashlib.sha256(aml).hexdigest() == BOARD_DSDT_SHA,
            'Board DSDT differs from the pinned SDPORT firmware')
    compile_object('common/.main.o.cmd', work/'acpi.c', work/'acpi.o')
    compile_object('lib/efi_loader/.efi_device_path.o.cmd', ROUTE/'efi_device_path.c', work/'efi_device_path.o')
    # Keep the accepted read-only MMC/block callbacks verbatim. Its old card-gated
    # main loop has no remaining callers and is discarded by the original linker.
    run([USR/'bin/arm-linux-gnueabihf-objcopy', '--redefine-sym',
         '__wrap_main_loop=legacy_card_main_loop', OBJECTS/'sd-windows.o', work/'sd-windows.o'])
    for name in ('acpi.o', 'efi_device_path.o', 'sd-windows.o'):
        previous = str(OBJECTS/name)
        require(inputs.count(previous) == 1, 'Unexpected board link input ' + name)
        inputs[inputs.index(previous)] = str(work/name)
    return aml


def check_board_esp(raw, size, table, part):
    with raw.open('rb') as stream:
        evidence = gpt(stream.fileno(), size)
        start, length = part['start'], part['size']
        require(table['id'].lower() == evidence['disk'] and part['uuid'].lower() == evidence['p1']
                and evidence['first_usable'] <= start <= start + length - 1 <= evidence['last_usable'],
                'Unexpected RAM GPT disk or ESP extent')
        stream.seek(start * 512)
        bpb = stream.read(512)
    total = struct.unpack_from('<I', bpb, 32)[0]
    require(bpb[510:] == b'\x55\xaa' and struct.unpack_from('<H', bpb, 11)[0] == 512
            and bpb[17:19] == b'\0\0' and bpb[22:24] == b'\0\0' and 0 < total <= length
            and struct.unpack_from('<I', bpb, 36)[0] > 0, 'Expected a FAT32 ESP within partition 1')
    return dict(**evidence, esp_start_lba=start, esp_sectors=length)


def board_pe_record(data_path, symbols, code, dtb, aml, disk_info, size):
    from build_sdport_firmware import EXPANDED_NODE

    get = USR/'bin/fdtget'
    memory = run([get, '-t', 'x', dtb, '/memory', 'reg']).split()
    ram_start, ram_size = (int(value, 16) for value in memory)
    require((ram_start, ram_size) == (0x80000000, 0x80000000)
            and run([get, dtb, '/sdhci@700b0400', 'status']).strip() == 'okay'
            and run([get, dtb, '/sdhci@700b0600', 'status']).strip() == 'disabled', 'Unexpected board FDT')
    require(set('__wrap_' + name for name in WRAP) <= symbols.keys()
            and not {'legacy_card_main_loop', 'start_windows', 'start_checked_sd', 'probe_write'} & symbols.keys(),
            'Unexpected main loop or physical SD write path in board image')
    start = symbols['_start']
    low, high = symbols['diagnostic_media'], symbols['diagnostic_media_end']
    stack_top = symbols['winprobe_early_stack_top']
    stack_bottom = stack_top - 0x40000
    copy_end = symbols['__image_copy_end']
    length = code.stat().st_size
    amount = length + dtb.stat().st_size
    image_bytes = data_path.stat().st_size
    # Mocha reserves the top 225 MiB. Both ranges below are link-time addresses,
    # prior to U-Boot relocating its own image and embedded block map together.
    pram_start = ram_start + ram_size - 225*MIB
    require(ram_start <= start <= stack_bottom < stack_top <= copy_end
            and start <= low < high <= copy_end and high - low == size
            and max(start + amount, symbols['__bss_end']) <= pram_start
            and start + length == symbols['_end'] and image_bytes <= FASTBOOT_MAX_DOWNLOAD,
            'Board image, early stack, RAM disk, or BSS exceeds the Mocha load window')
    with data_path.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as image:
        header = image[:PAGE]
        kernel_size, kernel_address, ramdisk_size, _, second_size, _, _, page_size, version = struct.unpack_from('<9I', header, 8)
        require(header[:8] == b'ANDROID!' and (kernel_size, ramdisk_size, second_size, page_size, version)
                == (amount, 0, 0, PAGE, 0) and image_bytes == PAGE + amount + (-amount % PAGE)
                and not any(image[PAGE+amount:]), 'Invalid packed Android-v0 header, size or padding')
        body_at = PAGE + symbols['cpu_aml'] - start
        require(image[body_at:body_at+len(aml)-36] == aml[36:]
                and image.find(EXPANDED_NODE, PAGE, PAGE+low-start) >= 0,
                'Board ACPI body or physical SD controller device path missing from firmware')
    return dict(format='Android boot image v0', android_header_kernel_address=kernel_address,
                page_bytes=PAGE, kernel_bytes=amount, link_entry=start, ram_base=ram_start,
                ram_bytes=ram_size, pram_start=pram_start, early_stack_bottom=stack_bottom,
                early_stack_top=stack_top, media_link_start=low, media_link_end=high,
                image_copy_end=copy_end, bss_end=symbols['__bss_end'],
                fastboot_max_download_bytes=FASTBOOT_MAX_DOWNLOAD, dtb_offset=PAGE+length,
                dsdt_bytes=len(aml), dsdt_sha256=BOARD_DSDT_SHA, dsdt_body_offset=body_at,
                dsdt_body_sha256=hashlib.sha256(aml[36:]).hexdigest(),
                dsdt_header='U-Boot builds the ACPI header at runtime from the linked iASL table body',
                hardware_id=r'ACPI\MOCH0003', compatible_id='PNP0D40', uid=3, irq=51,
                controller='0x700b0400/0x200', card_detect='MCDS', base_clock_hz_method='MCKH',
                boot_file=r'\EFI\BOOT\BOOTARM.EFI', boot_source='embedded RAM GPT partition 1',
                gpt=disk_info, sd_host_probe_required=True, physical_card_required=False,
                firmware_sd_access='original read-only MMC command, block-write and erase callbacks',
                emmc='disabled', physical_boot_verified=False)


def _build(medium, output, record=None, *, board_pe=False):
    board = BASE / 'mocha15035-sd-windows-ramboot.img'
    require(sha(board) == BASE_SHA, 'The board firmware differs from the physically tested reference')
    proof = json.loads((BASE/'firmware.json').read_text())['images']['sd-windows']
    dtb = BASE / 'mocha-sdmmc3.dtb'
    require(sha(dtb) == proof['dtb_sha256'], 'SDMMC3 board tree changed')
    payload = board.read_bytes()
    require(payload[proof['dtb_offset']:proof['dtb_offset']+dtb.stat().st_size] == dtb.read_bytes(),
            'SDMMC3 device tree differs from the physically accepted image')
    inputs = [line[5:] for line in (OBJECTS/'sd-windows.map').read_text().splitlines()
              if line.startswith('LOAD ') and line.endswith(('.o', '.a'))]
    output.mkdir(exist_ok=True, parents=True)
    name = BOARD_PE_NAME if board_pe else (NAME if record is not None else 'self-test.img')
    destination = output / name
    manifest = destination.with_suffix('.json')
    require(not destination.exists() and not manifest.exists(), 'Output exists')
    with tempfile.TemporaryDirectory(prefix='mocha-sd-diag-') as temp:
        work = Path(temp)
        original_link(work, inputs, 'baseline')
        require((work/'baseline.bin').read_bytes() == payload[PAGE:proof['dtb_offset']],
                'The link recipe does not reproduce the accepted SD firmware')
        raw = medium
        if board_pe:
            raw = work/'media.raw'
            # Inspect, link and hash a private snapshot of the same regular-file bytes.
            input_size = regular(medium).stat().st_size
            require(0 < input_size <= 256*MIB and input_size % 512 == 0, 'Invalid RAM disk geometry')
            shutil.copyfile(medium, raw)
            require(raw.stat().st_size == input_size, 'Raw input changed while copying')
        if record is not None:
            require(sha(medium) == record['gzip_sha256'], 'Diagnostic medium gzip SHA-256 mismatch')
            require(0 < record['raw_bytes'] <= 256*MIB, 'Invalid diagnostic disk size')
            raw = work / 'media.raw'
            with gzip.open(medium, 'rb') as src, raw.open('xb') as out:
                shutil.copyfileobj(src, out, MIB)
            require(raw.stat().st_size == record['raw_bytes'] and sha(raw) == record['raw_sha256'],
                    'Diagnostic medium differs from the verified disk')
        size = raw.stat().st_size
        require(0 < size <= 256*MIB and size % (512 if board_pe else 4096) == 0, 'Invalid RAM disk geometry')
        table = json.loads(run(['sfdisk', '--json', raw]))['partitiontable']
        require(table.get('partitions'), 'No RAM disk partitions')
        p = table['partitions'][0]
        require(table['label']=='gpt' and table['sectorsize']==512 and
                p['type'].lower()=='c12a7328-f81f-11d2-ba4b-00a0c93ec93b', 'Expected EFI GPT partition 1')
        if board_pe:
            disk_info = check_board_esp(raw, size, table, p)
        run([program('mcopy'),'-i',str(raw)+'@@'+str(p['start']*512),'::/EFI/BOOT/BOOTARM.EFI',work/'manager.efi'])
        actual_manager = sha(work/'manager.efi')
        if board_pe:
            require(actual_manager == BOARD_MANAGER_SHA, 'Expected the original Microsoft 15035 ARM32 BOOTARM.EFI')
        if record is not None:
            require(actual_manager == sha(ROOT/'.deps/windows-media/15035-arm32/efi/boot/bootarm.efi'),
                    'Diagnostic ESP has a different boot manager from the original 15035 distribution')
        (work/'media.raw.link').symlink_to(raw.resolve())
        assembly = work/'media.S'
        assembly.write_text('.section .data.mocha_diag_disk,"aw",%progbits\n.balign 4096\n'
                            '.global diagnostic_media, diagnostic_media_end\ndiagnostic_media:\n'
                            f'.incbin "{work}/media.raw.link"\ndiagnostic_media_end:\n')
        blocks = ['blkmap','blkmap_helper']
        for part in blocks:
            compile_object('drivers/block/.blk-uclass.o.cmd', SOURCE/f'drivers/block/{part}.c',
                           work/(part+'.o'), ('-DCONFIG_BLKMAP=1',))
        flags = ()
        if board_pe:
            aml = board_pe_objects(work, inputs)
            flags = ('-DMOCHA_SD_BOARD_PE', '-Werror')
        compile_object('common/.main.o.cmd', HERE/'sd_diagnostic.c', work/'diagnostic.o', flags)
        compile_object('arch/arm/lib/.crt0.o.cmd', assembly, work/'media.o')
        replace = str(OBJECTS/'windows.o')
        require(inputs.count(replace)==1, 'Physical board link does not contain its expected Windows entry')
        i = inputs.index(replace)
        inputs[i:i+1] = [str(work/(s+'.o')) for s in ('diagnostic', *blocks, 'media')]
        original_link(work, inputs, 'diagnostic')
        symbols = dict((parts[2], int(parts[0],16)) for line in run([
            USR/'bin/arm-linux-gnueabihf-nm','-n',work/'diagnostic.elf']).splitlines()
            if len(parts := line.split())==3)
        start = symbols['_start']
        low, high = (symbols[k] for k in ('diagnostic_media','diagnostic_media_end'))
        stack = symbols['winprobe_early_stack_top']
        require(start==0x80a00000 and high-low==size and low%4096==0 and
                (stack<=low or stack-0x40000>=high), 'Invalid media, entry, or early stack layout')
        code = work/'diagnostic.bin'
        amount = code.stat().st_size + dtb.stat().st_size
        header = bytearray(payload[:PAGE]); struct.pack_into('<I', header, 8, amount)
        raw_sha = sha(raw)
        with tempfile.NamedTemporaryFile(dir=output) as packed:
            packed.write(header)
            with code.open('rb') as stream:
                shutil.copyfileobj(stream, packed, MIB)
            packed.write(dtb.read_bytes()); packed.write(bytes(-amount%PAGE)); packed.flush()
            with mmap.mmap(packed.fileno(),0,access=mmap.ACCESS_READ) as data:
                disk_offset = PAGE+low-start
                require(hashlib.sha256(memoryview(data)[disk_offset:disk_offset+size]).hexdigest()==raw_sha and
                        data[PAGE+code.stat().st_size:PAGE+amount]==dtb.read_bytes(), 'Final firmware content mismatch')
            result = dict(firmware=name, image_bytes=packed.tell(), image_sha256=sha(Path(packed.name)),
                          self_check=record is None and not board_pe, baseline_sha256=BASE_SHA, disk_offset=disk_offset,
                          raw_bytes=size, raw_sha256=raw_sha, bootmgr_sha256=actual_manager,
                          dtb_sha256=sha(dtb), acpi_sha256=BOARD_DSDT_SHA if board_pe else sha(OBJECTS/'sdmmc3.aml'))
            if board_pe:
                result.update(board_pe_record(data_path=Path(packed.name), symbols=symbols, code=code,
                                              dtb=dtb, aml=aml, disk_info=disk_info, size=size))
            with tempfile.NamedTemporaryFile(mode='w',dir=output) as report:
                json.dump(result, report, indent=2); report.write('\n'); report.flush()
                os.link(packed.name,destination)
                try:
                    os.link(report.name,manifest)
                except OSError:
                    destination.unlink(); raise
        return result


def build(medium, output, record=None):
    print(json.dumps(_build(medium, output, record), indent=2))


def build_board_pe(raw: Path, output: Path) -> dict:
    """Publish the board Android-v0 image and manifest into output from a private GPT file."""
    return _build(raw.absolute(), output.resolve(), board_pe=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('medium', type=Path, help='GPT disk file (gzip for --record, raw for --self-test or --board-pe)')
    parser.add_argument('output', type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--record', type=Path, help='verified diagnostic medium record')
    mode.add_argument('--self-test', action='store_true')
    mode.add_argument('--board-pe', action='store_true', help='embed a private raw 15035 GPT for the Mocha SDPORT board')
    args = parser.parse_args()
    if args.board_pe:
        print(json.dumps(build_board_pe(args.medium, args.output), indent=2))
    else:
        build(args.medium.resolve(strict=True), args.output.resolve(), json.loads(args.record.read_text()) if args.record else None)
