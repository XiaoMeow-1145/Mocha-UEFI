#!/usr/bin/env python3
"""Build a temporary Mocha firmware that shows the actual Windows 15035 bug check parameters."""
import argparse
import json
import os
from pathlib import Path
import struct
import tempfile

from build_sd_diagnostic import (BASE, BASE_SHA, HERE, OBJECTS, PAGE, SOURCE, USR,
                                 compile_object, original_link, require, run, sha)

NAME = 'mocha15035-sd-crash-details-ramboot.img'
READ = 'long blk_read(struct udevice *dev, lbaint_t start, lbaint_t blkcnt, void *buf)'


def add_wp_pin_probe(work, inputs):
    """Reuse the Tegra driver's reset and observe the pin at ExitBootServices."""
    host = 'drivers/mmc/tegra_mmc.o'
    runtime = str(OBJECTS / 'efi_boottime.o')
    require(inputs.count(host) == 1 and inputs.count(runtime) == 1, 'Unknown board driver link')
    text = (SOURCE / 'drivers/mmc/tegra_mmc.c').read_text()
    anchor = '\t/* Set SD bus voltage & enable bus power */'
    require(text.count(anchor) == 1, 'Unknown Tegra reset completion')
    text = 'static int mocha_reset_completed;\n' + text.replace(anchor, '\tmocha_reset_completed = 1;\n' + anchor)
    text += '''
int mocha_sd_reset_for_wp(struct udevice *dev);
int mocha_sd_reset_for_wp(struct udevice *dev)
{
    int err;
    mocha_reset_completed = 0;
    err = tegra_mmc_init(dev);
    return err ? err : (mocha_reset_completed ? 0 : -ETIMEDOUT);
}
'''
    (work / 'host.c').write_text(text)
    compile_object('drivers/mmc/.tegra_mmc.o.cmd', work / 'host.c', work / 'host.o')
    inputs[inputs.index(host)] = str(work / 'host.o')
    text = (SOURCE / 'lib/efi_loader/efi_boottime.c').read_text()
    anchor = '\t/* Patch out unsupported runtime function */'
    require(text.count(anchor) == 1, 'Unknown ExitBootServices handoff')
    text = 'void mocha_sd_wp_at_ebs(void);\n' + text.replace(anchor, '\tmocha_sd_wp_at_ebs();\n' + anchor)
    (work / 'handoff.c').write_text(text)
    compile_object('lib/efi_loader/.efi_boottime.o.cmd', work / 'handoff.c', work / 'handoff.o')
    compile_object('common/.main.o.cmd', HERE / 'sd_wp_pin.c', work / 'wp-pin.o', ('-Werror',))
    i = inputs.index(runtime)
    inputs[i:i + 1] = [str(work / 'handoff.o'), str(work / 'wp-pin.o')]


def build(view, output, writable=False, wp_pin=False):
    reference = BASE / 'mocha15035-sd-windows-ramboot.img'
    require(sha(reference) == BASE_SHA, 'Unexpected reference board image')
    board = json.loads((BASE/'firmware.json').read_text())['images']['sd-windows']
    dtb = BASE / 'mocha-sdmmc3.dtb'
    require(sha(dtb)==board['dtb_sha256'], 'Unexpected board device tree')
    payload = reference.read_bytes()
    inputs = [line[5:] for line in (OBJECTS/'sd-windows.map').read_text().splitlines()
              if line.startswith('LOAD ') and line.endswith(('.o','.a'))]
    output.mkdir(parents=True, exist_ok=True)
    if wp_pin:
        writable = True
        image = output / 'mocha15035-sd-wp-pin-ramboot.img'
    else:
        image = output / ('mocha15035-sd-slot-write-ramboot.img' if writable else NAME)
    manifest = image.with_suffix('.json')
    require(not image.exists() and not manifest.exists(), 'Diagnostic firmware already exists')
    with tempfile.TemporaryDirectory(prefix='sd-crash-details-') as temp:
        work = Path(temp)
        original_link(work, inputs, 'baseline')
        require((work/'baseline.bin').read_bytes()==payload[PAGE:board['dtb_offset']], 'Reference reproduction failed')
        text = (SOURCE/'drivers/block/blk-uclass.c').read_text()
        require(text.count(READ)==1, 'Unknown board read routine')
        wrapper = '''
extern long sd_crash_read(struct udevice *, lbaint_t, lbaint_t, void *, long);
long blk_read(struct udevice *dev, lbaint_t start, lbaint_t blkcnt, void *buf)
{
    long actual = sd_original_read(dev, start, blkcnt, buf);
    return sd_crash_read(dev, start, blkcnt, buf, actual);
}
'''
        # Both raw and partition Block I/O call blk_read(). Wrapping a symbol at
        # link time would miss blk_dread() calls inside this same C translation unit.
        anchor = '\nlong blk_write('
        require(text.count(anchor)==1, 'Unknown end of original block read function')
        text = text.replace(READ, 'static '+READ.replace('blk_read','sd_original_read'))
        (work/'block.c').write_text(text.replace(anchor, '\n'+wrapper+anchor))
        target = 'drivers/block/blk-uclass.o'
        require(inputs.count(target)==1, 'Unexpected block input in board link')
        compile_object('drivers/block/.blk-uclass.o.cmd', work/'block.c', work/'block.o')
        compile_object('common/.main.o.cmd', HERE/'sd_crash_params.c', work/'crash.o', ('-I'+str(view),))
        i = inputs.index(target); inputs[i:i+1] = [str(work/'block.o'), str(work/'crash.o')]
        if writable:
            target = str(OBJECTS/'sd-windows.o')
            require(inputs.count(target) == 1, 'Unknown external SD board entry')
            flags = ['-DSTART_WINDOWS', '-I'+str(BASE), '-Werror']
            if wp_pin:
                add_wp_pin_probe(work, inputs)
                flags.append('-DMOCHA_SD_WP_PIN')
            compile_object('common/.main.o.cmd', HERE/'sd_writable.c', work/'sd-writable.o', flags)
            inputs[inputs.index(target)] = str(work/'sd-writable.o')
        original_link(work, inputs, 'details', ('start_windows',))
        code = (work/'details.bin').read_bytes()
        symbols = run([USR/'bin/arm-linux-gnueabihf-nm','-n',work/'details.elf'])
        for marker in ('__wrap_start_windows', 'sd_crash_read','__wrap_mmc_send_cmd','__wrap_blk_dwrite','__wrap_blk_derase'):
            require(any(line.endswith(' '+marker) for line in symbols.splitlines()), 'Missing '+marker)
        body = code+dtb.read_bytes()
        header = bytearray(payload[:PAGE]); struct.pack_into('<I', header, 8, len(body))
        packed = bytes(header)+body+bytes(-len(body)%PAGE)
        with tempfile.NamedTemporaryFile(dir=output) as tmp:
            tmp.write(packed); tmp.flush()
            proof = dict(firmware=image.name,image_bytes=len(packed),image_sha256=sha(Path(tmp.name)),
                         base_image_sha256=BASE_SHA,dtb_sha256=sha(dtb),sector_manifest_sha256=sha(view/'sector-manifest.json'),
                         view_header_sha256=sha(view/'crashcontrol_read_view.h'),
                         control={'DisplayParameters':1,'AutoReboot':0}, boot_source='physical-sdmmc3')
            if writable:
                require(' start_checked_sd' in symbols and 'SD SLOT WRITE / READ / RESTORE PASS'.encode() in code,
                        'Missing SD slot write check')
                proof['sd_write_check'] = dict(scratch_lba=2047, sector_bytes=512, restore_before_efi=True,
                                               expected_disk_sectors=122138624, windows_partitions=[1, 3],
                                               controller='0x700b0400', gpt_array_crc32='0466fb61')
            if wp_pin:
                for name in ('mocha_sd_reset_for_wp', 'mocha_sd_prepare_wp', 'mocha_sd_wp_at_ebs', 'mocha_sd_restore_wp'):
                    require(any(line.endswith(' ' + name) for line in symbols.splitlines()), 'Missing ' + name)
                proof['wp_input'] = dict(pin='PCC2', pinmux='0x700032ac', config_mask='0x3f', config='0x3a',
                                         gpio_cnf='0x6000d700', bit=2, present_state='0x700b0424', wp_bit=19,
                                         source_sha256=sha(HERE/'sd_wp_pin.c'), por_pad='0x38',
                                         i2s4_clock_gate='0x60006360[6]', idle_samples=5,
                                         checkpoints=['before', 'routed', 'host_reset', 'card_rescan', 'exit_boot_services'])
            with tempfile.NamedTemporaryFile(dir=output,mode='w') as record:
                json.dump(proof,record,indent=2); record.write('\n'); record.flush()
                os.link(tmp.name,image)
                try:
                    os.link(record.name,manifest)
                except OSError:
                    image.unlink(); raise
        print(json.dumps(proof,indent=2))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('view',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--check-slot-write', action='store_true',
                        help='verify and restore the external card scratch sector before Windows starts')
    parser.add_argument('--check-wp-pin', action='store_true',
                        help='test the high-impedance PCC2 SDMMC3 input, including controller reset and card write check')
    args = parser.parse_args()
    build(args.view.resolve(strict=True), args.output.resolve(), args.check_slot_write, args.check_wp_pin)
