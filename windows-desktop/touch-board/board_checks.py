"""Check the actual linked ARM firmware, board namespace and retained boot policies."""
import re
import struct
import subprocess
import sys

from build_sd_diagnostic import ENV, PAGE, ROOT, USR, WRAP, require, run
from build_sdport_firmware import DRIVER, EXPANDED_NODE
from board_namespace import IASL


def verify(work, mode, symbols, binary, joined, revision=None):
    env = dict(ENV, PYTHONDONTWRITEBYTECODE='1', PYTHONPATH=str(USR / 'lib/python3/dist-packages'))
    audit = subprocess.check_output([sys.executable, '-B', ROOT / 'touch-efi/tests/audit.py', work], env=env, text=True).strip()
    require(audit.startswith('PASS ARM32 resident'), 'Resident object audit failed')
    start = symbols['_start']
    def linked(name, count):
        with binary.open('rb') as f:
            f.seek(symbols[name] - start)
            return f.read(count)
    require(linked('cpu_aml', len(joined) - 36) == joined[36:], 'Compiled DSDT body mismatch')
    for symbol in ('__wrap_blk_dwrite', '__wrap_blk_derase'):
        require(linked(symbol, 8) == struct.pack('<II', 0xe3a00000, 0xe12fff1e), 'Physical block writer changed')
    require(linked('efi_reset_system', 4) == struct.pack('<I', 0xe12fff1e), 'Board post-EBS reset behavior changed')
    require(all('__wrap_' + name in symbols for name in WRAP) and
            not {'start_checked_sd','mocha_touch_boot_ready','probe_write','mocha_sd_prepare_wp','legacy_card_main_loop'} & symbols.keys(),
            'Unexpected card, reset, or ACPI probe path')
    entry = '__wrap_main_loop' if mode == 'winpe' else 'start_windows'
    dispatch = 'do_bootefi_exec' if mode == 'winpe' else '__wrap_do_bootefi_exec'
    chain = {entry: ['efi_init_obj_list', 'efi_install_fdt', 'winprobe_install_acpi',
                     *(['blkmap_create_ramdisk'] if mode == 'winpe' else []), 'efi_dp_from_name', 'efi_load_image',
                     'efi_handle_protocol', 'efi_disk_get_device_name', dispatch],
             'efi_init_obj_list': ['efi_init_variables', 'mocha_touch_init'],
             'mocha_touch_init': ['mocha_touch_platform_init', 'mocha_touch_decoder_init'],
             'mocha_touch_decoder_init': ['mocha_touch_boot_xfer', 'mocha_touch_platform_seal'],
             'efi_exit_boot_services': ['efi_variables_boot_exit_notify', 'efi_runtime_detach'],
             'efi_get_variable': ['mocha_touch_lookup', 'mocha_touch_get'],
             'efi_get_variable_runtime': ['mocha_touch_lookup', 'mocha_touch_get'],
             'efi_set_variable': ['mocha_touch_lookup'], 'efi_set_variable_runtime': ['mocha_touch_lookup'],
             'mocha_touch_get': ['mocha_touch_poll'], 'mocha_touch_poll': ['mocha_touch_irq', 'mocha_touch_xfer'],
             'winprobe_set_virtual_address_map': ['mocha_touch_virtual_map'],
             'winprobe_install_acpi': ['winacpi_header', 'efi_install_configuration_table']}
    if mode == 'desktop':
        require('diagnostic_media' not in symbols, 'Unexpected embedded PE payload')
        chain.update({'__wrap_main_loop':['start_windows'], dispatch:['mocha_boot_logo_begin','do_bootefi_exec','mocha_boot_logo_end']})
        from prepare_pixels import BITMAP, BITMAP_SHA256
        bitmap = BITMAP.read_bytes()
        require(linked('boot_logo_bitmap', len(bitmap)) == bitmap, 'Portrait logo changed')
        with binary.open('rb') as f:
            code = f.read()
        require(EXPANDED_NODE in code and r'\EFI\BOOT\BOOTARM.EFI'.encode('utf-16le') in code, 'Physical ESP device path mismatch')
    else:
        chain[entry][:0] = ['uclass_get_device_by_ofnode', 'mmc_get_mmc_dev']
        require('start_windows' not in symbols and 'boot_logo_bitmap' not in symbols, 'RAM PE boot target changed')
    for caller, expected in chain.items():
        asm = run([USR / 'bin/arm-linux-gnueabihf-objdump', '--disassemble=' + caller, work / 'firmware.elf'])
        labels = ['<' + name + '>' for name in expected]
        require(all(label in asm for label in labels), f'{caller} missing call targets {expected}')
        if caller in (entry, dispatch, 'efi_init_obj_list', 'efi_exit_boot_services'):
            pos = [asm.index(label) for label in labels]
            require(pos == sorted(pos), f'Unexpected call order in {caller}')
    sys.path.insert(0, str(USR / 'lib/python3/dist-packages'))
    sys.path.insert(0, str(DRIVER))
    from test_driver import aml_tests
    from runtime_check import verify as execute_runtime
    count = aml_tests(work)
    require(count == 7, 'Missing SD AML behavior cases')
    cmd = ';'.join('evaluate \\_SB.MTCH.' + key for key in ('_HID','_UID','_STA'))
    evaluated = subprocess.check_output([IASL.with_name('acpiexec'), '-b', cmd, work / 'SDC3.aml'], stderr=subprocess.STDOUT, text=True)
    require('[String] Length 08 = "MCHA0001"' in evaluated and
            [int(x, 16) for x in re.findall(r'\[Integer\] = ([0-9A-F]+)', evaluated)] == [0, 15], 'ACPI MTCH not always present')
    return dict(resident_audit=audit, linked_call_edges=chain, wire_runtime=execute_runtime(binary, symbols, revision),
                board_sd_aml_cases=count, acpi_touch={'_HID':'MCHA0001', '_UID':0, '_STA':15, 'table':'DSDT'},
                linked_dsdt_body_offset=PAGE + symbols['cpu_aml'] - start,
                sd_cid='XCID' if mode == 'winpe' else '_CID', efi_physical_block_write_erase_return=0,
                post_ebs_reset='bx lr', boot_target='blkmap RAM GPT/ESP' if mode == 'winpe' else 'physical MMC GPT partition 1 FAT32 ESP',
                portrait_bgrt_bitmap_sha256=BITMAP_SHA256 if mode == 'desktop' else None)
