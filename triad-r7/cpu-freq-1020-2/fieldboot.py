#!/usr/bin/python3 -B
"""Field launcher for the four-CPU desktop firmware that raises the CPU PLL to 1020 MHz (README.md): one `fastboot boot`, never flash.

--check   host only: image, packing receipt and link receipt match their pins; the image is not a held
          image (the two hashes here and every hash in ../EXPERIMENT-HOLDS.md) and none of the earlier
          images listed here. Does not run fastboot and does not touch any USB device.
--boot    ONLY after the owner has said "可以开始本次测试" in chat for THIS test (every earlier consent is
          used up). Requires --tf-inserted (the operator confirmed the changed Windows TF card is IN the
          slot: this firmware starts Windows from it) and --cold-start (fastboot was entered from power-off
          with the key combination, not by `adb reboot bootloader`).
          Checks, in order: exactly one device in fastboot mode, serial YOUR_SERIAL, product Mocha, the
          recorded bootloader version, the download limit; rechecks the image hash and the serial right
          before sending; then runs `fastboot -s YOUR_SERIAL boot <image>` once. No retry, no flash, erase or
          oem command. Writes a create-only receipt next to the other field receipts in triad-r7/.

The device steps are those of ../cpu-ap-desk4/fieldboot.py (2026-12-21 17:36); this file is generated from it.

This image is an ACTIVE AP-START experiment that starts the INSTALLED Windows on the TF card. Firmware:
../cpu-ap-win4's link (four CPUs in the RAM PE on 2026-12-21 16:45) with R6's card launcher instead of the
RAM-disk launcher. One call (r0 = 0x84000003, r1 = 0, r2 = 0x40000000); only if the trampoline is intact
and the call returned 0 are CPU1, CPU2 and CPU3 powered (PWRGATE_TOGGLE 0x109, 0x10a, 0x10b, once each);
each witnessed core gets a GICC row; then the Windows Boot Manager on the card starts.
The card was changed on 2026-12-21 17:19 (HalExtTegra2.dll and its key) WITHOUT a new backup, by the owner's
decision. The running desktop writes to the card; its drivers have never run on more than one CPU.
As in image 8337a01b: the ResetSystem service and the top-of-RAM release (memory 1.94 GB).
New in this image: cpufreq.c. Before the Boot Manager starts, with only CPU0 running, the firmware checks
nine things it reads (the PLL, the CPU clock source, PLLP, the CPU supply selectors); only if all are what
the board showed on 2026-12-21 does it move the CPU to PLLP, change PLLX from N 116 to N 170, wait for lock
and move the CPU back: 696 MHz becomes 1020 MHz. The supply voltage is not changed. No thermal protection.
The baseline is image 97b78adf (4 CPUs and 1.94 GB on the board). CPU1-3 are woken AFTER the change, at 1020 MHz:
that has not happened on the board before.
Pass: three numbers read from Windows: about 1.02 GHz, 4 CPUs, about 1.94 GB; touch works; the case does not get hot.
No change: a line "MCF state=2" or "state=3" stays 8 seconds and Windows still shows 696 MHz. Photograph it.
Fail: a hang at start-up, a black screen, a stop screen, programs crashing, ONE CPU, or the case clearly hot.
Stop conditions: the Windows logo for more than 5 minutes, a stop screen, a reset, a black screen, or the
case getting clearly hot: one photo, then hold power. Afterwards: boot Android normally as the recovery
check; if it does not boot, flash nothing.
"""
import argparse
import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRI = HERE.parent
ROOT = TRI.parent
OUT = ROOT / 'build/windows-triad-r7/tf-ap-desk4-freq1020-2'
IMAGE = OUT / 'mocha-tf-ap-desk4-freq1020-2.img'
IMAGE_BYTES = 1329152
RAMBOOT_SHA = '6c6d7b35a9779efab57ef0eac50639117e8121de0c0f1b6f2901a8b60f1ff7e7'
PINS = {
    IMAGE: 'e0d66e761545f0e574ddcbf373a26512e845e28fed1e1ac2c1d0005cd66b9f7a',
    OUT / 'verification.json': 'd327ea1ba140aba03e5e476228e89e6b3e1ebb974c439fc4adb0b44e9094ddc0',
    OUT / 'firmware.nm': 'dcee39595ed71f5ff3e7c262f35f52fcb9073e61997c11839a679241969e9596',
    HERE / 'receipt.json': '8a664eea19834428b027955c2141945d1ac100efa0dfd2dd155f28a0bbf05ce3',
    HERE / 'pack.py': '16f85e335c86ec3010a076f48faab2e1abc21611d072bbc7327f5a21c4bbba8c',
    HERE / 'cpufreq.c': '14331a584c63f884b3a258ee8e20dd5eb530190cd56310ef9f39f3e2a163ac42',
    TRI / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
    ROOT / 'desktop-boot/ramboot.py': RAMBOOT_SHA,     # fastboot helpers come from there
}
CARD_RECEIPT = TRI / '2026-12-21T171904+0800-card-halext-apply.json'
CARD_RECEIPT_SHA = 'd79ada946e55341950d521ce4d472206732c7c852fdba3e891ff9bb2a95effcd'
SERIAL, PRODUCT = 'YOUR_SERIAL', 'Mocha'
BOOTLOADER = 'tegra-19r15.1-android-4.4-98-gbf89846'
HELD = {'d99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e',
        '443166a374c471af0ff0f60fa7c9b061aa3e3308fe1197839c624fe1ddc365fb'}
EARLIER = {'97b78adf3cf5690f27a2fdf14946046edd8dce244b569b6cd69e45cdb9ea2767',   # release version 2: 4 CPUs and 1.94 GB, ran 12-22 01:04
           'c1e8ffde7ed7b69e549dba3bff12d22e9958d61fb05b3ba8d7b6308fdf128264',   # 1020 MHz on release version 1, never booted
           '480597d4905f9a61ddaf41540ef295b62dbe70d88097f86e344d336b636e39b0',   # the read-only probe, ran 12-21 23:17
           '8337a01b7a4b223178ec4743631b98d49749adcaff9b37d9ac3c0022936de613',   # plus top-of-RAM release, ran 12-21 22:37
           'b9475682318c882ca4dcb4841512e3fdff9eb3db9293cfee29e600695fce4cab',   # four CPUs and board reset, ran 12-21
           '3e8f5c7e5bdd7aeb92811a9d36a62da40ec067dc05a8a84d179368ee38183fd2',   # four-CPU desktop firmware, ran 12-21 17:36
           'c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c',   # R6 desktop firmware (one CPU)
           'f980543895c5d02653fce636310deec4ae6bd3937ff2feebc952afc85a502ee9',   # first desktop firmware
           'd449f7109f570d54d76557357c2a8b518cdde951a507281a2eb0faf19fbccc3e',   # four-CPU RAM PE, ran 12-21 16:45
           'a0b5958580b4d3e3a1a34e3aa09261859625eb7d9304b271fd5d885c4b849ab4',   # one CPU, Tegra timer, ran 12-21 00:15
           '976cf5e65876b7c05099a902d304f4570aa40220d0d882bff5434c2e5c4c49fb'}   # CPU1-3 test, ran 12-20 20:07


def need(ok, message):
    if not ok:
        raise SystemExit('STOP: ' + message)


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def host_check():
    for path, pin in PINS.items():
        need(path.is_file() and not path.is_symlink(), f'missing regular file {path}')
        need(pin is not None and sha(path) == pin, f'{path.name} does not match its pin')
    need(IMAGE_BYTES is not None and IMAGE.stat().st_size == IMAGE_BYTES, 'image size')
    holds = set(re.findall(r'\b[0-9a-f]{64}\b', (TRI / 'EXPERIMENT-HOLDS.md').read_text()))
    need(HELD <= holds and PINS[IMAGE] not in HELD | holds | EARLIER, 'held image or an earlier image')
    proof = json.loads((OUT / 'verification.json').read_text())
    need(proof['sha256'] == PINS[IMAGE] and proof['bytes'] == IMAGE_BYTES and proof['format'] == 'mocha-tf-ap-desk4-freq1020-2'
         and proof['acpi_root'] == ['FACP', 'APIC', 'CSRT', 'SSDT'] and not proof['gtdt_published']
         and proof['every_table_byte_identical_to_the_ram_pe_image']
         and proof['firmware_block_write_erase_return_zero'] and proof['power_only_if_iram_intact_and_r0_zero']
         and proof['not_a_held_image'] and proof['not_an_earlier_image']
         and set(proof['earlier_images']) == EARLIER and proof['link_receipt_sha256'] == PINS[HERE / 'receipt.json'],
         'packing receipt does not describe this image')
    link = json.loads((HERE / 'receipt.json').read_text())
    need(link['link']['raw_sha256'] == proof['raw_sha256'] and link['link']['added_to_baseline'] == ['cpufreq.o']
         and link['baseline']['mem_top_results_equal_on_this_link'] is True
         and proof['reset_service']['code_same_as_baseline_image']
         and proof['top_of_ram']['still_reserved_above'] == '0xfd300000'
         and proof['cpu_frequency']['to_hz'] == link['cpufreq']['to_hz'] == 1020000000
         and proof['cpu_frequency']['nothing_written_unless_nine_checks_hold']
         and len(link['emulation']) == 15 and link['emulation']['board as probed']['state'] == 1
         and sum(1 for c in link['emulation'].values() if c['state'] == 2 and c['writes'] == []) == 12,
         'link receipt is for another link')
    need(CARD_RECEIPT.is_file() and sha(CARD_RECEIPT) == CARD_RECEIPT_SHA, 'card receipt missing or changed')
    card = json.loads(CARD_RECEIPT.read_text())
    need(card['action'] == 'apply' and card['readback_after_unmount'] and
         card['after']['extension_file']['sha256'].startswith('9235e4b3') and
         all(v['key'] for v in card['after']['extension_database'].values()), 'the card receipt is not a completed apply')
    return dict(path=str(IMAGE.relative_to(ROOT)), bytes=IMAGE_BYTES, sha256=PINS[IMAGE],
                build_receipt_sha256=PINS[OUT / 'verification.json'], link_receipt_sha256=PINS[HERE / 'receipt.json'])


def ramboot():
    return load('mocha_ramboot_helpers', ROOT / 'desktop-boot/ramboot.py')


def fastboot_serials(rb):
    rows = [line.split() for line in rb.query('devices').splitlines()]
    return [r[0] for r in rows if len(r) >= 2 and r[1] == 'fastboot']


def boot(image):
    rb = ramboot()
    start = dt.datetime.now().astimezone()
    serials = fastboot_serials(rb)
    need(serials == [SERIAL], f'expected only {SERIAL} in fastboot mode, found {serials}')
    product = rb.variable(SERIAL, 'product')
    need(product == PRODUCT, f'product {product}')
    bootloader = rb.variable(SERIAL, 'version-bootloader')
    need(bootloader == BOOTLOADER, f'bootloader {bootloader}')
    limit = int(rb.variable(SERIAL, 'max-download-size'), 0)
    need(limit >= IMAGE_BYTES, f'download limit {limit}')
    need(sha(IMAGE) == image['sha256'], 'image changed after the host check')
    need(fastboot_serials(rb) == [SERIAL], 'device list changed right before sending')
    command = ['fastboot', '-s', SERIAL, 'boot', str(IMAGE)]
    try:
        r = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=90)
        output, code, timed_out = r.stdout or '', r.returncode, False
    except subprocess.TimeoutExpired as exc:
        output = exc.output.decode(errors='replace') if isinstance(exc.output, bytes) else (exc.output or '')
        code, timed_out = None, True
    status = rb.transfer_status(output)
    end = dt.datetime.now().astimezone()
    receipt = dict(
        kind='physical-fastboot-ram-boot-acknowledgement',
        host_start=start.isoformat(timespec='seconds'), host_end=end.isoformat(timespec='seconds'),
        preflight=dict(serial=SERIAL, product=product, bootloader=bootloader, fastboot_targets=1,
                       max_download_bytes=limit, same_serial_rechecked_immediately_before_send=True,
                       original_tf='Operator confirmed the changed Windows TF card (HalExtTegra2.dll and key added 2026-12-21 17:19, '
                                   'no new backup by the owner\'s decision) is IN the slot for this boot.',
                       entry='Operator confirmed fastboot was entered from power-off with the key combination.'),
        host_image=dict(path='../' + image['path'], bytes=image['bytes'], sha256=image['sha256'],
                        media_audit='../' + str((OUT / 'verification.json').relative_to(ROOT)),
                        media_audit_sha256=image['build_receipt_sha256'],
                        link_receipt='cpu-freq-1020-2/receipt.json', link_receipt_sha256=image['link_receipt_sha256']),
        action=dict(command=f'fastboot -s {SERIAL} boot <verified host image>', host_invocations=1,
                    exit_code=code, timed_out=timed_out, observed_lines=output.strip().splitlines(),
                    sending_acknowledged=status['sending_okay'], booting_acknowledged=status['booting_okay']),
        card=dict(receipt=CARD_RECEIPT.name, receipt_sha256=CARD_RECEIPT_SHA),
        field_observation=dict(goal='Three numbers read from Windows: CPU speed (about 1.02 GHz or still 696 MHz), '
                                    'CPU count (expect 4), memory (expect about 1.94 GB). Touch, a few minutes of '
                                    'use, how warm the case gets. A photo of any line starting with MCF that '
                                    'stays on screen. Criteria: cpu-freq-1020-2/README.md.',
                               capture='operator photo', status='awaiting photo', last_line=None,
                               transcription=None, verdict=None))
    name = TRI / (start.strftime('%Y-%m-%dT%H%M%S%z') + '-ap-desk4-freq1020-2-boot.json')
    with name.open('x') as f:
        json.dump(receipt, f, ensure_ascii=False, indent=1)
        f.write('\n')
    print(output.strip())
    print('receipt', name.relative_to(ROOT))
    need(not timed_out and code == 0 and status['acknowledged'], 'fastboot did not acknowledge; look at the screen')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--boot', action='store_true')
    ap.add_argument('--tf-inserted', action='store_true', help='operator confirmed: the changed Windows TF is in the slot')
    ap.add_argument('--cold-start', action='store_true',
                    help='operator confirmed: fastboot entered from power-off with the key combination')
    args = ap.parse_args()
    image = host_check()
    if args.check:
        print('host check OK: %s, %d bytes, sha256 %s' % (image['path'], image['bytes'], image['sha256']))
        print('no device was queried')
        return
    need(args.tf_inserted, 'confirm that the changed Windows TF card is in the slot (--tf-inserted)')
    need(args.cold_start, 'confirm that fastboot was entered from power-off, not by adb (--cold-start)')
    boot(image)


if __name__ == '__main__':
    main()
