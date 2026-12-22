#!/usr/bin/python3 -B
"""Field launcher for the CPU1-3 CNTFRQ witness test image (../cpu-ap-win4/PLAN.md,
stage 2.5): one `fastboot boot`, never flash.

--check   host only: image, packing receipt, link receipt and packed replay
          receipt match their pins; the image is not a held image (the two
          hashes here and every hash in ../EXPERIMENT-HOLDS.md) and none of
          the earlier AP images (the four of December 13, the packed CPU1
          IRAM-entry test, the PSCI-form call probe of December 19, the two
          that ran on December 20). Does not run fastboot and does not touch
          any USB device.
--boot    ONLY after the owner has said "可以开始本次测试" in chat for THIS test
          (the CNTFRQ witness test; every earlier consent is used up).
          Requires --tf-removed (the operator confirmed the original TF card is
          out and the slot is empty) and --cold-start (the operator confirmed
          fastboot was entered from power-off with the key combination, not by
          `adb reboot bootloader`: the 18:37 run of 2026-12-19).
          Checks, in order: exactly one device in fastboot mode, serial
          YOUR_SERIAL, product Mocha, the recorded bootloader version, the
          download limit; rechecks the image hash and the serial right before
          sending; then runs `fastboot -s YOUR_SERIAL boot <image>` once. No
          retry, no flash, erase or oem command. Writes a create-only receipt
          next to the other field receipts in triad-r7/.

The device steps are those of ../cpu-ap-psci03g/fieldboot.py (2026-12-20).
THIS IMAGE POWERS CPU1, CPU2 AND CPU3 if the trampoline is intact and the call
(0x84000003, 0, 0x40000000, 0) returns r0 = 0: PWRGATE_TOGGLE 0x109, 0x10a,
0x10b, once each (an active AP-start experiment, ../EXPERIMENT-HOLDS.md). It
reads CNTFRQ on each core and writes it nowhere. It does not start Windows;
the GICC lines are shown on the screen only. The screen stops at
"Mocha R7 | CNTFRQ test done | Windows will not start | hold power to turn off";
the operator takes one photo, then holds power to turn it off. Stop conditions:
the screen stays on one line for more than 30 seconds without the tail line,
an exception, a reset or a garbled screen: one photo, then hold power (IRAM
keeps the trampoline until power-off). Afterwards (../cpu-ap-win4/PLAN.md §6,
§7): boot Android normally as the recovery check; if it does not boot, flash
nothing.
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
OUT = ROOT / 'build/windows-triad-r7/ram-ap-cntfrq3-1'
IMAGE = OUT / 'mocha-triad-ap-cntfrq3-1.img'
IMAGE_BYTES = 269524992
RAMBOOT_SHA = '6c6d7b35a9779efab57ef0eac50639117e8121de0c0f1b6f2901a8b60f1ff7e7'
PINS = {
    IMAGE: '000796e6bfc0bef96776adefee6685be79bb72fb72eccbb63521479e92de95a5',
    OUT / 'verification.json': 'c504fa0115ab908a8db961d212e9b40c63f9f5287ff6b52ed14bd6db41418ca9',
    OUT / 'firmware.nm': 'ea55deac9de017cbda3b6f72a95692693878404e7e106905e6bd877a529510d0',
    HERE / 'replay.json': 'ea7e3edcfbc819c9f9e6812c915f98ad68ff4fa98eccb7a1f63af59b795132e5',
    HERE / 'receipt.json': '9d935a598b6135bede00e46a9bc84a7cdf1d0d1103b2dae9beb985d45589ff58',
    TRI / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
    ROOT / 'desktop-boot/ramboot.py': RAMBOOT_SHA,     # fastboot helpers come from there
}
RESIDENT_V2 = '1876cb4c4db1234a8b6d9d2b141345853d3ec02d3b138c03e24e78967c74dd68'   # ../cpu-ap-cntfrq/receipt.json
SERIAL, PRODUCT = 'YOUR_SERIAL', 'Mocha'
BOOTLOADER = 'tegra-19r15.1-android-4.4-98-gbf89846'
HELD = {'d99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e',
        '443166a374c471af0ff0f60fa7c9b061aa3e3308fe1197839c624fe1ddc365fb'}
EARLIER = {'32dd1f18c18aeb20b3748853a42298c2ed5bd053d4552cae63ed07147f1a8061',   # gate image, ran 2026-12-13 12:18
           'c6269e5d8b82594b61297dc366fea171f56886d7294d0aceebcfd15a63239c1b',   # SMC return probe, ran 13:37
           '40e9c18b8c50bb984014b695e1a531b5b9ca2ceb349628d914355f557020fc39',   # SMC argument probe, ran 14:33
           'b776910ca5b882c6990dbfd944ecb76e6b636c4997f09176d28febd8c2ff5430',   # SMC public-caller probe, ran 23:52
           '232fe0719e5144b7b07b2d25e116a6f31a2a2d43c6b2208f4efbea7ac8a1160c',   # CPU1 IRAM-entry test, packed only
           '812bb65471f01b38ac87cf4fdb893891e5ee3b8fbae0f50bf58996b5508eeca4',   # PSCI-form call probe, ran 2026-12-19
           '360f861beda6441869f400b89277a9d982f4a29557bbe7cfd3eed77a72a2d474',   # gated CPU1 test, ran 2026-12-20 19:06
           '976cf5e65876b7c05099a902d304f4570aa40220d0d882bff5434c2e5c4c49fb'}   # CPU1-3 test, ran 2026-12-20 20:07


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
    need(proof['sha256'] == PINS[IMAGE] and proof['bytes'] == IMAGE_BYTES and proof['ap_launch_linked']
         and proof['iram_record_linked'] and proof['one_call']
         and proof['call_registers'] == 'r0=0x84000003 r1=0 r2=0x40000000 r3-r7=0'
         and proof['cores_configured'] == ['CPU1', 'CPU2', 'CPU3']
         and proof['cores_powered_at_most'] == ['CPU1', 'CPU2', 'CPU3'] and proof['four_gicc_shown_on_screen_only']
         and proof['power_only_if_iram_intact_and_r0_zero'] and proof['active_ap_start_experiment']
         and proof['pmc_writes_at_most'] == ['PWRGATE_TOGGLE 0x109', 'PWRGATE_TOGGLE 0x10a', 'PWRGATE_TOGGLE 0x10b']
         and not proof['trampoline_changes_cpu_state'] and not proof['mp_query_linked']
         and proof['physical_block_write_erase_return_zero'] and not proof['windows_started']
         and proof['observer_stops_in_wfi_loop'] and proof['not_a_held_image']
         and proof['not_an_earlier_image'] and set(proof['earlier_images']) == EARLIER
         and proof['link_receipt_sha256'] == PINS[HERE / 'receipt.json']
         and proof['format'] == 'mocha-ap-cntfrq3-1' and proof['cntfrq']['read_only']
         and proof['cntfrq']['cntfrq_writes_added'] == 0 and proof['cntfrq']['resident_v2_linked']
         and proof['cntfrq']['gate_v2_linked']
         and proof['images']['resident_sha256'] == RESIDENT_V2,
         'packing receipt does not describe this image')
    replay = json.loads((HERE / 'replay.json').read_text())
    need(replay['image']['sha256'] == PINS[IMAGE] and replay['equal_to_link_receipt']
         and replay['code_and_data_equal_to_link'], 'replay receipt is for another image')
    return dict(path=str(IMAGE.relative_to(ROOT)), bytes=IMAGE_BYTES, sha256=PINS[IMAGE],
                build_receipt_sha256=PINS[OUT / 'verification.json'],
                replay_receipt_sha256=PINS[HERE / 'replay.json'], link_receipt_sha256=PINS[HERE / 'receipt.json'])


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
                       original_tf='Operator confirmed original Windows TF removed and slot empty for this boot.',
                       entry='Operator confirmed fastboot was entered from power-off with the key combination.'),
        host_image=dict(path='../' + image['path'], bytes=image['bytes'], sha256=image['sha256'],
                        media_audit='../' + str((OUT / 'verification.json').relative_to(ROOT)),
                        media_audit_sha256=image['build_receipt_sha256'],
                        link_receipt='cpu-ap-cntfrq3/receipt.json', link_receipt_sha256=image['link_receipt_sha256'],
                        replay='cpu-ap-cntfrq3/replay.json', replay_sha256=image['replay_receipt_sha256']),
        action=dict(command=f'fastboot -s {SERIAL} boot <verified host image>', host_invocations=1,
                    exit_code=code, timed_out=timed_out, observed_lines=output.strip().splitlines(),
                    sending_acknowledged=status['sending_okay'], booting_acknowledged=status['booting_okay']),
        field_observation=dict(goal='One photo from the first WINPROBE line to the stop line; then power off, '
                                    'then boot Android as the recovery check. Judge with '
                                    'cpu-ap-cntfrq3/replay.py --judge (cpu-ap-win4/PLAN.md §3).',
                               capture='operator photo', status='awaiting photo', last_line=None,
                               transcription=None, verdict=None))
    name = TRI / (start.strftime('%Y-%m-%dT%H%M%S%z') + '-ap-cntfrq3-1-boot.json')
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
    ap.add_argument('--tf-removed', action='store_true', help='operator confirmed: original TF out, slot empty')
    ap.add_argument('--cold-start', action='store_true',
                    help='operator confirmed: fastboot entered from power-off with the key combination')
    args = ap.parse_args()
    image = host_check()
    if args.check:
        print('host check OK: %s, %d bytes, sha256 %s' % (image['path'], image['bytes'], image['sha256']))
        print('no device was queried')
        return
    need(args.tf_removed, 'confirm that the original TF card is out (--tf-removed)')
    need(args.cold_start, 'confirm that fastboot was entered from power-off, not by adb (--cold-start)')
    boot(image)


if __name__ == '__main__':
    main()
