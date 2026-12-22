#!/usr/bin/python3 -B
"""Field launcher for the four-CPU Windows candidate (README.md, PLAN-HALEXT.md stage B): one
`fastboot boot`, never flash.

--check   host only: image, packing receipt and link receipt match their pins; the image is not a
          held image (the two hashes here and every hash in ../EXPERIMENT-HOLDS.md) and none of the
          earlier images listed here. Does not run fastboot and does not touch any USB device.
--boot    ONLY after the owner has said "可以开始本次测试" in chat for THIS test (every earlier
          consent is used up). Requires --tf-removed (the operator confirmed the original TF card is
          out and the slot is empty) and --cold-start (the operator confirmed fastboot was entered
          from power-off with the key combination, not by `adb reboot bootloader`).
          Checks, in order: exactly one device in fastboot mode, serial YOUR_SERIAL, product Mocha, the
          recorded bootloader version, the download limit; rechecks the image hash and the serial
          right before sending; then runs `fastboot -s YOUR_SERIAL boot <image>` once. No retry, no
          flash, erase or oem command. Writes a create-only receipt next to the other field receipts
          in triad-r7/.

The device steps are those of ../timer-halext-board/fieldboot.py (2026-12-21 00:15).

This image is an ACTIVE AP-START experiment that also starts Windows (../EXPERIMENT-HOLDS.md,
PLAN-HALEXT.md stage B). Firmware: ../cpu-ap-psci03g's AP link (ran 2026-12-20 20:07) with a CSRT instead
of the GTDT, the MADT header's Local Interrupt Controller Address filled in, and the normal launcher.
One call (r0 = 0x84000003, r1 = 0, r2 = 0x40000000); only if the trampoline is intact and the call
returned 0 are CPU1, CPU2 and CPU3 powered (PWRGATE_TOGGLE 0x109, 0x10a, 0x10b, once each); each witnessed
core gets a GICC row; then Windows 15035 PE starts from the Tegra-timer RAM disk.
Pass: the Mocha PE menu appears and "1 CPU cores" shows 4 active logical cores, each affinity run passes.
Stop conditions: the Windows logo for more than 3 minutes, a stop screen, a reset, a black screen, or the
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
OUT = ROOT / 'build/windows-triad-r7/ram-ap-win4-halext-1'
IMAGE = OUT / 'mocha-triad-ap-win4-halext-1.img'
IMAGE_BYTES = 269524992
RAMBOOT_SHA = '6c6d7b35a9779efab57ef0eac50639117e8121de0c0f1b6f2901a8b60f1ff7e7'
PINS = {
    IMAGE: 'd449f7109f570d54d76557357c2a8b518cdde951a507281a2eb0faf19fbccc3e',
    OUT / 'verification.json': 'bf691425b4fde18e66581c8c326d5a4d5b9a2682321803f555e2b02813f7b659',
    OUT / 'firmware.nm': 'a8a66d3211d16b64b3e7e602750745c959388b220b756d85f5dde910074f945a',
    HERE / 'receipt.json': '9061bb03793c335e9d427cad55dc8e718196929c53f26b25e9f2ae8bebbfb4d6',
    HERE / 'pack.py': '00e3b4fec35c6534551ffb7d4e978b5f889633ba67a48d3b3774b3d3181092ff',
    TRI / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
    ROOT / 'desktop-boot/ramboot.py': RAMBOOT_SHA,     # fastboot helpers come from there
}
MEDIA_GPT = '40946db4ebdba0f64a78cf0101ff8cce8ce57be5aa2f64f0f48668b7a46c274e'
SERIAL, PRODUCT = 'YOUR_SERIAL', 'Mocha'
BOOTLOADER = 'tegra-19r15.1-android-4.4-98-gbf89846'
HELD = {'d99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e',
        '443166a374c471af0ff0f60fa7c9b061aa3e3308fe1197839c624fe1ddc365fb'}
EARLIER = {'07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b',   # the baseline, ran 12-05 and 12-07
           '718ad9c168f1756993665a41f25f6f14e1b4e21549359e0e13427976a63031cb',   # passive PE1, ran 12-02
           '000796e6bfc0bef96776adefee6685be79bb72fb72eccbb63521479e92de95a5',   # CNTFRQ witness test, ran 12-20 22:24
           '976cf5e65876b7c05099a902d304f4570aa40220d0d882bff5434c2e5c4c49fb',   # CPU1-3 test, ran 12-20 20:07
           '360f861beda6441869f400b89277a9d982f4a29557bbe7cfd3eed77a72a2d474',   # gated CPU1 test, ran 12-20 19:06
           'a0b5958580b4d3e3a1a34e3aa09261859625eb7d9304b271fd5d885c4b849ab4'}   # one CPU, Tegra timer, ran 12-21 00:15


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
    need(proof['sha256'] == PINS[IMAGE] and proof['bytes'] == IMAGE_BYTES and proof['format'] == 'mocha-ap-win4-halext-1'
         and proof['acpi_root'] == ['FACP', 'APIC', 'CSRT', 'SSDT'] and not proof['gtdt_published']
         and proof['madt_local_interrupt_controller_address'] == '0x50042000'
         and proof['physical_block_write_erase_return_zero'] and proof['power_only_if_iram_intact_and_r0_zero']
         and proof['parts']['media_sha256'] == MEDIA_GPT and proof['not_a_held_image'] and proof['not_an_earlier_image']
         and set(proof['earlier_images']) == EARLIER and proof['link_receipt_sha256'] == PINS[HERE / 'receipt.json'],
         'packing receipt does not describe this image')
    link = json.loads((HERE / 'receipt.json').read_text())
    need(link['exterior']['prefix'] == proof['parts']['prefix'] and link['exterior']['suffix'] == proof['parts']['suffix']
         and link['media']['gpt_sha256'] == proof['parts']['media_sha256']
         and link['publisher_replay']['equal_to_psci03g'] and len(link['mutations']) == 5,
         'link receipt is for other parts')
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
                       original_tf='Operator confirmed original Windows TF removed and slot empty for this boot.',
                       entry='Operator confirmed fastboot was entered from power-off with the key combination.'),
        host_image=dict(path='../' + image['path'], bytes=image['bytes'], sha256=image['sha256'],
                        media_audit='../' + str((OUT / 'verification.json').relative_to(ROOT)),
                        media_audit_sha256=image['build_receipt_sha256'],
                        link_receipt='cpu-ap-win4/receipt.json', link_receipt_sha256=image['link_receipt_sha256']),
        action=dict(command=f'fastboot -s {SERIAL} boot <verified host image>', host_invocations=1,
                    exit_code=code, timed_out=timed_out, observed_lines=output.strip().splitlines(),
                    sending_acknowledged=status['sending_okay'], booting_acknowledged=status['booting_okay']),
        field_observation=dict(goal='Photos of the WINPROBE CPU and GICC lines if they can be caught, of the Mocha PE '
                                    'menu and of every page of "1 CPU cores"; or one photo of where it stopped. '
                                    'Then power off, then boot Android as the recovery check. '
                                    'Criteria: cpu-ap-win4/PLAN-HALEXT.md sections 4.2-4.4.',
                               capture='operator photo', status='awaiting photo', last_line=None,
                               transcription=None, verdict=None))
    name = TRI / (start.strftime('%Y-%m-%dT%H%M%S%z') + '-ap-win4-halext-1-boot.json')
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
