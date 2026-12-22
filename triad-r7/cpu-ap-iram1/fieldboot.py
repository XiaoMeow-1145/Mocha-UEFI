#!/usr/bin/python3 -B
"""Field launcher for the CPU1 IRAM-entry test image (PLAN.md §11): one `fastboot boot`, never flash.

--check   host only: image, packing receipt, link receipt and packed replay
          receipt match their pins; the image is not a held image (the two
          hashes here and every hash in ../EXPERIMENT-HOLDS.md), none of the
          three images that ran on December 13 (12:18 gate image, 13:37 SMC
          return probe, 14:33 SMC argument probe) and not the packed SMC
          public-caller probe. Also reports whether the precondition below is
          met. Does not run fastboot and does not touch any USB device.
--boot    ONLY after the owner has said "可以开始本次测试" in chat for THIS test
          (the CPU1 IRAM-entry test; every earlier consent is used up), and
          only if the precondition is met: exactly one
          ../*-ap-smcpub-probe-1-field.json field record, whose transcription
          (hash as recorded) ../cpu-ap-smcpub/replay.py (pinned) judges
          MEASURED with row P1 or P2 (PLAN.md §1). Requires --tf-removed (the
          operator confirmed the original TF card is out and the slot is
          empty). Checks, in order: exactly one device in fastboot mode, serial
          YOUR_SERIAL, product Mocha, the recorded bootloader version, the download
          limit; rechecks the image hash and the serial right before sending;
          then runs `fastboot -s YOUR_SERIAL boot <image>` once. No retry, no
          flash, erase or oem command. Writes a create-only receipt next to the
          other field receipts in triad-r7/.

The device steps are those of ../cpu-ap-smcpub/fieldboot.py; only the image,
its receipts, the precondition and the receipt name differ. This image does
not start Windows. It may power CPU1 (only if the call returns 0 and IRAM is
unchanged after it); CPU1 then waits in its parking page or holds in WFI. The
screen stops at "Mocha R7 | CPU1 test done | Windows will not start | hold
power to turn off"; the operator takes one photo, then holds power to turn it
off. Stop conditions (PLAN.md §6): the screen stays on one line for more than
30 seconds without the tail line, an exception, a reset or a garbled screen:
one photo, then hold power.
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
OUT = ROOT / 'build/windows-triad-r7/ram-ap-iram1-cpu1-1'
IMAGE = OUT / 'mocha-triad-ap-iram1-cpu1-1.img'
IMAGE_BYTES = 269524992
RAMBOOT_SHA = '6c6d7b35a9779efab57ef0eac50639117e8121de0c0f1b6f2901a8b60f1ff7e7'
SMCPUB_REPLAY = TRI / 'cpu-ap-smcpub/replay.py'
PINS = {
    IMAGE: '232fe0719e5144b7b07b2d25e116a6f31a2a2d43c6b2208f4efbea7ac8a1160c',
    OUT / 'verification.json': 'da9c9389930b24d8e4462538f3b94212afc911c1bb094f752cd79bd4e38a987f',
    OUT / 'firmware.nm': 'e7b7153c3bffb1711b116395baca663743395db12b67ca9994fcc1234dd20ee7',
    HERE / 'replay.json': 'd8ea166c9c4d5ece44055e9e8c3d636878fd102defaf43f515e52c9cca5bb10c',
    HERE / 'receipt.json': '80ff4cc0bce296c4da14d3cff0e495d82173f672d4afee0dfe8b5d4e164c5473',
    TRI / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
    SMCPUB_REPLAY: '0f3854d8b520dc2350e15d0af50186831502931472a01bccecbff60b40133f98',
    ROOT / 'desktop-boot/ramboot.py': RAMBOOT_SHA,     # fastboot helpers come from there
}
SERIAL, PRODUCT = 'YOUR_SERIAL', 'Mocha'
BOOTLOADER = 'tegra-19r15.1-android-4.4-98-gbf89846'
HELD = {'d99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e',
        '443166a374c471af0ff0f60fa7c9b061aa3e3308fe1197839c624fe1ddc365fb'}
EARLIER = {'32dd1f18c18aeb20b3748853a42298c2ed5bd053d4552cae63ed07147f1a8061',   # gate image, ran 2026-12-13 12:18
           'c6269e5d8b82594b61297dc366fea171f56886d7294d0aceebcfd15a63239c1b',   # SMC return probe, ran 13:37
           '40e9c18b8c50bb984014b695e1a531b5b9ca2ceb349628d914355f557020fc39',   # SMC argument probe, ran 14:33
           'b776910ca5b882c6990dbfd944ecb76e6b636c4997f09176d28febd8c2ff5430'}   # SMC public-caller probe, packed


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
         and proof['iram_record_linked'] and proof['one_registration_call']
         and proof['registered_address'] == '0x40000000' and proof['r3_to_r7_zero']
         and proof['cores_configured'] == ['CPU1'] and proof['power_only_if_call_returns_0_and_iram_unchanged']
         and not proof['trampoline_changes_cpu_state'] and not proof['mp_query_linked']
         and proof['physical_block_write_erase_return_zero'] and not proof['windows_started']
         and proof['observer_stops_in_wfi_loop'] and proof['not_a_held_image']
         and proof['not_an_earlier_image'] and set(proof['earlier_images']) == EARLIER
         and proof['link_receipt_sha256'] == PINS[HERE / 'receipt.json'],
         'packing receipt does not describe this image')
    replay = json.loads((HERE / 'replay.json').read_text())
    need(replay['image']['sha256'] == PINS[IMAGE] and replay['equal_to_link_receipt']
         and replay['code_and_data_equal_to_link'], 'replay receipt is for another image')
    return dict(path=str(IMAGE.relative_to(ROOT)), bytes=IMAGE_BYTES, sha256=PINS[IMAGE],
                build_receipt_sha256=PINS[OUT / 'verification.json'],
                replay_receipt_sha256=PINS[HERE / 'replay.json'], link_receipt_sha256=PINS[HERE / 'receipt.json'])


def smcpub_result():
    """PLAN.md §1: the SMC public-caller probe ran on the board and its photo judges MEASURED, row P1 or P2."""
    found = sorted(TRI.glob('*-ap-smcpub-probe-1-field.json'))
    if len(found) != 1:
        return dict(met=False, why=f'{len(found)} smcpub field records (need exactly one)')
    record = json.loads(found[0].read_text())
    tr = TRI / str(record.get('transcription', ''))
    if (record.get('kind') != 'physical-field-observation' or not tr.is_file() or tr.is_symlink()
            or sha(tr) != record.get('transcription_sha256')):
        return dict(met=False, why=f'{found[0].name}: not a field record, or its transcription does not match')
    pr = load('mocha_ap_smcpub_replay_for_iram1_field', SMCPUB_REPLAY)
    verdict = pr.judge(tr.read_text().splitlines())
    met = verdict['verdict'] == 'MEASURED' and verdict['row'] in pr.ROWS[:2]
    return dict(met=met, record=found[0].name, transcription=str(tr.relative_to(TRI)),
                transcription_sha256=record['transcription_sha256'], verdict=verdict['verdict'], row=verdict['row'],
                why=None if met else 'the smcpub photo does not judge MEASURED with row P1 or P2')


def ramboot():
    return load('mocha_ramboot_helpers', ROOT / 'desktop-boot/ramboot.py')


def fastboot_serials(rb):
    rows = [line.split() for line in rb.query('devices').splitlines()]
    return [r[0] for r in rows if len(r) >= 2 and r[1] == 'fastboot']


def boot(image, precondition):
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
                       smcpub_precondition=precondition),
        host_image=dict(path='../' + image['path'], bytes=image['bytes'], sha256=image['sha256'],
                        media_audit='../' + str((OUT / 'verification.json').relative_to(ROOT)),
                        media_audit_sha256=image['build_receipt_sha256'],
                        link_receipt='cpu-ap-iram1/receipt.json', link_receipt_sha256=image['link_receipt_sha256'],
                        replay='cpu-ap-iram1/replay.json', replay_sha256=image['replay_receipt_sha256']),
        action=dict(command=f'fastboot -s {SERIAL} boot <verified host image>', host_invocations=1,
                    exit_code=code, timed_out=timed_out, observed_lines=output.strip().splitlines(),
                    sending_acknowledged=status['sending_okay'], booting_acknowledged=status['booting_okay']),
        field_observation=dict(goal='One photo from the first WINPROBE line to the stop line; then power off. '
                                    'Judge with cpu-ap-iram1/replay.py --judge (PLAN.md §4 and §5).',
                               capture='operator photo', status='awaiting photo', last_line=None,
                               transcription=None, verdict=None))
    name = TRI / (start.strftime('%Y-%m-%dT%H%M%S%z') + '-ap-iram1-cpu1-1-boot.json')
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
    args = ap.parse_args()
    image = host_check()
    precondition = smcpub_result()
    if args.check:
        print('host check OK: %s, %d bytes, sha256 %s' % (image['path'], image['bytes'], image['sha256']))
        print('smcpub precondition met: %s%s' % (precondition['met'],
                                                 '' if precondition['met'] else ' (' + precondition['why'] + ')'))
        print('no device was queried')
        return
    need(precondition['met'], 'precondition not met: ' + precondition['why'])
    need(args.tf_removed, 'confirm that the original TF card is out (--tf-removed)')
    boot(image, precondition)


if __name__ == '__main__':
    main()
