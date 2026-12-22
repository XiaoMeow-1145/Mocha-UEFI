#!/usr/bin/python3 -B
"""Pack the four-CPU desktop firmware with the board ResetSystem and the top-of-RAM release (README.md) on this host. Never touches a device or a card.

Run only after the owner has authorised packing in chat ("授权打包") for THIS image.

The image is an Android boot header + the raw link + the device tree, laid out as
windows-desktop/touch-board packs the R6 desktop firmware (no RAM disk: Windows comes from the TF card).
Before packing, build.py's build() runs again and must equal receipt.json, and the published parts must
equal the fresh ones. After packing every byte is read back; the header, the device tree position, the call
record, the trampoline constant, the CSRT bytes, the block guards and the launcher text are checked; the
image hash is not a held image (../EXPERIMENT-HOLDS.md) nor an earlier image.
On the board this image is an active AP-start experiment that starts the installed Windows; a shutdown or
restart from Windows resets the board (PMC MAIN_RST). At start-up the firmware tests the pages behind the
protected-RAM reservation and, only if all hold data, releases them to the memory map.
New here: cpufreq.c raises the CPU PLL from 696 MHz to 1020 MHz at start-up, only if nine things it reads
first are what the board showed on 2026-12-21; the supply voltage is not changed. An active experiment.
--publish creates build/windows-triad-r7/tf-ap-desk4-freq1020-2 once; --verify repeats everything in scratch
and compares with the published image and its verification.json.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
OUT = ROOT / 'build/windows-triad-r7/tf-ap-desk4-freq1020-2'
NAME = 'mocha-tf-ap-desk4-freq1020-2.img'
PINNED = {
    HERE / 'build.py': '912591a99ba95aa46f47ed4292c54856f79a957200f0affcfcc7491dd3125eef',
    HERE / 'cpufreq.c': '14331a584c63f884b3a258ee8e20dd5eb530190cd56310ef9f39f3e2a163ac42',
    HERE / 'receipt.json': '8a664eea19834428b027955c2141945d1ac100efa0dfd2dd155f28a0bbf05ce3',
    TRIAD / 'mem-top-2/memtop.c': '8239df96b8efa38104c23607a69ed3da32a32bb1d1506fba9800742254c3c48d',
    TRIAD / 'mem-top-2/receipt.json': '9ce23f3ae9ecee940f8b1cca099b688301810af9bb47691d658efabff535d3aa',
    TRIAD / 'shutdown-reset/reset.c': '206c77e9efc8935d8e49420a14b359113daedc7edd0982a28cd105aea2a4ea76',
    TRIAD / 'shutdown-reset/receipt.json': 'b5874bc6d3f40d7afcbf4c5af0d52b995cd0e8903831942b9a81d61afd5ee5e3',
    TRIAD / 'cpu-ap-desk4/receipt.json': '4b75059abb8eea0c434c479959d03e6618fc42d4541b5495a77592fc4e444b2a',
    TRIAD / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
}
HELD = {'d99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e',
        '443166a374c471af0ff0f60fa7c9b061aa3e3308fe1197839c624fe1ddc365fb'}
EARLIER = {'97b78adf3cf5690f27a2fdf14946046edd8dce244b569b6cd69e45cdb9ea2767': 'top-of-RAM release version 2: 4 CPUs and 1.94 GB, ran 12-22 01:04',
           'c1e8ffde7ed7b69e549dba3bff12d22e9958d61fb05b3ba8d7b6308fdf128264': '1020 MHz on release version 1, never booted, superseded',
           '480597d4905f9a61ddaf41540ef295b62dbe70d88097f86e344d336b636e39b0': 'the read-only supply and clock probe, ran 12-21 23:17',
           '8337a01b7a4b223178ec4743631b98d49749adcaff9b37d9ac3c0022936de613': 'four CPUs, board reset, top-of-RAM release, ran 12-21 22:37',
           'b9475682318c882ca4dcb4841512e3fdff9eb3db9293cfee29e600695fce4cab': 'four CPUs and board reset, ran 12-21 19:14 and later',
           '3e8f5c7e5bdd7aeb92811a9d36a62da40ec067dc05a8a84d179368ee38183fd2': 'four-CPU desktop firmware, ran 12-21 17:36',
           'c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c': 'R6 desktop firmware (one CPU)',
           'f980543895c5d02653fce636310deec4ae6bd3937ff2feebc952afc85a502ee9': 'first desktop firmware',
           'd449f7109f570d54d76557357c2a8b518cdde951a507281a2eb0faf19fbccc3e': 'four-CPU RAM PE, ran 12-21 16:45',
           'a0b5958580b4d3e3a1a34e3aa09261859625eb7d9304b271fd5d885c4b849ab4': 'one CPU, Tegra timer, ran 12-21 00:15',
           '976cf5e65876b7c05099a902d304f4570aa40220d0d882bff5434c2e5c4c49fb': 'CPU1-3 test, ran 12-20 20:07'}


def need(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


for _path, _digest in PINNED.items():
    need(_digest is not None, 'pack.py has no pin for ' + _path.name + ' yet')
    need(_path.is_file() and sha(_path) == _digest, f'pinned file changed: {_path}')

spec = importlib.util.spec_from_file_location('mocha_ap_freq1020b_build_for_pack', HERE / 'build.py')
db = importlib.util.module_from_spec(spec)
spec.loader.exec_module(db)
w4, fw, qr, ib = db.d4.w4, db.d4.fw, db.d4.qr, db.d4.ib
MT = json.loads((TRIAD / 'mem-top-2/receipt.json').read_bytes())
SR = json.loads((TRIAD / 'shutdown-reset/receipt.json').read_bytes())
D4 = json.loads((TRIAD / 'cpu-ap-desk4/receipt.json').read_bytes())


def pack(work):
    scratch = work / 'link'
    scratch.mkdir()
    with contextlib.redirect_stdout(sys.stderr):
        result, files = db.build(scratch)
    receipt = json.loads((HERE / 'receipt.json').read_bytes())
    need(json.loads(json.dumps(result)) == receipt, 'fresh build differs from receipt.json')
    need({p.name: p.read_bytes() for p in db.OUT.iterdir()} == files, 'published parts differ from the fresh build')
    raw, dt = files['firmware.bin'], files['board-touch.dtb']
    sym = {k: int(v, 16) for k, v in receipt['desk4']['symbols'].items()}
    need(len(raw) == sym['_end'] - sym['_start'] and sym['_start'] == 0x80a00000, 'raw link bounds')
    with fw.DESKTOP.open('rb') as f:
        header = bytearray(f.read(fw.PAGE))
    _, _, rd, _, second, _, _, page, version = struct.unpack_from('<9I', header, 8)
    need(header[:8] == b'ANDROID!' and (rd, second, page, version) == (0, 0, fw.PAGE, 0), 'reference boot header')
    payload = len(raw) + len(dt)
    struct.pack_into('<I', header, 8, payload)
    data = bytes(header) + raw + dt + bytes(-payload % fw.PAGE)
    need(len(data) == receipt['desk4']['desktop_layout']['image_bytes_if_packed'] and len(data) <= fw.FASTBOOT_MAX_DOWNLOAD,
         'image size')
    image = work / NAME
    image.open('xb').write(data)
    back = image.read_bytes()
    digest = hashlib.sha256(back).hexdigest()
    need(back == data and back[fw.PAGE:fw.PAGE + len(raw)] == raw and
         back[fw.PAGE + len(raw):fw.PAGE + payload] == dt and not any(back[fw.PAGE + payload:]) and
         struct.unpack_from('<I', back, 8)[0] == payload and back[12:fw.PAGE] == bytes(header[12:]),
         'readback, device tree position or header')

    def at(name, n):
        off = sym[name] - sym['_start']
        need(0 <= off and off + n <= len(raw), 'symbol outside the link: ' + name)
        return raw[off:off + n]
    need(at(qr.RECORD, ib.SIZE) == (bytes(4) + b'\xff' * 28) * 2, 'call record not at its initial value')
    need(at(ib.TRAMP_SYMBOL, 4 * len(qr.TRAMP)) == struct.pack('<%dI' % len(qr.TRAMP), *qr.TRAMP),
         'trampoline constant differs')
    need(at('csrt_body', len(w4.csrt_body())) == w4.csrt_body(), 'CSRT bytes not in the packed image')
    nm = {line.split()[2]: int(line.split()[0], 16) for line in files['firmware.nm'].decode().splitlines()
          if len(line.split()) == 3}
    for name in ('__wrap_blk_dwrite', '__wrap_blk_derase'):
        off = nm[name] - sym['_start']
        need(raw[off:off + 8] == bytes.fromhex('0000a0e31eff2fe1'), 'physical block guard differs in the image')
    need(raw.count(b'Starting Windows Boot Manager from') == 1 and
         b'Starting signed Windows diagnostics from' not in raw and b'Windows will not start' not in raw,
         'launcher text')
    # the reset service: the strong function's first words, and the PMC slot still physical in the image
    reset_at = nm['efi_reset_system'] - sym['_start']
    slot_at = nm['mocha_reset_pmc'] - sym['_start']
    need(raw[reset_at:reset_at + 4] != bytes.fromhex('1eff2fe1') and
         struct.unpack_from('<I', raw, slot_at)[0] == 0x7000e400 and
         True, 'reset service not in the image')
    # the reset body is the same instructions as in the image that ran (addresses moved, code did not)
    old_nm = {l.split()[2]: int(l.split()[0], 16) for l in
              (ROOT / 'build/windows-triad-r7/ap-desk4-reset-1/firmware.nm').read_text().splitlines() if len(l.split()) == 3}
    old_raw = (ROOT / 'build/windows-triad-r7/ap-desk4-reset-1/firmware.bin').read_bytes()
    n = 4 * (len(SR['reset']['instructions']) - 1)
    o = old_nm['efi_reset_system'] - old_nm['_start']
    need(hashlib.sha256(old_raw).hexdigest() == SR['link']['raw_sha256'] and n >= 24 and
         raw[reset_at:reset_at + n] == old_raw[o:o + n], 'reset code differs from the image that ran')
    # the release: the limit constant is in the wrapper's code, and the page test is a real function
    wrap_at = nm['mocha_memtop_release'] - sym['_start']
    probe_at = nm['mocha_memtop_probe'] - sym['_start']
    need(struct.pack('<I', 0xfd300000) in raw[wrap_at:wrap_at + 4 * 48] and
         raw[probe_at:probe_at + 4] != bytes.fromhex('1eff2fe1') and
         MT['memtop']['limit'] == '0xfd300000' and MT['memtop']['in_runtime_image'] is False and
         MT['link']['wrapped'] == ['efi_set_watchdog'] and '__wrap_efi_reset_system_init' not in nm and
         MT['memtop']['wrapper']['reached_from_start_up_or_the_publisher'] is False and
         receipt['baseline']['mem_top_results_equal_on_this_link'] is True,
         'top-of-RAM release not in the image')
    # the frequency change: real code, its constants and its one line of text are in the image, no probe text
    cf_at = nm['mocha_cpufreq'] - sym['_start']
    em = receipt['emulation']
    need(raw[cf_at:cf_at + 4] != bytes.fromhex('1eff2fe1') and raw.count(b'MCF state=%u') == 1 and
         b'MVP ' not in raw and b'PMIC 20-27' not in raw and
         all(struct.pack('<I', v) in raw for v in (0x20008848, 0x20008888)) and   # the two run-source words; the PLL word is built in code
         receipt['cpufreq']['in_runtime_image'] is False and receipt['cpufreq']['to_hz'] == 1020000000 and
         len(em) == 15 and em['board as probed']['state'] == 1 and
         em['board as probed']['pllx_base_at_end'] == '0x4810aa01' and
         sum(1 for c in em.values() if c['state'] == 2 and c['writes'] == []) == 12 and
         em['new setting does not lock']['state'] == 3 and em['nothing locks']['state'] == 4,
         'frequency change not in the image as checked')
    need(hashlib.sha256(dt).hexdigest() == D4['device_tree']['sha256'], 'device tree differs from desk4')
    holds = set(re.findall(r'\b[0-9a-f]{64}\b', (TRIAD / 'EXPERIMENT-HOLDS.md').read_text()))
    need(HELD <= holds and digest not in holds | HELD | set(EARLIER), 'held image or an earlier image')
    proof = dict(format='mocha-tf-ap-desk4-freq1020-2', image=NAME, bytes=len(data), sha256=digest,
                 scope='Host packing and full readback only. Not a board result.',
                 boot_target='external SD GPT ESP (/EFI/BOOT/BOOTARM.EFI on partition 1 of the TF card)',
                 raw_sha256=receipt['link']['raw_sha256'], device_tree_sha256=D4['device_tree']['sha256'],
                 link_receipt_sha256=PINNED[HERE / 'receipt.json'],
                 baseline=receipt['baseline']['note'], baseline_raw_sha256=receipt['baseline']['raw_sha256'],
                 acpi_root=D4['publisher_replay']['root'], gtdt_published=False,
                 every_table_byte_identical_to_the_ram_pe_image=True,
                 needs_on_the_card='\\Windows\\System32\\HalExtTegra2.dll and the OSExtensionDatabase key (card.py apply)',
                 record=dict(symbol=qr.RECORD, address=hex(sym[qr.RECORD])),
                 trampoline=dict(symbol=ib.TRAMP_SYMBOL, address=hex(sym[ib.TRAMP_SYMBOL])),
                 reset_service=dict(efi_reset_system=hex(nm['efi_reset_system']),
                                    behaviour=SR['reset']['behaviour'], code_same_as_baseline_image=True,
                                    pmc_writes_at_reset=['PMC_SCRATCH0 boot-mode bits cleared', 'PMC_CNTRL MAIN_RST set'],
                                    card_change_needed=False),
                 top_of_ram=dict(tested_and_released_if_good=['reservation start (expected 0xf1f00000)', '0xfd300000'],
                                 expected_release_mib=MT['memtop']['expected_release_mib'],
                                 still_reserved_above='0xfd300000', decided_on_the_board_at_each_start=True,
                                 writes_test_patterns_into_the_reserved_range=True, card_change_needed=False),
                 cpu_frequency=dict(from_hz=696000000, to_hz=1020000000, pllx=receipt['cpufreq']['pllx'],
                                    supply=receipt['cpufreq']['supply'], states=receipt['cpufreq']['states'],
                                    registers_written=receipt['cpufreq']['registers_written'],
                                    nothing_written_unless_nine_checks_hold=True,
                                    thermal_protection='none', screen_line='MCF state=... why=... base=... burst=...',
                                    active_clock_experiment=True),
                 active_ap_start_experiment=True, cores_powered_at_most=['CPU1', 'CPU2', 'CPU3'],
                 power_only_if_iram_intact_and_r0_zero=True,
                 pmc_writes_at_most=['PWRGATE_TOGGLE 0x109', 'PWRGATE_TOGGLE 0x10a', 'PWRGATE_TOGGLE 0x10b'],
                 published_cpus='CPU0 and each witnessed core of CPU1-3 (at most 4)', windows_started=True,
                 firmware_block_write_erase_return_zero=True,
                 windows_writes_the_card=True, signed_boot_manager_replaced=False,
                 not_a_held_image=True, not_an_earlier_image=True, earlier_images=EARLIER,
                 held_images_checked=sorted(holds), hardware_executed=False)
    return image, proof, files['firmware.nm']


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--publish', action='store_true')
    mode.add_argument('--verify', action='store_true')
    a = ap.parse_args()
    need(a.verify == OUT.exists(), 'use --publish once, then --verify')
    with tempfile.TemporaryDirectory(prefix='mocha-ap-freq1020b-pack-', dir='/var/tmp') as tmp:
        image, proof, nm = pack(Path(tmp))
        if a.publish:
            stage = OUT.parent / ('.stage-' + OUT.name)
            need(not os.path.lexists(stage), 'stale stage directory')
            stage.mkdir()
            shutil.copyfile(image, stage / NAME)
            need(sha(stage / NAME) == proof['sha256'], 'published image differs')
            (stage / 'firmware.nm').write_bytes(nm)
            (stage / 'verification.json').write_text(json.dumps(proof, indent=2) + '\n')
            stage.rename(OUT)
        else:
            need(sha(OUT / NAME) == proof['sha256'] and (OUT / 'firmware.nm').read_bytes() == nm and
                 json.loads((OUT / 'verification.json').read_bytes()) == proof, 'published image differs')
    print('OK:', 'published' if a.publish else 'verified', NAME, proof['bytes'], 'bytes', proof['sha256'])


if __name__ == '__main__':
    main()
