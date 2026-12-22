#!/usr/bin/python3
"""Package and inspect the one-CPU diagnostic. Host regular files only."""
import argparse
from pathlib import Path
import shutil
import struct
import sys

sys.dont_write_bytecode = True
import image as common

BOARD = common.BASE / 'passive-board'
OUT = common.BASE / 'ram-passive-pe1'
NAME = 'mocha-triad-passive-pe1.img'
HELD_BOARD = 'a8c331a63d82f5e7284d9bcced1a2ea0aca3ed0102ec8a44d7d503aad72655d7'
HELD_IMAGE = 'd99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e'
NOOP = bytes.fromhex('0000a0e31eff2fe1')


def inspect_publisher(board, prefix):
    """Inspect the ARM-mode publisher in the packed bytes, not a generated C file."""
    symbols = {}
    for line in common.regular(board / 'firmware.nm').read_text().splitlines():
        fields = line.split()
        if len(fields) == 3:
            addr, kind, name = fields
            symbols.setdefault(name, []).append((int(addr, 16), kind))

    def addr(name):
        entries = symbols.get(name, [])
        common.require(len(entries) == 1, 'Missing or ambiguous symbol: ' + name)
        return entries[0][0]

    start = addr('_start')

    def at(va, n):
        offset = common.PAGE + va - start
        common.require(n > 0 and common.PAGE <= offset <= len(prefix) - n,
                       'Invalid packed firmware extent')
        return prefix[offset:offset + n]

    lo, hi = map(addr, ('winprobe_install_acpi', 'winprobe_remove_acpi'))
    common.require(lo % 4 == hi % 4 == 0 and 16 <= hi - lo <= 16384, 'Unexpected installer boundaries')
    code = at(lo, hi - lo)
    interesting = {'tegra_get_chip', 'mocha_touch_platform_stage', 'efi_allocate_pages',
                   'tegra_cpu_is_non_secure', 'invalidate_dcache_range'}
    interesting.update(s for s in symbols if s.startswith('tegra_powergate_'))
    targets = {addr(s): s for s in interesting if s in symbols}
    calls, smc = [], []
    for i, (w,) in enumerate(struct.iter_unpack('<I', code)):
        pc = lo + 4 * i
        if w >> 28 == 15:
            continue
        if w & 0x0ffffff0 == 0x01600070:
            smc.append(hex(pc))
        if w & 0x0f000000 == 0x0b000000:  # A32 BL; displacement is signed imm24 * 4.
            delta = ((w & 0xffffff) ^ 0x800000) - 0x800000
            target = (pc + 8 + 4 * delta) & 0xffffffff
            if target in targets:
                calls.append(targets[target])
    ap = sorted(s for s in symbols if s.startswith(('mocha_ap_', 'parking_v1')) or s == 'cpu_extra_aml')
    return dict(installer=[hex(lo), hex(hi)], installer_sha256=common.digest(code),
                ap_symbols=ap, relevant_direct_calls=calls, a32_smc_sites=smc,
                physical_write_and_erase_return_zero=all(at(addr(s), 8) == NOOP for s in
                                                        ('__wrap_blk_dwrite', '__wrap_blk_derase')))


def require_passive(report):
    calls = report['relevant_direct_calls']
    common.require(not report['ap_symbols'] and not report['a32_smc_sites'] and not any(
        s.startswith('tegra_powergate_') or s in ('tegra_cpu_is_non_secure', 'invalidate_dcache_range')
        for s in calls), 'Active AP producer or launch signature; not this passive build')
    required = ('tegra_get_chip', 'mocha_touch_platform_stage', 'efi_allocate_pages')
    common.require(all(s in calls for s in required) and [calls.index(s) for s in required] ==
                   sorted(calls.index(s) for s in required), 'Physical board guard/allocation order missing')
    common.require(report['physical_write_and_erase_return_zero'], 'Physical write/erase guard changed')
    return report


def negative_control():
    old = common.OUT / common.IMAGE
    common.require(common.sha(old) == HELD_IMAGE and common.sha(common.BOARD / 'verification.json') ==
                   HELD_BOARD, 'Held image/receipt changed')
    proof = common.load(common.BOARD / 'verification.json')
    common.require(common.sha(common.BOARD / 'firmware.nm') == proof['nm_sha256'], 'Held map changed')
    with common.regular(old).open('rb') as f:
        prefix = f.read(proof['layout']['disk_offset'])
    common.require(common.digest(prefix) == proof['layout']['prefix_sha256'], 'Held prefix changed')
    report = inspect_publisher(common.BOARD, prefix)
    common.require('mocha_ap_entry' in report['ap_symbols'] and 'tegra_powergate_power_on' in
                   report['relevant_direct_calls'], 'Known active control not distinguished in packed bytes')
    try:
        require_passive(report)
    except ValueError as e:
        common.require(str(e).startswith('Active AP producer'), 'Control failed for the wrong reason')
    else:
        raise ValueError('Held active image was accepted')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--board-proof-sha256', help='Independently reviewed passive firmware receipt')
    parser.add_argument('--negative-control', action='store_true', help='Only check that held PE1 is rejected')
    parser.add_argument('--verify', action='store_true', help='Reproduce the existing final receipt')
    parser.add_argument('--scratch', type=Path, default=Path('/var/tmp'))
    a = parser.parse_args()
    control = negative_control()
    if a.negative_control:
        common.require(not a.verify and not a.board_proof_sha256, 'Negative control is a separate mode')
        print('Held active PE1 rejected:', control)
        return
    common.require(a.board_proof_sha256, 'A reviewed passive-board receipt pin is required')
    scratch = a.scratch.resolve(strict=True)
    common.require(scratch.is_dir() and shutil.disk_usage(scratch).free >= 2 << 30, 'Need 2 GiB of scratch')
    layout = common.validate_inputs(a.board_proof_sha256, board=BOARD, board_format='mocha-triad-r7-passive-board-v1')

    def verify(folder):
        result = common.verify_image(folder / NAME, layout, a.board_proof_sha256, scratch, board=BOARD,
                    image_name=NAME, image_format='mocha-triad-r7-passive-pe1-v1',
                    exterior_review=lambda b, p: require_passive(inspect_publisher(b, p)))
        result.update(active_negative_control_sha256=HELD_IMAGE, firmware_intended_gicc_count=1,
                      role='GPU PnP and speaker diagnostics; no AP launch, no display-driver validation')
        return result

    if a.verify:
        result = verify(OUT)
        common.require(result == common.load(OUT / 'verification.json'), 'Published passive receipt differs')
    else:
        with common.publish(OUT) as stage:
            packed = common.pack_span(BOARD, common.PE / common.GPT, 0, stage / NAME, common.MEDIA_PINS[common.GPT])
            result = verify(stage)
            common.require(result['sha256'] == packed['image_sha256'], 'Passive image readback differs')
            common.save(stage / 'verification.json', result)
    print(f"{NAME}  {result['bytes']} bytes  SHA256 {result['sha256']}")


if __name__ == '__main__':
    main()
