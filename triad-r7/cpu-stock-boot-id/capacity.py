#!/usr/bin/python3
"""Replay the shipped Mocha Linux CPU-possible enumeration with explicit hardware inputs."""
import argparse
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP

import check as stock

HERE = Path(__file__).resolve().parent
IMAGE_SHA = 'd835a07d366086f078769d61760605c899bb4c102484a2192d47201d92e2cfc7'
ENUM_SHA = 'c177ea1be93e724b0305dae9d0bf2d8e08fe1eeaef6684cc8ff449ce4b03d7d6'
A15 = 0x410fc0f0  # Test MIDR with the Cortex-A15 part field.
FUSE_VA = 0xfdc0f9f4  # Normal Linux-mapped SKU input used by the pinned enumeration code.
STOP = 0xec  # All set_cpu_possible calls have returned; precedes the one-CPU follow-up.
PAGE = 4096


def word(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def inventory(boot):
    stock.authenticate(boot, stock.TARGET)
    kernel, _ = stock.kernel_sections(boot)
    raw, info = stock.linux_image(kernel)
    stock.require(info['Image_sha256'] == IMAGE_SHA, 'unexpected unpacked kernel')
    cfg = stock.embedded_config(raw)
    flags = stock.selectors(cfg)
    stock.require(flags['SMP'] == 'y' and flags['NR_CPUS'] == '4', 'packaged SMP configuration')
    desc = stock.machine_identity(raw, flags['PAGE_OFFSET'])
    base = int(desc['ARM_Image_link_base'], 16)
    # struct machine_desc::smp follows the video fields and flag word in ARM32.
    smp_offset = 36 if b'CONFIG_ZONE_DMA=y' in cfg.splitlines() else 32
    smp = word(raw, desc['descriptor_Image_offset'] + smp_offset)
    entry = word(raw, smp - base)  # First struct smp_operations member is smp_init_cpus.
    offset = entry - base
    stock.require(0 <= offset < len(raw)-0x110 and offset % 4 == 0, 'ordinary enumerator bounds')
    stock.require(stock.sha(raw[offset:offset+STOP+4]) == ENUM_SHA, 'enumeration instruction bytes differ')
    count, limit, warning = struct.unpack_from('<III', raw, offset+0x104)
    message = b'\x014SMP: %u cores greater than maximum (%u), clipping\n\0'
    stock.require(raw[warning-base:warning-base+len(message)] == message, 'clipping diagnostic')
    default_limit = word(raw, limit - base)
    stock.require(default_limit == 4, 'packaged nr_cpu_ids initializer')
    return (raw, base, entry, count, limit, warning), dict(machine=desc['name'],
                descriptor_image_offset=desc['descriptor_Image_offset'], smp_field_offset=smp_offset,
                smp_operations_image_offset=smp-base, enumeration_image_offset=offset,
                executed_region_sha256_including_stop=ENUM_SHA, linked_nr_cpu_ids=default_limit)


def replay(inputs, midr, l2_bits, disabled, max_ids):
    raw, base, entry, count, limit, warning = inputs
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    page = entry & -PAGE
    stack = 0x11000000
    for addr in {page, count & -PAGE, limit & -PAGE, FUSE_VA & -PAGE, stack}:
        u.mem_map(addr, PAGE)
    u.mem_write(page, raw[page-base:page-base+PAGE])
    u.mem_write(limit, struct.pack('<I', max_ids))
    u.mem_write(FUSE_VA, struct.pack('<I', disabled << 3))
    u.reg_write(UC_ARM_REG_SP, stack+PAGE-16)
    rows = dict(midr_reads=0, l2_reads=0, sku_reads=0, clip=None, possible=[], stop=None)

    def cpu(uc, pc, size, _):
        offset = pc - entry
        stock.require(0 <= offset <= STOP and size == 4, 'left the selected CPU enumeration body')
        if offset == 0x04:  # Ordinary chip identification, Tegra124 fixture.
            uc.reg_write(UC_ARM_REG_R0, 0x40)
        elif offset == 0x28:
            rows['midr_reads'] += 1
            uc.reg_write(UC_ARM_REG_R2, midr)
        elif offset == 0x48:
            rows['l2_reads'] += 1
            uc.reg_write(UC_ARM_REG_R2, l2_bits << 24)
        elif offset == 0xc4:  # printk's format and both numerical arguments.
            stock.require(uc.reg_read(UC_ARM_REG_R0) == warning, 'different clip message')
            rows['clip'] = [uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)]
        elif offset == 0xdc:  # set_cpu_possible(index, true).
            stock.require(uc.reg_read(UC_ARM_REG_R1) == 1, 'not a CPU-possible publication')
            rows['possible'].append(uc.reg_read(UC_ARM_REG_R0))
        elif offset in (0x94, STOP):  # Stop before BUG or any subsequent preparation.
            rows['stop'] = 'invalid capacity' if offset == 0x94 else 'after possible mask'
            uc.emu_stop()
            return
        else:
            return
        uc.reg_write(UC_ARM_REG_PC, pc + 4)

    def read_sku(uc, access, address, size, value, _):
        stock.require(address == FUSE_VA and size == 4, 'wrong SKU read')
        rows['sku_reads'] += 1

    u.hook_add(UC_HOOK_CODE, cpu)
    u.hook_add(UC_HOOK_MEM_READ, read_sku, begin=FUSE_VA, end=FUSE_VA+3)
    u.emu_start(entry, 0, count=256)
    rows['capacity_word'] = word(u.mem_read(count, 4), 0)
    return rows


def measure(boot):
    machine, layout = inventory(boot)
    cases = [
        ('four', A15, 3, 0, 4), ('one_disabled', A15, 3, 1, 4),
        ('two_disabled', A15, 3, 2, 4), ('linux_limit_two', A15, 3, 0, 2),
        ('single_core_ignores_sku', A15, 0, 3, 4), ('invalid_zero', A15, 1, 2, 4),
        ('invalid_underflow', A15, 1, 3, 4), ('other_part', 0x410fc090, 3, 0, 4),
    ]
    results = {}
    for name, midr, bits, disabled, limit in cases:
        a15 = midr == A15
        hardware = bits+1 if a15 else 1
        capacity = hardware - disabled if hardware > 1 else hardware
        got = replay(machine, midr, bits, disabled, limit)
        expected = dict(midr_reads=1, l2_reads=int(a15), sku_reads=int(hardware > 1),
                        clip=[capacity, limit] if capacity > limit else None,
                        possible=list(range(min(capacity, limit))),
                        stop='after possible mask' if capacity > 0 else 'invalid capacity',
                        capacity_word=capacity & 0xffffffff)
        stock.require(got == expected, f'{name} enumeration differs: {got}')
        results[name] = dict(inputs=dict(part=hex((midr>>4)&0xfff), l2_bits_25_24=bits,
                                         sku_disabled=disabled, nr_cpu_ids=limit), observed=got)
    return dict(scope='Shipped Linux CPU-possible code with modeled chip identity, MIDR, L2 and SKU. No AP launch or Windows execution.',
                boot_sha256=stock.TARGET['sha256'], image_sha256=IMAGE_SHA, layout=layout, cases=results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--boot-img', type=Path)
    source.add_argument('--fetch-oem', action='store_true')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--record-new', action='store_true')
    mode.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    data = stock.load_member(args.boot_img) if args.boot_img else stock.fetch_boot(stock.TARGET)[0]
    result = measure(data)
    receipt = HERE/'capacity.json'
    if args.record_new:
        with receipt.open('x') as f:
            json.dump(result, f, indent=2)
            f.write('\n')
    elif args.verify:
        stock.require(json.loads(receipt.read_bytes()) == result, 'recorded CPU enumeration changed')
    else:
        print(json.dumps(result, indent=2))
    print('PASS: shipped Mocha enumeration, eight hardware/OS input controls')
