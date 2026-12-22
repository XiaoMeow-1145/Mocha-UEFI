#!/usr/bin/python3 -B
"""Exercise the field HAL's legacy GIC discovery and conditional wake, entirely in host RAM."""
import argparse
import json
from pathlib import Path
import struct
import sys

import pefile

sys.dont_write_bytecode = True
import ext_inventory
from check import BASE, arm, media, need, rt, uc
from wake_dispatch import verify_field_slots
from wake_field import HAL_SHA, field_inputs

HERE = Path(__file__).resolve().parent
RESULT = HERE / 'gic-wake.json'
MADT, OBJECT, DIST, STACK, RET, ROW = (0x46000000 + i * 0x10000 for i in range(6))
FRAME = STACK + 0xe00
NO_MEMORY, UNSUPPORTED = 0xc000009a, 0xc00000bb


def replay(image, madt, name, iface=1, fail=None, start_va=0x86101000, entry_pa=0x21102000, *, index=None):
    if index is None:
        index = 4 - iface
    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    m.mem_map(BASE, (len(image) + 4095) & ~4095)
    m.mem_write(BASE, image)
    for addr in (MADT, OBJECT, DIST, STACK, ROW):
        m.mem_map(addr, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    m.mem_write(MADT, madt)
    m.mem_protect(MADT, 4096, uc.UC_PROT_READ)
    m.mem_map(RET, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    m.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
    m.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
    reg = lambda n: m.reg_read(rt.REG[n])
    setreg = lambda n, v: m.reg_write(rt.REG[n], v)
    word = lambda a: struct.unpack('<I', m.mem_read(a, 4))[0]
    put = lambda a, v: m.mem_write(a, struct.pack('<I', v))
    pc = lambda: m.reg_read(arm.UC_ARM_REG_PC) - BASE
    def hook(rva, fn):
        m.hook_add(uc.UC_HOOK_CODE, lambda *_: fn(), begin=BASE + rva, end=BASE + rva)
    def reply(v):
        setreg(0, v)
        m.reg_write(arm.UC_ARM_REG_PC, m.reg_read(arm.UC_ARM_REG_LR))
    def frame():
        m.reg_write(arm.UC_ARM_REG_SP, FRAME)
        m.reg_write(arm.UC_ARM_REG_LR, RET | 1)
    def run(rva, until):
        m.emu_start((BASE + rva) | 1, until, count=30000)
        need(m.reg_read(arm.UC_ARM_REG_PC) == until, name + ': incomplete HAL slice')

    # The two table lookups see the same ACPI bytes. Supply only the resource helper's status.
    lookups, probes, resource = [], [], []
    def lookup():
        lookups.append(reg(0)); reply(MADT)
    def reserve():
        resource.append([reg(i) for i in range(4)])
        reply(NO_MEMORY if fail == 'resource' else 0)
    hook(0x97b8, lookup)
    hook(0x8c9e, lambda: probes.append(reg(0)))
    hook(0x9aa4, reserve)
    frame()
    run(0x8c94, BASE + (0x8d6a if fail == 'resource' else 0x8e36))
    off = 44
    while off < len(madt) and madt[off] != 12:
        length = madt[off + 1]
        need(length >= 2 and off + length <= len(madt), 'invalid MADT subtable extent')
        off += length
    need(off + 24 <= len(madt) and madt[off:off+2] == bytes((12, 24)) and madt[off+20] == 2, 'GICD v2')
    pa, = struct.unpack_from('<Q', madt, off + 8)
    dist_id, = struct.unpack_from('<I', madt, off + 4)
    need(lookups == [0x43495041]*2 and probes == [0xc0000452] and resource == [[pa, 0, 4096, 0]],
         name + ': legacy discovery inputs')
    data = dict(case=name, v3_probe=hex(probes[0]), gicd_physical=hex(pa), resource_result=hex(NO_MEMORY if fail == 'resource' else 0))
    if fail == 'resource':
        need(reg(0) == NO_MEMORY, 'resource refusal lost')
        return dict(data, stop='before-registration', sgir=None)

    desc = reg(0)
    proto = bytes(m.mem_read(desc, 128))
    cb = word(desc + 0x38)
    private = bytes(m.mem_read(word(desc + 0x5c), word(desc + 0x60)))
    need(struct.unpack_from('<II', proto) == (1, 128) and word(desc + 0x64) == 3 and
         word(desc + 0x6c) == 0x77 and cb == BASE + 0x1f479 and len(private) == 80 and
         struct.unpack_from('<Q', private)[0] == pa and struct.unpack_from('<I', private, 0x34)[0] == dist_id,
         name + ': wrong controller descriptor')
    # Resume after the registrar has allocated the destination; the copies and alignment are real HAL code.
    m.mem_write(OBJECT, bytes([0xa5])*4096)
    for i, value in ((0, OBJECT), (4, desc), (5, OBJECT), (6, 0x120), (7, 0)):
        setreg(i, value)
    run(0x8f60, BASE + 0x8fd8)
    ctx = word(OBJECT + 8)
    need(OBJECT < ctx <= OBJECT + 0x1000 - 80 and bytes(m.mem_read(ctx, 80)) == private and
         bytes(m.mem_read(OBJECT + 0x10, 0x54)) == proto[8:0x5c] and word(OBJECT + 0x40) == cb,
         name + ': registered descriptor/context not preserved')
    maps, messages = [], []
    def map_dist():
        maps.append([reg(i) for i in range(4)]); reply(0 if fail == 'mapping' else DIST)
    def diagnostic():
        messages.append([reg(i) for i in range(3)]); reply(0)
    hook(0x10180, map_dist); hook(0x1b6e4, diagnostic)
    setreg(0, ctx); frame(); run(0x96c0, RET)
    need(maps == [[pa, 0, 4096, 0]] and len(messages) == int(fail == 'mapping'), name + ': distributor mapping')
    data.update(descriptor_type=3, callback_rva=hex((cb & ~1) - BASE), mapping_status=hex(reg(0)))
    if fail == 'mapping':
        need(reg(0) == NO_MEMORY and word(ctx + 8) == 0, 'failed mapping unexpectedly usable')
        return dict(data, stop='before-selection', sgir=None)
    need(reg(0) == 0 and word(ctx + 8) == DIST, 'wrong mapping')

    # Selection and the hypothetical AP row are explicit fixtures. Start at mailbox-writer return.
    frame(); put(BASE + 0x265b8, OBJECT)
    if fail == 'no-slot':
        put(OBJECT + 0x40, 0)
    put(FRAME + 8, entry_pa); put(FRAME + 12, start_va); put(FRAME + 0x44, iface)
    setreg(0, 0); setreg(7, index); setreg(9, ROW)
    primary, args, status, events = [], [], [], []
    tracing = False
    def entered():
        nonlocal tracing
        tracing = True; args.append([reg(i) for i in range(4)])
    def returned():
        nonlocal tracing
        tracing = False; status.append(reg(0))
    def store(machine, access, addr, size, value, user):
        if tracing and not (STACK <= addr and addr + size <= STACK + 4096):
            need((pc(), addr, size) == (0x4f00, DIST + 0xf00, 4), 'unexpected non-stack wake write')
            events.append(('sgir', value))
    def load(machine, access, addr, size, value, user):
        if tracing:
            need(any(a <= addr and addr + size <= b for a,b in ((BASE, BASE + len(image)), (ctx, ctx + 80),
                      (STACK, STACK + 4096))), 'unexpected wake read (including peripheral readback)')
    hook(0x315c6, lambda: primary.append(reg(0)))
    hook(0x1f478, entered); hook(0x3177a, returned)
    hook(0x4efa, lambda: events.append(('barrier', 'dsb sy')))
    m.hook_add(uc.UC_HOOK_MEM_WRITE, store); m.hook_add(uc.UC_HOOK_MEM_READ, load)
    destination = 0x31784 if fail == 'no-slot' else 0x315d6
    run(0x315ba, BASE + destination)
    need(primary == [UNSUPPORTED], 'unexpected primary result')
    data.update(primary_status=hex(primary[0]), interface=iface, windows_index=index,
                startup_arguments=[hex(start_va),hex(entry_pa)])
    if fail == 'no-slot':
        need(not args and not events and not status, 'null callback produced an interrupt')
        return dict(data, stop='no-callback', sgir=None)
    observed = word(DIST + 0xf00)
    need(not tracing and args == [[ctx, iface, start_va, entry_pa]] and status == [0] and
         events == [('barrier', 'dsb sy'), ('sgir', observed)] and observed == (1 << (16 + iface)) and
         reg(0) == ROW + 0xf and m.mem_read(ROW + 0xf, 1) == bytes(1), name + ': unexpected wake or acknowledgment')
    return dict(data, stop='wait-unconfirmed', sgir=hex(observed), sgi_id=observed & 15,
                target_mask=(observed >> 16) & 255, callback_status=status[0])


def measure():
    field, raw = field_inputs()
    need(media.digest(raw) == HAL_SHA and field['fadt']['arm_boot_flags'] == 0, 'field input identity')
    madt = bytes.fromhex(field['madt_hex'])
    verify_field_slots(raw, madt, field['madt'])
    with pefile.PE(data=raw) as pe:
        need(pe.FILE_HEADER.Machine == 0x1c4 and pe.OPTIONAL_HEADER.ImageBase == BASE, 'wrong ARM HAL')
        image = pe.get_memory_mapped_image()
    rows = [replay(image, madt, 'interface-'+str(i), i) for i in (1,2,3)]
    rows.append(replay(image, madt, 'different-startup-addresses', 1, start_va=0x84203000, entry_pa=0x26208000))
    rows.extend(replay(image, madt, name, fail=name) for name in ('no-slot','mapping','resource'))
    packages = ext_inventory.measure()
    need((packages['image_sha256'], packages['wim_sha256']) == (field['image_sha256'], field['wim_sha256']),
         'extension inventory belongs to another image')
    return dict(schema='mocha-field-gic-wake/1', hal_sha256=HAL_SHA, field_madt=field['madt'],
                extension_inventory=packages, cases=rows, resource_status_supplied=True,
                allocation_supplied=True, distributor_mapping_supplied=True, controller_selection_supplied=True,
                physical_interrupt_delivery=None, physical_controller_selection=None, physical_ap_release=None,
                windows_scheduled_four=None)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true')
    mode.add_argument('--verify', action='store_true')
    args = cli.parse_args()
    raw = (json.dumps(measure(), indent=2, sort_keys=True) + '\n').encode('ascii')
    if args.record:
        with RESULT.open('xb') as out:
            out.write(raw)
    elif args.verify:
        need(raw == RESULT.read_bytes(), 'field GIC wake receipt differs')
        print('Field MADT: one CPU. Seven GICv2 controls matched; SGI 0 is a request, not an acknowledgment.')
    else:
        sys.stdout.buffer.write(raw)
