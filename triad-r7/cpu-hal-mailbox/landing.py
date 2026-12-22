"""Bounded replay of the held HAL's normal AP startup template and first load."""
import struct

import unicorn as uc
from unicorn import arm_const as arm

import resident_tests as rt
from media import require

START_KVA = 0x87234000
START_PA = rt.OS
STACK = 0x46000000
MM_PHYSICAL = 0x47000000
SOURCE, LIMIT = 0x2aec, 0x2c28
SIZE = LIMIT - SOURCE


def prepare(image, base):
    """Run the copy/relocation slice after page initialization and before cache maintenance."""
    u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    u.mem_map(base, (len(image) + 4095) & ~4095)
    u.mem_write(base, image)
    for address in (START_KVA, STACK, MM_PHYSICAL):
        u.mem_map(address, 4096)
    u.mem_write(MM_PHYSICAL, bytes.fromhex('7047'))  # Thumb bx lr, stand-in for one imported API.
    u.mem_write(base + 0x2b07c, rt.pack(MM_PHYSICAL | 1))
    initial = bytes([0xa5]) * 4096  # Bytes outside the copied template must remain untouched.
    u.mem_write(START_KVA, initial)
    u.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
    u.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
    u.reg_write(arm.UC_ARM_REG_SP, STACK + 0xf00)
    u.reg_write(rt.REG[7], START_KVA)
    source_literal, = struct.unpack_from('<I', image, 0xdbb8)
    require(source_literal == (base + SOURCE | 1), 'Wrong initializer source')
    u.reg_write(rt.REG[5], source_literal)  # Loaded just before the slice.
    calls, copy_args = [], []

    def code(m, pc, size, _):
        if pc == base + 0x2ce0:
            copy_args.append([m.reg_read(r) for r in rt.REG[:3]])
        if pc == MM_PHYSICAL:
            require(not calls and m.reg_read(arm.UC_ARM_REG_LR) == base + 0xdb63 and
                    m.reg_read(rt.REG[0]) == STACK + 0xf00 and m.reg_read(rt.REG[1]) == START_KVA + 8,
                    'Wrong MmGetPhysicalAddress call')
            calls.append('MmGetPhysicalAddress')
            m.mem_write(STACK + 0xf00, struct.pack('<Q', START_PA + 8))

    def store(m, access, addr, size, value, _):
        if STACK <= addr and addr + size <= STACK + 4096:
            return
        if START_KVA + 8 <= addr and addr + size <= START_KVA + 8 + SIZE:
            return
        pc = m.reg_read(arm.UC_ARM_REG_PC)
        if (pc, addr, size, value) == (base + 0x3068, base + 0x254fc, 1, 2):
            return
        require(pc == base + 0xdb8a and base + 0x262f8 <= addr and addr + size <= base + 0x26300,
                f'Unexpected HAL initializer store at {addr:#x}')

    u.hook_add(uc.UC_HOOK_CODE, code)
    u.hook_add(uc.UC_HOOK_MEM_WRITE, store)
    u.emu_start(base + 0xdb43, base + 0xdb8e, count=20000)
    require(u.reg_read(arm.UC_ARM_REG_PC) == base + 0xdb8e and calls == ['MmGetPhysicalAddress'] and
            copy_args == [[START_KVA + 8, base + SOURCE, SIZE]], 'Truncated HAL preparation')
    jump, = struct.unpack('<Q', u.mem_read(base + 0x262f8, 8))
    require(jump == START_PA + 8, 'Wrong physical jump address from HAL')
    expected = bytearray(initial)
    expected[8:8 + SIZE] = image[SOURCE:LIMIT]
    struct.pack_into('<II', expected, 12, (START_KVA + 8 + 0xe2) | 1, (jump + 0xc) | 1)
    actual = bytes(u.mem_read(START_KVA, 4096))
    require(actual == expected, 'Copied startup template or its two relocations differ')
    return jump, actual


def consume(a, page, blob, jump, template, raw, *, wake_token=(5 << 10) | 7):
    """Run the resident to its actual BX; transfer that untouched CPU state and execute BX plus the HAL prefix."""
    opcode = rt.pack(0xe12fff16)  # bx r6
    require(raw.count(opcode) == 1, 'Ambiguous resident branch')
    branch = a.page + 0x800 + raw.index(opcode)
    require(branch % 4 == 0, 'Unaligned resident branch')
    a.m.mem_write(a.page, page[:0x800])
    require(bytes(a.m.mem_read(a.page, 4096)) == page, 'Copied across firmware half')

    def at_branch(m, pc, size, _):
        if pc == branch:
            require(size == 4 and m.reg_read(rt.REG[6]) == jump, 'Wrong resident destination')
            a.term = 'handoff'
            m.emu_stop()

    a.m.hook_add(uc.UC_HOOK_CODE, at_branch)
    require(a.wake(wake_token & 15, wake_token) == 'handoff' and a.m.reg_read(arm.UC_ARM_REG_PC) == branch,
            'Resident never reached the Windows handoff')
    final = bytearray(page)
    final[8:16] = bytes(8)
    final[0xf20:0xf24] = rt.pack(rt.GONE)
    require(a.m.mem_read(a.page, 4096) == final and a.stores == [
        (rt.GICC + 16, wake_token), (a.page + 0xf20, rt.GONE), (a.page + 8, 0), (a.page + 12, 0)],
        'Unexpected pre-handoff stores or page changes')

    # The existing resident fixture stops any nonresident code; continue in an isolated A15
    # with exactly its integer registers, flags, branch instruction and physical page.
    u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    for address, data in ((a.page, final), (START_PA, template)):
        u.mem_map(address, 4096)
        u.mem_write(address, bytes(data))
    for reg in [arm.UC_ARM_REG_CPSR, *rt.REG, arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]:
        u.reg_write(reg, a.m.reg_read(reg))
    pcs, reads = [], []

    def instruction(m, pc, size, _):
        pcs.append((pc, bool(m.reg_read(arm.UC_ARM_REG_CPSR) & 32)))

    def data_read(m, access, addr, size, value, _):
        reads.append((addr, size))

    def no_write(m, access, addr, size, value, _):
        raise ValueError(f'Unexpected store before first Windows context read: {addr:#x}')

    u.hook_add(uc.UC_HOOK_CODE, instruction)
    u.hook_add(uc.UC_HOOK_MEM_READ, data_read)
    u.hook_add(uc.UC_HOOK_MEM_WRITE, no_write)
    # Do not execute the first CP15 write or any MMU bring-up.
    stop = jump + 0x20
    u.emu_start(branch, stop, count=12)
    require(u.reg_read(arm.UC_ARM_REG_PC) == stop and pcs == [(branch, False), (jump, False)] +
            [(jump + n, True) for n in (0xc, 0xe, 0x12, 0x14, 0x18, 0x1c)], 'Wrong ARM/Thumb entry path')
    require(reads == [(jump + 8, 4), (a.page + 0xdc, 4)], 'Wrong first Windows data reads')
    require(u.reg_read(rt.REG[0]) == a.page and u.reg_read(rt.REG[1]) == START_PA and
            u.reg_read(rt.REG[2]) == a.page + 0x18 and u.reg_read(rt.REG[4]) == struct.unpack_from('<I', blob, 0xc4)[0],
            'Windows read a different processor context')
    return {'page_pa_in_r0': hex(a.page), 'landing_pa': hex(jump), 'context_pa_in_r2': hex(a.page + 0x18),
            'first_context_word_pa': hex(reads[-1][0]), 'first_context_word': hex(u.reg_read(rt.REG[4])),
            'stopped_before_cp15_write': True}
