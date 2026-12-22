"""Replay the stock mailbox selector with the complete, unedited post-fill table.

The normal successful path stops before the first context-copy call. This is
an isolated consumer of an enumerated table, not the full boot-time sequence:
its capacity is set to the observed pass-zero descriptor count, which later
HAL initialization can replace. No context, mapped mailbox or AP is provided.
"""
from hashlib import sha256
import struct

import pefile
import unicorn as uc
from unicorn import arm_const as arm

from hal import BASE, HAL_SHA256, PAGE, ROW, ROW_PTR, DESCRIPTORS

TABLE, STACK, RET, CONTEXT = 0x41000000, 0x42000000, 0x43000000, 0x46000000
RX, RW = uc.UC_PROT_READ | uc.UC_PROT_EXEC, uc.UC_PROT_READ | uc.UC_PROT_WRITE


def need(value, message):
    if not value:
        raise ValueError(message)


def check_slots(raw, enumerated, indexes):
    need(sha256(raw).hexdigest() == HAL_SHA256, 'wrong ARMNT HAL')
    capacity = enumerated['descriptor_count']
    table = bytes.fromhex(enumerated['table_hex'])
    need(1 <= capacity <= 4 and enumerated['row_stride'] == ROW and len(table) == capacity * ROW,
         'unexpected enumeration output')
    with pefile.PE(data=raw, fast_load=True) as pe:
        image = pe.get_memory_mapped_image()
    return [_select(image, table, capacity, i) for i in indexes]


def _select(image, table, capacity, index):
    need(0 <= index <= 4, 'outside the bounded Mocha index fixture')
    u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    u.mem_map(BASE, (len(image) + PAGE - 1) & -PAGE, RX); u.mem_write(BASE, image)
    for addr, perm in ((TABLE,uc.UC_PROT_READ),(STACK,RW),(RET,RX)):
        u.mem_map(addr, PAGE, perm)
    u.mem_write(TABLE, table); u.mem_write(BASE + ROW_PTR, struct.pack('<I', TABLE))
    u.mem_write(BASE + DESCRIPTORS, struct.pack('<I', capacity))
    u.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
    u.reg_write(arm.UC_ARM_REG_R0, index); u.reg_write(arm.UC_ARM_REG_R1, CONTEXT)
    u.reg_write(arm.UC_ARM_REG_SP, STACK + PAGE - 16); u.reg_write(arm.UC_ARM_REG_LR, RET | 1)
    pcs, reads, slots = [], [], []

    def visit(machine, pc, _n, _):
        pcs.append(pc - BASE)
        if pc == BASE + 0x5226:
            # R5 is callee-saved: capture it at the row load, before the final POP.
            slots.append(machine.reg_read(arm.UC_ARM_REG_R5) - TABLE)
        if pc == BASE + 0x5238:
            machine.emu_stop()  # before BL to the context copier, not after it

    def read(_m, _access, addr, n, _v, _):
        need(TABLE <= addr and addr + n <= TABLE + len(table), 'selector read outside post-fill table')
        reads.append((addr - TABLE, n))

    def write(_m, _access, addr, n, _v, _):
        need(STACK <= addr and addr + n <= STACK + PAGE, 'unexpected selector write')

    u.hook_add(uc.UC_HOOK_CODE, visit, begin=BASE + 0x5208, end=BASE + 0x5261)
    u.hook_add(uc.UC_HOOK_MEM_READ, read, begin=TABLE, end=TABLE + PAGE - 1)
    u.hook_add(uc.UC_HOOK_MEM_WRITE, write)
    u.emu_start(BASE + 0x5209, RET, count=100)
    pc = u.reg_read(arm.UC_ARM_REG_PC); status = dest = offset = None
    bytes_read = {a+j for a,n in reads for j in range(n)}
    if pc == RET:
        status = u.reg_read(arm.UC_ARM_REG_R0)
        need(status == 0xc000000d and pcs[-2:] == [0x5260,0x525a], 'unexpected HAL return')
        if 0x5226 not in pcs:
            need(index >= capacity and not reads and not slots and 0x5218 not in pcs, 'count bound was not the refusal')
            cause = 'outside_capacity'
        else:
            offset, = slots
            need(index < capacity and offset == index*ROW and bytes_read == set(range(offset+24,offset+32))
                 and table[offset+24:offset+32] == bytes(8) and 0x522e not in pcs, 'not a zero-PA slot')
            cause = 'no_parked_address'
    else:
        offset, = slots
        dest = u.reg_read(arm.UC_ARM_REG_R0)
        need(pc == BASE+0x5238 and pcs[-1] == 0x5238 and offset == index*ROW and index < capacity,
             'did not reach the stock context copy call site')
        need(bytes_read == set(range(offset+24,offset+36)) and u.reg_read(arm.UC_ARM_REG_R2) == 0x3a0 and
             dest == struct.unpack_from('<I', table, offset+32)[0] + 0x18, 'unexpected mapped destination')
        cause = 'selected_before_copy'
    need(bytes(u.mem_read(TABLE, len(table))) == table, 'processor records changed')
    return dict(index=index, result=cause, status=status, slot_byte_offset=offset, copy_destination=dest,
                record_byte_reads=[list(pair) for pair in reads], context_copied=False)
