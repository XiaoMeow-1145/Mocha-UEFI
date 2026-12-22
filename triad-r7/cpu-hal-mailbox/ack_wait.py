#!/usr/bin/python3
"""Replay the 15035 BSP's normal startup acknowledgment check, not a physical boot."""
import argparse
import json
import struct

import check
from check import BASE, KVA, STACK, TABLE, arm, need, rt, uc

FAIL = 0xc0000001
ROW, FLAG, COUNT = 0x38, 0x0f, BASE + 0x26300
# Name, delay returns before injection (None = never), row delta, delays, polls, status.
CASES = (
    ('before-first-poll', 0, 0, 0, 1, 0),
    ('last-success', 399, 0, 399, 400, 0),
    ('first-late', 400, 0, 400, 401, FAIL),
    ('last-sampled', 9999, 0, 9999, 10000, FAIL),
    ('after-final-poll', 10000, 0, 10000, 10000, FAIL),
    ('absent', None, 0, 10000, 10000, FAIL),
    ('other-processor', 1, -1, 10000, 10000, FAIL),
)


def replay(image, index, interface, physical, consumed, case):
    name, after, delta, expected_delays, expected_polls, status = case
    u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    u.mem_map(BASE, (len(image) + 4095) & ~4095)
    u.mem_write(BASE, image)
    for address in (TABLE, STACK, KVA):
        u.mem_map(address, 4096)
    u.mem_write(KVA, consumed)
    u.mem_write(BASE + 0x265b0, rt.pack(TABLE))
    u.mem_write(COUNT, rt.pack(0xffffffff))
    row = index * ROW
    table = bytearray(4096)
    struct.pack_into('<I', table, row, interface)
    struct.pack_into('<QI', table, row + 0x18, physical, KVA)
    table[row + FLAG] = 1  # Stale success; the actual caller must clear it first.
    u.mem_write(TABLE, bytes(table))
    flag = TABLE + row + FLAG
    u.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
    u.reg_write(arm.UC_ARM_REG_SP, STACK + 0x800)
    u.reg_write(rt.REG[7], index)
    writes = []
    polls = delays = observed = barriers = 0

    def store(m, access, addr, size, value, _):
        if not (STACK <= addr and addr + size <= STACK + 4096):
            writes.append((m.reg_read(arm.UC_ARM_REG_PC) - BASE, addr, size, value))

    def read_flag(m, access, addr, size, value, _):
        nonlocal polls, observed
        need((addr, size, m.reg_read(arm.UC_ARM_REG_PC)) == (flag, 1, BASE + 0xc83a),
             'Unexpected processor-table read: ' + name)
        polls += 1
        observed += bool(m.mem_read(addr, 1)[0])

    def no_mailbox(*_):
        raise AssertionError('BSP acknowledgment accessed the consumed parking page: ' + name)

    def inject():
        off = row + delta * ROW + FLAG
        table[off] = 1
        u.mem_write(TABLE + off, bytes([1]))

    def delay(m, pc, size, _):
        nonlocal delays
        lr = m.reg_read(arm.UC_ARM_REG_LR)
        need(lr == BASE + 0xc85d and m.reg_read(rt.REG[0]) == 1000, 'Unexpected delay call')
        delays += 1
        if delays == after:
            inject()
        m.reg_write(arm.UC_ARM_REG_PC, lr)  # No hardware timer or elapsed-time claim.

    def barrier(m, pc, size, _):
        nonlocal barriers
        barriers += 1
        need(len(writes) == 1, 'Diagnostic count stored before the barrier')

    u.hook_add(uc.UC_HOOK_MEM_WRITE, store)
    u.hook_add(uc.UC_HOOK_MEM_READ, read_flag, begin=TABLE, end=TABLE + 4095)
    u.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, no_mailbox, begin=KVA, end=KVA + 4095)
    u.hook_add(uc.UC_HOOK_CODE, delay, begin=BASE + 0x6654, end=BASE + 0x6654)
    u.hook_add(uc.UC_HOOK_CODE, barrier, begin=BASE + 0xc846, end=BASE + 0xc846)
    # Run the real row selection and clear, stopping at the mailbox writer call.
    u.emu_start(BASE + 0x31591, BASE + 0x315b6, count=32)
    table[row + FLAG] = 0
    need(u.reg_read(arm.UC_ARM_REG_PC) == BASE + 0x315b6 and u.reg_read(rt.REG[9]) == flag - FLAG
         and u.mem_read(TABLE, 4096) == table and writes == [(0x315b2, flag, 1, 0)], 'Wrong acknowledgment clear')
    if after == 0:
        inject()
    # Mailbox/entry ran separately. Resume on the successful wake-request branch only.
    u.emu_start(BASE + 0x315d1, BASE + 0x315da, count=120100)
    need(u.reg_read(arm.UC_ARM_REG_PC) == BASE + 0x315da, 'Wait helper did not return')
    actual = u.reg_read(rt.REG[0])
    u.emu_start(BASE + 0x315db, 0, count=2)  # Test the caller's signed status branch.
    dest = u.reg_read(arm.UC_ARM_REG_PC) - BASE
    sampled = int(after is not None and delta == 0 and after < 10000)
    need((actual, delays, polls, observed, barriers) == (status, expected_delays, expected_polls, sampled, 1)
         and dest == (0x315e0 if status == 0 else 0x31798), 'Unexpected wait decision: ' + name)
    need(writes == [(0x315b2, flag, 1, 0), (0xc84e, COUNT, 4, delays)]
         and u.mem_read(COUNT, 4) == rt.pack(delays) and u.mem_read(TABLE, 4096) == table
         and u.mem_read(KVA, 4096) == consumed, 'Changed record, mailbox or diagnostic count: ' + name)
    return dict(case=name, injected_after_delays=after, injected_row_delta=delta if after is not None else None,
                delay_calls=delays, polls=polls, nonzero_samples=observed, wait_status=hex(actual), caller_rva=hex(dest))


def exercise():
    image, raw, syms = check.inputs()
    need(struct.unpack_from('<II', image, 0xc868) == (COUNT, FAIL), 'Wrong wait-helper literals')
    index, iface = 2, 1  # Windows row index is deliberately not the GIC interface number.
    ap = rt.AP(raw, syms, index, iface)
    ap.enter()
    start, template = check.landing.prepare(image, BASE)
    page, status, _ = check.publish(image, bytes(ap.m.mem_read(ap.page, 4096)), ap.page, index, 4, iface, start)
    need(status == 0, 'Normal mailbox writer failed')
    entry = check.landing.consume(ap, page, check.BLOB, start, template, raw)
    consumed = bytes(ap.m.mem_read(ap.page, 4096))
    need(consumed[8:16] == bytes(8) and consumed[0xf20:0xf24] == rt.pack(rt.GONE), 'Mailbox was not consumed')
    return dict(boot_wim=check.WIM_SHA, hal=check.HAL_SHA, kernel=check.NT_SHA, resident=check.RES_SHA,
                processor_index=index, gic_interface=iface, consumed_page_sha256=check.media.digest(consumed),
                windows_entry=entry, cases=[replay(image, index, iface, ap.page, consumed, c) for c in CASES],
                wake_request_assumed_success=True, acknowledgment_changes_injected=True, real_time_measured=False,
                os_ack_producer_executed=False, physical_cpu_count=None, windows_booted=False, media_modified=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    data = json.dumps(exercise(), indent=2, sort_keys=True) + chr(10)
    if args.verify:
        need(data.encode('ascii') == (check.HERE / 'ack-wait.json').read_bytes(), 'Acknowledgment receipt differs')
        print('7 startup acknowledgment cases matched; no board or real timer used.')
    else:
        print(data, end='')
