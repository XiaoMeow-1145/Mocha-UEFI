#!/usr/bin/python3 -B
"""Run the 15035 AP confirmation producer and BSP waiter on one private shared RAM page."""
import argparse
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import json
import mmap
import struct

import check
from check import BASE, STACK, TABLE, arm, need, rt, uc

PAGE, ROW, FLAG = 4096, 0x38, 0x0f
KPCR, SECOND = 0x46000000, 0x47000000
ENUM_SHA = '236fadf8ee83ffec627d4d93db66ba98dfdecef3a3b59aed0e3723ef93912881'
FAIL = 0xc0000001
PC, LR, SP = arm.UC_ARM_REG_PC, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_SP
RW, RX = uc.UC_PROT_READ | uc.UC_PROT_WRITE, uc.UC_PROT_READ | uc.UC_PROT_EXEC
RESULT = check.HERE / 'ack-pair.json'


@dataclass(frozen=True)
class Case:
    name: str
    written: int | None
    slot: int = 2
    key: int = 2
    number: int = 2
    source: str = 'candidate_four'
    eligible: bool = True
    scan: bool = True
    callback: int = 0
    after: int = 0


CASES = (
    Case('slot-1', 1, slot=1, key=1, number=1), Case('slot-2', 2),
    Case('slot-3', 3, slot=3, key=3, number=3),
    Case('compacted-slot-1-key-2', 1, slot=1, number=1, source='gap_uid1'),
    Case('compacted-slot-1-key-3', 2, slot=1, key=3, source='gap_uid1'),
    Case('compacted-slot-index-as-key', None, slot=1, key=1, number=1, source='gap_uid1'),
    Case('untouched-enumeration-flags', None, eligible=False),
    Case('zero-location-control', 2, number=0, eligible=False),
    Case('scanning-disabled', None, scan=False), Case('callback-failed', None, callback=FAIL),
    Case('last-accepted-delay', 2, after=399), Case('first-late-delay', 2, after=400),
)


def machine(image):
    u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    u.mem_map(BASE, (len(image) + PAGE - 1) & -PAGE, RX)
    u.mem_write(BASE, image)
    u.mem_protect(BASE + 0x25000, 3 * PAGE, RW)
    u.mem_map(STACK, PAGE, RW)
    u.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
    u.reg_write(SP, STACK + 0x800)
    u.mem_write(BASE + 0x265b0, rt.pack(TABLE))
    return u


def produce(ap, case, n, mirror):
    # Inputs at callback return. The callback, processor identity and entry into phase 4 are not replayed.
    ap.mem_map(KPCR, PAGE, uc.UC_PROT_READ)
    ap.cpr_write(15, 0, 13, 0, 4, 0, False, KPCR)
    ap.mem_write(KPCR + 0x594, rt.pack(2))  # Nonzero processor path.
    ap.mem_write(KPCR + 0x992, bytes((1, 1)))
    ap.mem_write(KPCR + 0x99c, bytes((0, case.number)))
    ap.mem_write(STACK + 0x808, rt.pack(case.key))
    ap.reg_write(rt.REG[0], case.callback)
    ap.mem_map(SECOND, PAGE, uc.UC_PROT_READ)
    ap.mem_write(SECOND, mirror)
    for rva, val in ((0x265b4, SECOND), (0x265c0, n), (0x26308, 1)):
        ap.mem_write(BASE + rva, rt.pack(val))
    ap.mem_write(BASE + 0x265ac, bytes([case.scan]))
    writes, scans = [], []

    def store(u, access, addr, size, value, _):
        writes.append((u.reg_read(PC) - BASE, addr - TABLE, size, value))

    def enter(u, addr, size, _):
        need(u.reg_read(LR) == BASE + 0x5711 and u.reg_read(rt.REG[0]) == case.key,
             'Unexpected scanner caller or key')
        scans.append(addr - BASE)

    ap.hook_add(uc.UC_HOOK_MEM_WRITE, store, begin=TABLE, end=TABLE + PAGE - 1)
    ap.hook_add(uc.UC_HOOK_CODE, enter, begin=BASE + 0x5ba0, end=BASE + 0x5ba0)
    stop = BASE + (0x1156a if case.callback else 0x5710)
    ap.emu_start(BASE + 0x56cb, stop, count=2000)
    need(ap.reg_read(PC) == stop and scans == ([] if case.callback else [0x5ba0]), 'AP path incomplete')
    return writes


def run(image, rowset, case, shared):
    seed = bytes.fromhex(rowset['table_hex'])
    n = rowset['enabled_count']
    need(len(seed) == ROW * rowset['descriptor_count'] and case.slot < n and
         all(seed[i * ROW + 12:i * ROW + 20] == bytes(8) for i in range(n)), 'Unexpected enumeration rows')
    ids = [struct.unpack_from('<I', seed, i * ROW)[0] for i in range(n)]
    need(ids == ([0, 2, 3] if case.source == 'gap_uid1' else [0, 1, 2, 3]), 'Wrong key order')
    expected = bytearray(seed + bytes([0xa5]) * (PAGE - len(seed)))
    if case.eligible:
        for i in range(n):
            expected[i * ROW + 12] = 1
    off = case.slot * ROW + FLAG
    expected[off] = 0x7e  # Stale success: only the BSP is allowed to clear it.
    shared[:] = expected
    ptr = ctypes.addressof(ctypes.c_ubyte.from_buffer(shared))
    bsp, ap = machine(image), machine(image)
    bsp.mem_map_ptr(TABLE, PAGE, RW, ptr)
    ap.mem_map_ptr(TABLE, PAGE, RW, ptr)
    polls = delays = nonzero = 0
    bsp_writes = []

    def store(u, access, addr, size, value, _):
        if not (STACK <= addr and addr + size <= STACK + PAGE):
            bsp_writes.append((u.reg_read(PC) - BASE, addr, size, value))

    def poll(u, access, addr, size, value, _):
        nonlocal polls, nonzero
        need((u.reg_read(PC), addr, size) == (BASE + 0xc83a, TABLE + off, 1), 'BSP read wrong flag')
        polls += 1
        nonzero += bool(shared[off])

    def delay(u, addr, size, _):
        nonlocal delays
        need(u.reg_read(LR) == BASE + 0xc85d and u.reg_read(rt.REG[0]) == 1000, 'Unexpected delay call')
        delays += 1
        if case.after and delays == case.after:
            u.emu_stop()  # Run the other CPU between this modeled delay and the next poll.
        else:
            u.reg_write(PC, u.reg_read(LR))

    try:
        bsp.hook_add(uc.UC_HOOK_MEM_WRITE, store)
        bsp.hook_add(uc.UC_HOOK_MEM_READ, poll, begin=TABLE, end=TABLE + PAGE - 1)
        bsp.hook_add(uc.UC_HOOK_CODE, delay, begin=BASE + 0x6654, end=BASE + 0x6654)
        bsp.reg_write(rt.REG[7], case.slot)
        bsp.emu_start(BASE + 0x31591, BASE + 0x315b6, count=32)
        expected[off] = 0
        need(bsp.reg_read(PC) == BASE + 0x315b6 and bsp.reg_read(rt.REG[9]) == TABLE + off - FLAG
             and bsp_writes == [(0x315b2, TABLE + off, 1, 0)] and shared[:] == expected,
             'BSP did not clear the selected row')
        resume = BASE + 0x315d1  # Successful wake assumed; neither CPU maps a parking page.
        if case.after:
            bsp.emu_start(resume, BASE + 0x315da, count=120100)
            need(bsp.reg_read(PC) == BASE + 0x6654 and delays == polls == case.after and not nonzero,
                 'Wait did not reach the requested delay')
            resume = bsp.reg_read(LR)
        writes = produce(ap, case, n, seed)
        want_writes = []
        if case.written is not None:
            pos = ROW * case.written
            loc = case.number << 16
            want_writes = [(0x5c6c, pos + FLAG, 1, 1), (0x5c70, pos + 13, 1, 1), (0x5c72, pos + 16, 4, loc)]
            if not loc:
                want_writes.append((0x5cc4, pos + 12, 1, 1))
            for _, at, size, value in want_writes:
                expected[at:at + size] = value.to_bytes(size, 'little')
        need(writes == want_writes and shared[:] == expected, 'Unexpected producer write: ' + case.name)
        bsp.emu_start(resume, BASE + 0x315da, count=120100)
        status = bsp.reg_read(rt.REG[0])
        need(bsp.reg_read(PC) == BASE + 0x315da, 'Wait did not return')
        bsp.emu_start(BASE + 0x315db, 0, count=2)
        dest = bsp.reg_read(PC) - BASE
        hit = case.written == case.slot
        want = 0 if hit and case.after < 400 else FAIL
        need((polls, delays, nonzero) == ((case.after + 1, case.after, 1) if hit else (10000, 10000, 0)) and
             status == want and dest == (0x315e0 if want == 0 else 0x31798), 'Wrong BSP outcome: ' + case.name)
        need(shared[:] == expected and bsp_writes[1:] == [(0xc84e, BASE + 0x26300, 4, delays)],
             'Unexpected change during wait')
        flags = [at // ROW for rva, at, _, _ in writes if rva == 0x5c6c]
        return dict(case=case.name, enumeration_fixture=case.source, row_ids=ids, bsp_slot=case.slot,
                    callback_key=case.key, callback_status=hex(case.callback), modeled_location=[0, case.number],
                    scanner_enabled=case.scan, modeled_row_0c=case.eligible, producer_after_delays=case.after,
                    ack_written_slots=flags, polls=polls, modeled_delay_calls=delays, nonzero_polls=nonzero,
                    wait_status=hex(status), caller_branch_rva=hex(dest))
    finally:
        ap.mem_unmap(TABLE, PAGE)
        bsp.mem_unmap(TABLE, PAGE)


def measure():
    data = (check.HERE.parent / 'cpu-hal-enumeration/receipt.json').read_bytes()
    need(sha256(data).hexdigest() == ENUM_SHA, 'Changed HAL enumeration receipt')
    tables = json.loads(data)['cases']
    image, _, _ = check.inputs()
    results = []
    for case in CASES:
        with mmap.mmap(-1, PAGE) as page:
            results.append(run(image, tables[case.source]['enumeration'], case, page))
    return dict(schema='mocha-ap-ack-pair-v1', boot_wim=check.WIM_SHA, hal=check.HAL_SHA,
                kernel=check.NT_SHA, enumeration_receipt=ENUM_SHA, cases=results,
                startup_request_assumed_success=True, callback_and_processor_state_modeled=True,
                same_shared_ram=True, confirmation_set_by_host=False, steps_interleaved_not_concurrent=True,
                physical_wake_observed=False, windows_booted=False, windows_scheduled_four=None)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true')
    mode.add_argument('--verify', action='store_true')
    args = cli.parse_args()
    if args.record and RESULT.exists():
        cli.error('Receipt already exists; use --verify')
    data = json.dumps(measure(), sort_keys=True, indent=2).encode('ascii') + bytes([10])
    if args.record:
        with RESULT.open('xb') as stream:
            stream.write(data)
    elif args.verify:
        need(RESULT.read_bytes() == data, 'Paired confirmation receipt differs')
    else:
        print(data.decode('ascii'), end='')
        return
    print(len(CASES), 'paired cases; receipt SHA-256:', sha256(data).hexdigest())


if __name__ == '__main__':
    main()
