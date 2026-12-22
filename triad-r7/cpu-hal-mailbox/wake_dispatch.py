#!/usr/bin/python3 -B
"""Replay the shipped HAL's FADT gate and BSP wake decision, not a device boot."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import sys

import pefile

sys.dont_write_bytecode = True
import check
from check import BASE, CONTEXT, KVA, STACK, TABLE, arm, need, rt, uc
from wake_field import field_inputs

RESULT = Path(__file__).with_name('wake-dispatch.json')
DATA, CALLBACK, FRAME = 0x46000000, 0x47000000, STACK + 0x800
INDEX, ID, MPIDR = 2, 1, 0x80000003  # Distinguish row index, GICC ID and low affinity.
ROW = TABLE + INDEX * 0x38
ENTRY_PA, START_VA, PARK_PA = 0x22002200, 0x86001000, 0x21005000
FAIL, UNSUP, NO_RETRY, INVALID = 0xc0000001, 0xc00000bb, 0xc0000483, 0xc000000d


@dataclass(frozen=True)
class Case:
    name: str
    route: str
    status: int | None = UNSUP
    flags: int | None = None
    revision: int | None = None
    version: int | None = None
    cpu_on: int | None = None
    callback: int | None = None
    zero_mailbox: bool = False
    caller_only: bool = False


CASES = (
    Case('field-no-callback', 'failed'),
    Case('field-callback-success', 'callback-wait', callback=0),
    Case('field-callback-failure', 'callback-failed', callback=FAIL),
    Case('hvc-bit-alone', 'failed', flags=2),
    Case('older-revision', 'callback-wait', flags=3, revision=4, callback=1),
    Case('psci-version-0.1', 'failed', flags=1, version=1),
    Case('psci-0.2-primary-success', 'wait', 0, flags=1, version=2, cpu_on=0, callback=FAIL),
    Case('psci-1.0-primary-success', 'wait', 0, flags=3, version=0x10000, cpu_on=0),
    Case('already-on-no-callback', 'failed', FAIL, flags=1, version=2, cpu_on=-4),
    Case('already-on-fallback-success', 'callback-wait', FAIL, flags=1, version=2, cpu_on=-4, callback=0),
    Case('on-pending-fallback-failure', 'callback-failed', FAIL, flags=3, version=2, cpu_on=-5, callback=FAIL),
    Case('caller-nonretryable', 'failed', NO_RETRY, callback=0, caller_only=True),
    Case('mailbox-writer-rejected', 'mailbox-rejected', None, callback=0, zero_mailbox=True),
)


def variant(fadt, case):
    table = bytearray(fadt)
    if case.flags is not None:
        struct.pack_into('<H', table, 129, case.flags)
    if case.revision is not None:
        table[8] = case.revision
    table[9] = (table[9] - sum(table)) & 255
    return bytes(table)


def replay(image, fadt, case):
    table = variant(fadt, case)
    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    m.mem_map(BASE, (len(image) + 4095) & ~4095)
    m.mem_write(BASE, image)
    for addr in (DATA, TABLE, CONTEXT, STACK, KVA):
        m.mem_map(addr, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    m.mem_map(CALLBACK, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    m.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
    m.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
    m.reg_write(arm.UC_ARM_REG_SP, FRAME)
    rd = m.reg_read
    reg = lambda i: rd(rt.REG[i])
    pc = lambda: rd(arm.UC_ARM_REG_PC) - BASE
    word = lambda addr: struct.unpack('<I', m.mem_read(addr, 4))[0]
    put = lambda addr, v: m.mem_write(addr, struct.pack('<I', v & 0xffffffff))
    method = lambda: word(word(BASE + 0x25004) + 4)

    def at(addr, fn):
        m.hook_add(uc.UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr)

    def reply(v):
        m.reg_write(rt.REG[0], v & 0xffffffff)
        m.reg_write(arm.UC_ARM_REG_PC, rd(arm.UC_ARM_REG_LR))

    def run(start, stop=None):
        m.emu_start((BASE + start) | 1, 0 if stop is None else BASE + stop, count=30000)
        if stop is not None:
            need(pc() == stop, case.name + ': incomplete HAL segment')

    queries, versions, requests, calls, writer, primary = [], [], [], [], [], []
    def lookup():
        queries.append([reg(i) for i in range(4)])
        reply(DATA)

    def firmware():
        p = reg(0)
        need(STACK <= p <= STACK + 4096 - 24, 'firmware request outside stack')
        entry = list(struct.unpack('<6I', m.mem_read(p, 24)))
        if entry[0] == 0:
            need(case.version is not None and entry == [0, 0x84000000, 0, 0, 0, 0], 'version request')
            versions.append(entry[1]); value = case.version
        else:
            need(case.cpu_on is not None and entry == [1, 0x84000003, MPIDR & 0xffffff, ENTRY_PA, PARK_PA, 0],
                 'CPU_ON request: ' + repr(entry))
            requests.append(entry[1:5]); value = case.cpu_on
        put(p + 20, value)
        reply(0)  # The request goes no farther than this synthetic firmware boundary.

    m.mem_write(DATA, table)
    m.reg_write(rt.REG[4], DATA + 0xf00)
    at(BASE + 0xe3f8, lookup)
    at(BASE + 0x5604, firmware)
    run(0x3705c, 0x3707c)  # The lookup result is supplied; the bounded table copy is real.
    need(queries == [[DATA + 0xf00, 0x50434146, 0, 0]] and
         bytes(m.mem_read(BASE + 0x260e0, 268)) == table and method() == 0, 'FADT copy or initial method')
    for stop in (0x36996, 0x3697e):
        at(BASE + stop, m.emu_stop)
    run(0x3692c)
    mode, slot = word(BASE + 0x25b20), method()
    need(pc() == (0x36996 if case.version is None else 0x3697e) and
         mode == (0 if case.version is None else (2 if table[129] & 2 else 1)) and
         slot == (2 if case.version in (2, 0x10000) else 0) and len(versions) == int(case.version is not None),
         case.name + ': FADT feature gate')

    # The actual MADT has no AP row. Supply one to test the later decision in isolation.
    cold = bytes([255]) * 4 + bytes(4092)
    m.mem_write(CONTEXT, check.BLOB); m.mem_write(KVA, cold)
    put(BASE + 0x265b0, TABLE); put(BASE + 0x265c4, 4)
    put(ROW, ID); m.mem_write(ROW + 0xf, bytes([1]))
    put(ROW + 0x18, 0 if case.zero_mailbox else PARK_PA); put(ROW + 0x20, KVA); put(ROW + 0x30, MPIDR)
    put(BASE + 0x262f8, ENTRY_PA); put(BASE + 0x262fc, 0); put(BASE + 0x26304, START_VA)
    obj = DATA + 0x800
    put(BASE + 0x265b8, obj); put(obj + 8, DATA + 0xc00)
    put(obj + 0x40, CALLBACK | 1 if case.callback is not None else 0)
    put(FRAME + 0x44, ID); m.reg_write(arm.UC_ARM_REG_SP, FRAME)
    m.reg_write(rt.REG[7], INDEX); m.reg_write(rt.REG[10], CONTEXT)

    def platform():
        args = [reg(i) for i in range(4)]
        need(args == [DATA + 0xc00, ID, START_VA, ENTRY_PA] and case.callback is not None, 'callback arguments')
        calls.append(args)
        reply(case.callback)

    def after_writer():
        writer.append(reg(0))
        expected = bytearray(cold)
        if not case.zero_mailbox:
            struct.pack_into('<I', expected, 0, ID)
            struct.pack_into('<QII', expected, 8, ENTRY_PA, KVA + 0x18, 0xffffffff)
            expected[0x18:0x3b8] = check.BLOB
        need(m.mem_read(KVA, 4096) == expected and m.mem_read(ROW + 0xf, 1) == bytes(1), 'mailbox publication')

    at(BASE + 0x315ba, after_writer)
    if case.caller_only:  # Test the caller discriminator; this is not a firmware return code.
        at(BASE + 0xc870, lambda: reply(NO_RETRY))
    at(BASE + 0x315c6, lambda: primary.append(reg(0)))
    at(CALLBACK, platform)
    stops = {0x315d6: 'wait', 0x31784: 'failed', 0x315e6: 'mailbox-rejected'}
    for stop in stops:
        at(BASE + stop, m.emu_stop)
    run(0x31580)
    route = ('callback-' if calls else '') + stops.get(pc(), 'unknown')
    need(route == case.route and len(calls) <= 1 and writer == [INVALID if case.zero_mailbox else 0] and
         primary == ([] if case.status is None else [case.status]) and len(requests) == int(case.cpu_on is not None),
         case.name + ': wake decision: ' + str((route, writer, primary, requests)))
    if route.endswith('wait'):
        need(reg(0) == ROW + 0xf and m.mem_read(ROW + 0xf, 1) == bytes(1), 'expected unconfirmed target row')
    return dict(case=case.name, fadt_unchanged=table == fadt, arm_boot_flags=table[129:131].hex(), revision=table[8],
                mode=mode, cpu_on_method=slot, modeled_version=case.version, modeled_cpu_on_result=case.cpu_on,
                cpu_on_requests=requests, modeled_callback_result=case.callback, callback_args=calls,
                primary_injected=case.caller_only, mailbox_status=hex(writer[0]),
                primary_status=hex(primary[0]) if primary else None, route=route, stop_rva=hex(pc()))


def verify_field_slots(raw_hal, madt, facts):
    # Feed actual published bytes to both original HAL passes, then their output to the selector.
    directory = Path(__file__).resolve().parents[1] / 'cpu-hal-enumeration'
    sys.path.insert(0, str(directory))
    try:
        import hal as enumeration
        import selector
    finally:
        sys.path.pop(0)
    need(all(Path(mod.__file__).resolve().parent == directory for mod in (enumeration, selector)),
         'unexpected enumeration helper')
    need(check.media.digest(madt) == facts['sha256'], 'field MADT digest mismatch')
    rows = enumeration.consume(raw_hal, madt)
    need((rows['count_status'], rows['fill_status'], rows['descriptor_count'], rows['enabled_count']) ==
         (0, 0, 1, 1) and [r['uid'] for r in rows['rows']] == [0], 'field CPU0 enumeration')
    bsp, *aps = selector.check_slots(raw_hal, rows, range(4))
    need(bsp['result'] == 'selected_before_copy' and bsp['slot_byte_offset'] == 0 and
         [s['index'] for s in aps] == [1, 2, 3] and all(s['result'] == 'outside_capacity' and
         s['status'] == INVALID and not s['record_byte_reads'] and not s['context_copied'] for s in aps),
         'unexpected selection using field MADT and first-pass capacity')


def measure():
    field, hal = field_inputs()
    need(check.media.digest(hal) == check.HAL_SHA, 'wrong HAL')
    with pefile.PE(data=hal) as pe:
        need(pe.FILE_HEADER.Machine == 0x1c4 and pe.OPTIONAL_HEADER.ImageBase == BASE and
             pe.VS_FIXEDFILEINFO[0].FileVersionLS == 15035 << 16, 'wrong HAL architecture or build')
        image = pe.get_memory_mapped_image()
    verify_field_slots(hal, bytes.fromhex(field.pop('madt_hex')), field['madt'])
    fadt = bytes.fromhex(field.pop('fadt_hex'))
    need(check.media.digest(fadt) == '9c588551eed98af9de40adb146e14bc0a1868cc62856b320fc7ee094b0d961a9',
         'wrong field-model FADT')
    return dict(field=field, cases=[replay(image, fadt, c) for c in CASES],
                synthetic_row=dict(index=INDEX, interface_id=ID, mpidr=hex(MPIDR)),
                firmware_calls_intercepted=True, platform_callback_modeled=True,
                complete_hal_start_executed=False, physical_ap_entry_observed=False, physical_scheduling_observed=False)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true', help='create a new receipt, never overwrite one')
    mode.add_argument('--verify', action='store_true')
    args = cli.parse_args()
    raw = (json.dumps(measure(), indent=2, sort_keys=True) + '\n').encode('ascii')
    if args.record:
        with RESULT.open('xb') as out:
            out.write(raw)
    elif args.verify:
        need(raw == RESULT.read_bytes(), 'wake dispatch receipt differs')
        print(f'Field MADT: CPU0 only, indices 1-3 rejected before row read. '
              f'{len(CASES)} wake dispatch cases matched; no physical CPU was started.')
    else:
        sys.stdout.buffer.write(raw)
