#!/usr/bin/python3 -B
"""Replay the OEM Linux bookkeeping for AP arrival. Never enter a reset or power routine."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

import unicorn as uc
from unicorn import arm_const as arm

sys.dont_write_bytecode = True
import verify

HERE = Path(__file__).resolve().parent
RECEIPT = HERE / 'arrival.json'
SNAPSHOT = '1e580d2f658af816ad7fca683f62c6d42f1602537b05efb7c062db41331a58ef'
AP_HASH = '31cffe52a1c5089c7d37972f02a1e370248df48b81f36cc524535df7771b4303'
PREP, AP, BOOT = 0xc0d32230, 0xc08f4a90, 0xc08f4698
RESET, SET_BIT, FIQ = 0xc0d32384, 0xc02b5d50, 0xc0024a40
INIT, POWER, PRESENT = 0xc0deb448, 0xc0deb450, 0xc0deb480
FLAG, MAP = INIT + 4, 0xc0df5908
POWER_PTR, PRESENT_PTR = 0xc0e24370, 0xc090ee5c
STACK, RETURN = 0x24000000, 0x24002000
IDENTITY, ROTATED = (0, 1, 2, 3), (0, 2, 3, 1)
CLEAR, SET = 0xc08f49e0, 0xc08f49c0  # stop on the decision, before either branch body
REG = [getattr(arm, 'UC_ARM_REG_R' + str(i)) for i in range(13)]
need = verify.require


def inputs():
    raw = (HERE / 'snapshot.json').read_bytes()
    need(hashlib.sha256(raw).hexdigest() == SNAPSHOT, 'different retained OEM snapshot')
    data = json.loads(raw)
    verify.evaluate(data)  # recheck the original boot, Image, machine table and linked ARM slices
    chunks = {int(c['address'], 16): bytes.fromhex(c['hex']) for c in data['chunks']}
    syms = {s['name']: int(s['address'], 16) for s in data['symbols']}
    expected = dict(tegra_smp_prepare_cpus=PREP, tegra_secondary_init=AP, tegra_boot_secondary=BOOT,
                    tegra_cpu_reset_handler_init=RESET, _set_bit=SET_BIT, fiq_glue_resume=FIQ,
                    tegra_cpu_init_bits=INIT, tegra_cpu_power_up_by_fc=POWER, cpu_present_bits=PRESENT,
                    cpu_present_mask=PRESENT_PTR, tegra_cpu_power_mask=POWER_PTR, __cpu_logical_map=MAP)
    need(all(syms.get(k) == v for k, v in expected.items()), 'different linked callbacks or data')
    need(struct.unpack_from('<3I', chunks[syms['tegra_smp_ops']], 4) == (PREP, AP, BOOT) and
         len(chunks[AP]) == 100 and hashlib.sha256(chunks[AP]).hexdigest() == AP_HASH and
         chunks[POWER_PTR] == struct.pack('<I', POWER) and chunks[PRESENT_PTR] == struct.pack('<I', PRESENT) and
         chunks[MAP] == struct.pack('<4I', *([0xff000000] * 4)), 'wrong callback/bitmap identities')
    return chunks


class State:
    """One serial instruction context; bitmap operations and FIQ return are named fixtures."""
    def __init__(self, chunks, mapping, present, initial):
        need(mapping[0] == 0 and sorted(mapping) == list(range(4)), 'unsafe fixture CPU index')
        m = self.m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        r, w, x = uc.UC_PROT_READ, uc.UC_PROT_WRITE, uc.UC_PROT_EXEC
        perms = {}
        for addr in (AP, PREP, BOOT, SET_BIT, FIQ, RETURN, RESET):
            perms[addr & ~4095] = r | x
        for addr in (INIT, POWER, PRESENT, POWER_PTR, PRESENT_PTR, MAP, STACK):
            need(addr & ~4095 not in perms or perms[addr & ~4095] == r | w, 'unexpected data/code overlap')
            perms[addr & ~4095] = r | w
        for page, mask in perms.items():
            m.mem_map(page, 4096, mask)
        for a in (AP, PREP, BOOT, POWER_PTR, PRESENT_PTR):
            m.mem_write(a, chunks[a])
        m.mem_write(MAP, struct.pack('<4I', *mapping))  # a scenario input, not the sentinels in the Image
        m.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
        self.put(INIT, initial); self.put(PRESENT, present); self.put(POWER, 0)
        self.bits, self.fiq, self.loads, self.writes = [], [], [], []
        self.stops = ()
        m.hook_add(uc.UC_HOOK_CODE, self.code)
        m.hook_add(uc.UC_HOOK_MEM_READ, lambda m, ac, a, n, v, _: self.loads.append((a, n)))
        m.hook_add(uc.UC_HOOK_MEM_WRITE, self.store)

    def put(self, a, v):
        self.m.mem_write(a, struct.pack('<I', v))

    def get(self, a):
        return struct.unpack('<I', self.m.mem_read(a, 4))[0]

    def store(self, machine, access, addr, size, value, _):
        if STACK <= addr and addr + size <= STACK + 4096:
            return
        pc = machine.reg_read(arm.UC_ARM_REG_PC)
        need(pc in (0xc0d3225c, 0xc08f4ae0) and (addr, size, value) == (FLAG, 1, 1),
             'unexpected non-stack store at ' + hex(pc))
        self.writes.append(pc)

    def code(self, m, pc, size, _):
        if pc in self.stops:
            m.emu_stop(); return
        if pc == SET_BIT:
            cpu, dest = (m.reg_read(REG[i]) for i in (0, 1))
            need(cpu in range(4) and dest in (INIT, POWER), 'unexpected set-bit arguments')
            self.bits.append((cpu, dest)); self.put(dest, self.get(dest) | (1 << cpu))
        elif pc == FIQ:
            self.fiq.append(m.reg_read(arm.UC_ARM_REG_LR))
        else:
            need(any(lo <= pc < hi for lo, hi in ((PREP, PREP+56), (AP, AP+88), (0xc08f469c, 0xc08f46a8),
                                                  (0xc08f498c, 0xc08f49c0))), 'outside bookkeeping at ' + hex(pc))
            return
        m.reg_write(arm.UC_ARM_REG_PC, m.reg_read(arm.UC_ARM_REG_LR))

    def run(self, start, *stops):
        self.stops = stops
        self.m.emu_start(start, 0, count=100)
        pc = self.m.reg_read(arm.UC_ARM_REG_PC)
        need(pc in stops, 'instruction budget exhausted: ' + hex(pc))
        return pc

    def visit(self, fn, arg):
        self.loads.clear(); self.bits.clear(); self.writes.clear(); self.fiq.clear()
        self.m.reg_write(arm.UC_ARM_REG_SP, STACK + 0x800)
        self.m.reg_write(arm.UC_ARM_REG_LR, RETURN)
        self.m.reg_write(REG[0], arg)
        self.run(fn, RESET if fn == PREP else RETURN)
        cpu = 0 if fn == PREP else arg
        need(self.bits == [(cpu, INIT), (cpu, POWER)] and self.fiq == ([] if fn == PREP else [0xc08f4ab8]),
             'wrong callbacks or bitmap destinations')
        return dict(init=self.get(INIT), power=self.get(POWER), flag=self.m.mem_read(FLAG, 1)[0],
                    present_word_reads=self.loads.count((PRESENT, 4)), flag_stores=list(map(hex, self.writes)))

    def route(self, logical):
        # Supply the chip-0x40 / cluster-zero guards. Only execute the two lookup and bit-test slices.
        self.loads.clear(); self.writes.clear()
        self.m.reg_write(REG[0], logical)
        self.run(0xc08f469c, 0xc08f46a8)
        first = self.m.reg_read(REG[4])
        stop = self.run(0xc08f498c, CLEAR, SET)
        second = self.m.reg_read(REG[4])
        need([(a-MAP)//4 for a,n in self.loads if MAP <= a < MAP+16 and n == 4] == [logical, first] and
             self.loads.count((POWER, 4)) == 1 and (INIT, 4) not in self.loads and (FLAG, 1) not in self.loads and
             not self.writes, 'selector did not consult power history alone')
        return [logical, first, second, 'history-set' if stop == SET else 'history-clear']


def exercise(chunks, name, limit, present, visits, expected, *, initial=0, change=None, mapping=IDENTITY):
    s = State(chunks, mapping, present, initial)
    history = [s.visit(PREP, limit)]
    for i, cpu in enumerate(visits):
        if change and i == change[0]:
            s.put(PRESENT, change[1]); s.put(POWER, change[2])
        history.append(s.visit(AP, cpu))
    actual = [(h['init'], h['power'], h['flag'], h['present_word_reads']) for h in history]
    need(actual == expected, name + ': ' + repr(actual))
    prev = 0
    for i, h in enumerate(history):
        want = [] if prev == h['flag'] else [hex(0xc08f4ae0 if i else 0xc0d3225c)]
        need(h['flag_stores'] == want, name + ': incorrect latch origin')
        prev = h['flag']
    routes = [s.route(i) for i in (1, 2, 3)]
    for logical, first, second, decision in routes:
        need((first, second) == (mapping[logical], mapping[mapping[logical]]) and
             (decision == 'history-set') == bool(expected[-1][1] & (1 << second)), name + ': target history')
    return dict(case=name, max_cpus=limit, present=present, initial_init=initial, modeled_ap_callbacks=visits,
                change_before_callback=change, logical_map=mapping, history=history, routes=routes)


def measure():
    c = inputs()
    base = (1, 1, 0, 0)
    cases = [
        exercise(c, 'bsp-only-limit-one', 1, 15, [], [(1, 1, 1, 0)]),
        exercise(c, 'four-present-no-arrival', 4, 15, [], [base]),
        exercise(c, 'four-distinct', 4, 15, [2, 3, 1], [base,(5,5,0,1),(13,13,0,1),(15,15,1,1)]),
        exercise(c, 'two-present', 4, 5, [2], [base,(5,5,1,1)]),
        exercise(c, 'repeat-not-new', 4, 15, [1,1,3], [base,(3,3,0,1),(3,3,0,1),(11,11,0,1)]),
        exercise(c, 'low-four-only', 4, 0x80000005, [2], [(0x40000001,1,0,0),(0x40000005,5,1,1)],
                 initial=0x40000000),
        exercise(c, 'latched-then-present-grows-and-power-history-clears', 4, 5, [2,1],
                 [base,(5,5,1,1),(7,3,1,0)], change=(1,15,1)),
        exercise(c, 'nonidentity-map-control', 4, 15, [1], [base,(3,3,0,1)], mapping=ROTATED),
    ]
    return dict(schema='mocha-oem-ap-bookkeeping/1', boot_sha256=verify.BOOT, image_sha256=verify.IMAGE,
                snapshot_sha256=SNAPSHOT, callback_sha256=AP_HASH, cases=cases,
                scope='Retained linked Android instructions; _set_bit and FIQ return modeled. Serial fixture calls, not CPU arrivals.',
                observed_cold_reset=False, peripherals_mapped=False, monitor_called=False,
                installed_firmware_identity=None, windows_ap_entry=None, windows_scheduling=None)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--verify', action='store_true')
    args = cli.parse_args()
    report = measure()
    raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode('ascii')
    if args.verify:
        need(RECEIPT.read_bytes() == raw, 'arrival receipt differs')
        print(f"{len(report['cases'])} OEM bookkeeping cases matched; no AP, reset or peripheral used.")
    else:
        sys.stdout.buffer.write(raw)
