"""Exercise the owned continuation from OEM dispatch through the existing 15035 mailbox test."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import unicorn as uc
from unicorn import arm_const as arm

HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
sys.path[:0] = [str(TRIAD / 'cpu-hal-mailbox'), str(TRIAD / 'cpu-stock-secondary')]
import arrival
import check as mailbox
import gic_wake
import landing
import resident_tests as rt

need = mailbox.need
RESET, DISPATCH_VA = 0x40000000, 0xc0904280
NORMAL, CONTINUE, INVALIDATE, ENABLE, LITERAL = 0x418f4af4, 0x418f3a20, 0x419041e8, 0x41904214, 0x41904380
RESUME = 0x41904180
LINUX_PHYS_OFFSET = 0x81000000
IFACES = {1: 3, 2: 1, 3: 2}
SCTLR, ACTLR, MPIDR, MIDR = (1, 0), (1, 1), (0, 5), (0, 0)


def cp_read(m, key):
    crn, opc2 = key
    return m.cpr_read(15, 0, crn, 0, opc2, 0, False)


def compile_adapter(work, pages, tool, run):
    obj, elf, binary = (work / ('owned-secondary.' + suffix) for suffix in ('o', 'elf', 'bin'))
    run([tool+'as', '-mcpu=cortex-a15', '-o', obj, HERE/'owned-secondary.S'])
    definitions = [f'--defsym=owner_cpu{cpu}_page={page:#x}' for cpu, page in pages.items()]
    run([tool+'ld.bfd', '--fatal-warnings', '--no-undefined', '-Ttext='+hex(CONTINUE), '-e', 'owned_secondary',
         *definitions, '-o', elf, obj])
    need('There are no relocations' in run([tool+'readelf', '-rW', elf]), 'Unresolved AP adapter relocation')
    names = {n: int(addr, 16) for addr, _, n in (l.split() for l in run([tool+'nm', '-n', elf]).splitlines())}
    run([tool+'objcopy', '-O', 'binary', '-j', '.text', elf, binary])
    code = binary.read_bytes()
    need(names['owned_secondary'] == CONTINUE and code[-12:] == rt.pack(*pages.values()) and
         names['owned_secondary_hold'] == CONTINUE + len(code)-16, 'Wrong continuation or owner bindings')
    return code, names['owned_secondary_hold']


def original_code():
    chunks = arrival.inputs()  # authenticates the complete retained snapshot and linked edges
    dispatch = b''.join(chunks[DISPATCH_VA+offset] for offset in (0, 0x44, 0x60, 0x78, 0xc0))
    need(len(dispatch) == 256, 'Wrong OEM dispatch copy')
    parts = {pa: chunks[(pa-LINUX_PHYS_OFFSET) & 0xffffffff] for pa in (NORMAL, INVALIDATE, ENABLE, LITERAL)}
    need(parts[LITERAL] == rt.pack(0x0410fc09), 'Wrong OEM Cortex-A9 comparison literal')
    return dispatch, parts


def private_aps(raw, symbols, changes):
    aps = {}
    for cpu, interface in IFACES.items():
        a = rt.AP(raw, symbols, cpu, interface, target=1 << changes.get('banks', {}).get(cpu, interface))
        page = bytearray(a.initial)
        # Exercise both permitted Z values. All owner pages and descriptors are fixture assignments.
        struct.pack_into('<I', page, 0xf10, 0x800 if cpu == 2 else 0)
        for off, value in changes.get('descriptor', {}).get(cpu, {}).items():
            struct.pack_into('<I', page, off, value)
        a.initial = bytes(page)
        for addr in (a.page, a.page+4096):
            a.m.mem_write(addr, a.initial)
        aps[cpu] = a
    return aps


class Prefix:
    """Execute the untouched normal OEM prefix and the linked candidate on one A15."""
    def __init__(self, dispatch, parts, code, hold, aps, cpu, changes):
        self.aps, self.cpu, self.hold, self.change = aps, cpu, hold, changes
        self.m = m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        self.mpidr = changes.get('mpidr', 0x80000000 | cpu)
        self.actlr = 0
        self.pcs, self.loads, self.operations = [], [], []
        self.normal_state = self.stop = None
        self.mapped = set()
        self.code = code
        if 'assignments' in changes:
            self.code = code[:-12] + rt.pack(*changes['assignments'])  # one private execution only
        self.put(CONTINUE, self.code)
        for addr, data in parts.items():
            self.put(addr, data)
        self.put(RESET, dispatch)
        normal = changes.get('normal', NORMAL)
        self.put(RESET+0xc0, rt.pack(changes.get('present', 15), changes.get('lp1', 0), changes.get('lp2', 0),
                                    normal, RESUME, RESET+4096))
        self.put(RESUME, bytes(4))  # stop before resume code, likewise before the OEM error routine
        for a in aps.values():
            self.put(a.page, a.initial)
        m.reg_write(arm.UC_ARM_REG_CPSR, changes.get('mode', 0x1d3))
        initial = cp_read(m, SCTLR) | changes.get('initial_sctlr_bits', 0)
        m.cpr_write(15, 0, 1, 0, 0, 0, False, initial)
        m.reg_write(rt.REG[0], 0x1234a000 + cpu)  # should be overwritten by the shipped instructions
        m.hook_add(uc.UC_HOOK_CODE, self.instruction)
        m.hook_add(uc.UC_HOOK_MEM_READ, lambda _, __, addr, size, val, data: self.loads.append((addr, size)))
        m.hook_add(uc.UC_HOOK_MEM_WRITE, self.unexpected_store)

    def put(self, addr, data):
        page = addr & ~4095
        need(addr+len(data) <= page+4096, 'Fixture segment crossed page')
        if page not in self.mapped:
            self.m.mem_map(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
            self.mapped.add(page)
        self.m.mem_write(addr, data)

    def unexpected_store(self, m, access, addr, size, value, _):
        raise ValueError(f'Unexpected ordinary store before resident at {addr:#x}')

    def instruction(self, m, pc, size, _):
        self.pcs.append(pc)
        if pc in (self.hold, RESET+0x78, RESUME) or any(pc == a.entry for a in self.aps.values()):
            self.stop = pc
            m.emu_stop()
            return
        if pc == CONTINUE:
            if 'entry_actlr' in self.change:
                self.actlr = self.change['entry_actlr']
            self.normal_state = (m.reg_read(rt.REG[0]), cp_read(m, SCTLR), self.actlr,
                                 m.reg_read(arm.UC_ARM_REG_CPSR) & 0x3ff)
            if self.change.get('wrong_r0'):
                m.reg_write(rt.REG[0], self.aps[self.cpu].page)
        allowed = ((RESET, RESET+0x78), (NORMAL, NORMAL+8), (INVALIDATE, ENABLE+16),
                   (CONTINUE, self.hold))
        need(size == 4 and any(lo <= pc < hi for lo, hi in allowed), f'Unexpected A32 PC {pc:#x}')
        op, = struct.unpack('<I', m.mem_read(pc, 4))
        if op & 0xff000f10 != 0xee000f10:
            return
        crn, crm, opc2 = (op >> 16) & 15, op & 15, (op >> 5) & 7
        key, reg = (crn, opc2), rt.REG[(op >> 12) & 15]
        read = bool(op & (1 << 20))
        need(op >> 21 & 7 == 0 and (crm == 0 and key in (MIDR, MPIDR, ACTLR, SCTLR) or
             not read and crn == 7 and crm == 5 and opc2 in (0, 6)), 'Unrecognized CP15 instruction')
        if not read:
            self.operations.append((pc, crn, crm, opc2, m.reg_read(reg)))
        # These inputs are not implemented as per-core writable state by Unicorn's A15.
        # The native ACTLR control passes both reads and writes through to the emulator.
        if key == MIDR and 'midr' in self.change:
            m.reg_write(reg, self.change['midr'])
        elif key == MPIDR:
            m.reg_write(reg, self.mpidr)
        elif key == ACTLR and self.change.get('actlr') != 'native':
            if read:
                m.reg_write(reg, self.actlr)
            elif self.change.get('actlr') == 'smp_rao':
                self.actlr = 0x40
            elif self.change.get('actlr') == 'corrupt_other_bit' and CONTINUE <= pc < self.hold:
                self.actlr = m.reg_read(reg) ^ 2
            else:
                self.actlr = m.reg_read(reg)
        elif key == SCTLR and not read and pc >= CONTINUE and pc <= self.hold and self.change.get('ignore_sctlr'):
            pass  # one explicit fault injection at the candidate MCR
        elif key == SCTLR and read and self.change.get('observed_mmu') and CONTINUE <= pc <= self.hold:
            m.reg_write(reg, cp_read(m, SCTLR) | 1)
            # This control models an incoming MMU without installing fake translation tables.
            m.reg_write(rt.REG[0], m.reg_read(reg))
        else:
            return  # real MIDR/SCTLR, local I/BP maintenance, barriers and native ACTLR control
        m.reg_write(arm.UC_ARM_REG_PC, pc+4)

    def execute(self):
        self.m.emu_start(RESET, 0, count=350)
        need(self.stop is not None, 'OEM/adapter instruction bound')
        return self.stop

    def transfer(self, ap):
        m = self.m
        need(self.stop == ap.entry and m.reg_read(rt.REG[0]) == ap.page and
             (self.normal_state[0], self.normal_state[1], self.normal_state[3]) == (0xc51878, 0xc51878, 0x1d3),
             'Wrong normal boundary, private page, or public resident entry')
        for a in self.aps.values():
            need(bytes(m.mem_read(a.page, 4096)) == a.initial, 'Candidate changed a page or neighbor')
        # Move the actual CPU context at BX. The resident fixture intercepts CP15 reads, so also
        # carry the *resulting* modeled MPIDR/ACTLR and the two native register readbacks.
        ap.m.context_restore(m.context_save())
        registers = [arm.UC_ARM_REG_CPSR, *rt.REG, arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_PC]
        need(all(ap.m.reg_read(r) == m.reg_read(r) for r in registers), 'Lost ARM state across resident boundary')
        for key, value in ((MIDR, cp_read(m, MIDR)), (MPIDR, self.mpidr), (ACTLR, self.actlr),
                           (SCTLR, cp_read(m, SCTLR))):
            ap.cp[(0, key[0], 0, key[1])] = value


def os_wake(image, madt, cpu, interface, start):
    # Only replay the retained GICv2 controller. The Windows CPU row is a fixture.
    wake = gic_wake.replay(image, madt, f'owned-cpu{cpu}', interface, start_va=mailbox.KVA+0x200,
                           entry_pa=start, index=cpu)
    sgir = int(wake['sgir'], 16)
    need(wake['windows_index'] == cpu and wake['interface'] == interface and wake['callback_status'] == 0 and
         int(wake['startup_arguments'][1], 16) == start and sgir == (1 << (16+interface)),
         'Windows wake missed the selected row, physical entry, or banked interface')
    return sgir


def run_cases(work, tool, run):
    image, raw, symbols = mailbox.inputs()
    dispatch, parts = original_code()
    root = TRIAD.parent
    saved = json.loads((root/'cpu-r6/firmware/r6-final-cpu.json').read_bytes())
    madt = bytes.fromhex(saved['modes']['wifi_ready']['madt_hex'])
    need(hashlib.sha256(madt).hexdigest() == '0fee1b37d823d2b66321bbf59129d49cf68d3a3a2b1d448d69684d4cb0fbc6df',
         'Unexpected archived single-CPU MADT')
    pages = {cpu: a.page for cpu, a in private_aps(raw, symbols, {}).items()}
    code, hold = compile_adapter(work, pages, tool, run)
    start, template = landing.prepare(image, mailbox.BASE)
    rows = []

    def prefix(cpu, changes):
        aps = private_aps(raw, symbols, changes)
        f = Prefix(dispatch, parts, code, hold, aps, cpu, changes)
        f.execute()
        return f, aps[cpu]

    for cpu, iface in IFACES.items():
        f, a = prefix(cpu, {})
        need(all(pc in f.pcs for pc in (RESET, RESET+0x60, NORMAL, INVALIDATE, ENABLE, NORMAL+4, CONTINUE)) and
             (LITERAL, 4) in f.loads and f.normal_state[2] == 0, 'Did not execute OEM normal A15 sequence')
        want_sctlr = 0xc50878 if cpu == 2 else 0xc50078
        need(cp_read(f.m, SCTLR) == want_sctlr and f.actlr == 0x40 and
             [(n, k, op, val) for pc, n, k, op, val in f.operations if CONTINUE <= pc < hold] ==
             [(1, 0, 1, 0x40), (1, 0, 0, want_sctlr), (7, 5, 0, 0), (7, 5, 6, 0)],
             'Wrong local control changes or instruction maintenance')
        f.transfer(a)
        a.arm()
        a.qualify()
        blob = bytes((13*i+7+cpu) % 256 for i in range(0x3a0))
        page, status, _ = mailbox.publish(image, bytes(a.m.mem_read(a.page, 4096)), a.page, cpu, 4, iface, start, blob)
        need(status == 0, 'Windows writer rejected matching row')
        sgir = os_wake(image, madt, cpu, iface, start)
        # GIC delivery is supplied; SGI ID and target mask above come from the untouched HAL store.
        entry = landing.consume(a, page, blob, start, template, raw, wake_token=(5 << 10) | (sgir & 15))
        rows.append((cpu, iface, a.page, want_sctlr, sgir, entry['first_context_word']))
    need(len({r[5] for r in rows}) == 3, 'Windows read duplicate context payloads')

    controls = {
        'CPU0 dispatched to stock error': ({'mpidr': 0x80000000}, RESET+0x78),
        'absent AP dispatched to stock error': ({'present': 0xb}, RESET+0x78),
        'LP1 AP dispatched to stock error': ({'lp1': 4}, RESET+0x78),
        'LP2 dispatched to stock resume': ({'lp2': 4}, RESUME),
        'same Aff0 in a different cluster': ({'mpidr': 0x80000102}, hold),
        'normal target missing': ({'normal': 0}, RESET+0x78),
        'missing MPIDR M bit': ({'mpidr': 2}, hold),
        'nonzero MPIDR Aff2': ({'mpidr': 0x80010002}, hold),
        'different Cortex part': ({'midr': 0x410fc070}, hold),
        'MPIDR U bit set': ({'mpidr': 0xc0000002}, hold),
        'incoming r0 forged as a page': ({'wrong_r0': True}, hold),
        'interrupts unmasked': ({'mode': 0x153}, hold),
        'system mode': ({'mode': 0x1df}, hold),
        'data cache live': ({'initial_sctlr_bits': 4}, hold),
        'MMU reported live': ({'observed_mmu': True}, hold),
        'duplicate page bindings': ({'assignments': (pages[1], pages[1], pages[3])}, hold),
        'swapped valid pages': ({'assignments': (pages[2], pages[1], pages[3])}, hold),
        'unaligned page': ({'assignments': (pages[1], pages[2]+4, pages[3])}, hold),
        'top carveout': ({'assignments': (pages[1], 0xf1f00000, pages[3])}, hold),
        'below DRAM': ({'assignments': (pages[1], 0x40000000, pages[3])}, hold),
        'wrong descriptor magic': ({'descriptor': {2: {0xf00: 0}}}, hold),
        'wrong descriptor affinity': ({'descriptor': {2: {0xf04: 3}}}, hold),
        'invalid descriptor Z': ({'descriptor': {2: {0xf10: 1}}}, hold),
        'native ACTLR write ignored': ({'actlr': 'native'}, hold),
        'SCTLR write ignored': ({'ignore_sctlr': True}, hold),
        'ACTLR SMP set but another bit corrupted': ({'actlr': 'corrupt_other_bit'}, hold),
    }
    for name, (changes, stop) in controls.items():
        f, a = prefix(2, changes)
        need(f.stop == stop and all(bytes(f.m.mem_read(x.page,4096)) == x.initial for x in f.aps.values()), name)
        writes = [(n,k,op,val) for pc,n,k,op,val in f.operations if CONTINUE <= pc < hold]
        expected = {'ACTLR SMP set but another bit corrupted': [(1,0,1,0x40)],
                    'native ACTLR write ignored': [(1,0,1,0x40)],
                    'SCTLR write ignored': [(1,0,1,0x40),(1,0,0,0xc50878)]}.get(name, [])
        need(writes == expected, name+' local CP15 writes')
        if changes.get('actlr') == 'native':
            need(cp_read(f.m, ACTLR) == 0, 'Unexpected native Unicorn ACTLR behavior')

    # ACTLR state supplied at the already-owned continuation boundary. Verify
    # unrelated bits survive, and an already-set SMP requires no local write.
    for incoming in (2, 0x42):
        f, a = prefix(2, {'entry_actlr': incoming})
        need(f.stop == a.entry and f.actlr == 0x42, 'ACTLR unrelated bits lost')
        writes = [val for pc,n,k,op,val in f.operations
                  if CONTINUE <= pc < hold and (n,k,op) == (1,0,1)]
        need(writes == ([0x42] if incoming == 2 else []), 'Wrong ACTLR preservation write')
        f.transfer(a)
        a.arm()
        a.qualify()

    f, a = prefix(2, {'actlr': 'smp_rao'})
    f.transfer(a)
    need(f.normal_state[2] == 0x40 and not any(CONTINUE <= pc < hold and (n,k,op) == (1,0,1)
         for pc,n,k,op,val in f.operations), 'Already-set SMP was rewritten')
    a.arm()
    for name, changes, stage in [('stale GICC mapping', {'banks': {2: 2}}, 7),
                                 ('no owner generation', {'descriptor': {2:{0xf14:0}}}, 0)]:
        f, a = prefix(2, changes)
        f.transfer(a)
        need(a.run(a.entry) == 'hold' and not a.stores and a.m.reg_read(rt.REG[12]) == stage and
             bytes(a.m.mem_read(a.page,4096)) == a.initial, name)
    f, a = prefix(2, {})
    f.transfer(a)
    a.arm()
    wrong_wake = (4 << 10) | (rt.WAKE & 15)
    need(a.wake(wrong_wake & 15, wrong_wake) == 'wait' and a.word(a.page + 0xf20) == rt.ARMED,
         'An unqualified sender made the AP ready')
    a.qualify()
    page, status, _ = mailbox.publish(image, bytes(a.m.mem_read(a.page,4096)), a.page, 2, 4, IFACES[3], start)
    sgir = os_wake(image, madt, 2, IFACES[3], start)
    need(not (sgir & (1 << (16 + IFACES[2]))), 'Wrong-GICC control targeted the intended AP')
    a.m.mem_write(a.page, page[:0x800])
    need(status == 0 and a.wake(sgir & 15, (5 << 10) | (sgir & 15)) == 'wait' and bytes(a.m.mem_read(a.page,4096)) == page and
         a.word(a.page+0xf20) == rt.READY, 'Wrong Windows interface consumed the mailbox')

    print(f'OEM normal AP r0=SCTLR=0x00c51878, requested ACTLR=0. Windows HAL {mailbox.HAL_SHA}')
    print(f'Linked continuation {len(code)} bytes, SHA-256 {hashlib.sha256(code).hexdigest()}. Resident {mailbox.RES_SHA}')
    for cpu, iface, page, sctlr, sgir, word in rows:
        print(f'CPU{cpu} GICC={iface} r0={page:#010x} SCTLR={sctlr:#010x} SGIR={sgir:#010x} ARM1/RDY1/GONE HAL[{page+0xdc:#010x}]={word}')
    print(f'{len(controls)} upstream controls, 2 resident rejects, 2 wake/mailbox controls, 1 already-set SMP control, 2 ACTLR preservation controls.')
    print('Native Unicorn ACTLR.SMP readback 0; successful local writes use a writable ACTLR fixture. No physical AP.')
