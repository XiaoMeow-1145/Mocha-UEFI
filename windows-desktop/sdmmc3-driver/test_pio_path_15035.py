#!/usr/bin/env python3
"""Run the 15035 storage/port PIO path against a bounded RAM card. Stdout only."""
from collections import deque
import hashlib
import json
import struct

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as arm

from package_review import V2_INF_SHA256
from replay_wp_15035 import (BOARD_SHA, CHILD, CONTROLLER, ORIGINALS, OUT, PHOTO, PORT_SHA,
                             PORT_SLOT, TABLE, BoardPort, stock)
from test_driver import (ARG_REGS, MORE, OK, PENDING, REQUEST, SLOT, STACK, STOP, check)
from test_sdport_policy_15035 import DENIED, PROTECTED, V1, V1_SHA, V2, Loader, digest, inf_policy

SECTOR = 512
ARENA, ARENA_SIZE, KERNEL = 0x5000000, 0x28000, 0x5030000
IRP, IO_STACK, MDL, PACKET = (ARENA+n for n in (0x400, 0x800, 0x900, 0xa00))
PDO, FDO, INTERRUPT, LOG = (ARENA+n for n in (0xb00, 0xc00, 0xe00, 0x1000))
LUN, CARD, STOR_LOG = (ARENA+n for n in (0x1200, 0x2000, 0x3700))
WRITE_BUFFER, READ_BUFFER = ARENA+0x4001, ARENA+0x16003
IRQ_DPC, COMPLETE_DPC = FDO+0x74, PORT_SLOT+0xb6c
EVENT_CONTEXT, DATA_EVENTS = ARENA+0xd00, 0x8033


class Storage:
    """Produce the actual SDSTOR packet and next I/O stack in a separate preferred-base PE mapping."""

    def __init__(self):
        self.m = m = stock.Fragment('sdstor.sys')
        m.cpu.mem_map(ARENA, ARENA_SIZE)
        m.write(LUN+0x3c, CARD)
        m.write(CARD+0xc, PDO)
        m.write(CARD+0x144, 0x80)  # block-addressed card: byte offset becomes a sector number
        m.write(CARD+0x1398, STOR_LOG)
        self.handoff = stock.STACK+0x200
        m.write(m.base+0xa0d8, self.handoff | 1)  # IofCallDriver

    def submit(self, h, reading, lba, length, buffer_address):
        m = self.m
        m.cpu.mem_write(IRP, bytes(0x70))
        m.cpu.mem_write(IO_STACK, bytes(0x50))
        m.write(IRP+4, MDL)
        m.write(IRP+0x60, IO_STACK+0x28)
        m.regs(r0=LUN, r1=IRP, r2=PACKET, r3=0, sp=stock.STACK, lr=stock.STACK+0x101)
        for index, value in enumerate((lba*SECTOR, 0, length, int(reading))):
            m.write(stock.STACK+index*4, value)
        m.cpu.emu_start((m.base+0x2bbc) | 1, self.handoff, count=4096)
        check(m.cpu.reg_read(arm.UC_ARM_REG_PC) == self.handoff and
              [m.cpu.reg_read(r) for r in ARG_REGS[:2]] == [PDO, IRP], 'SDSTOR did not call the lower device')
        check(m.read(IO_STACK, 1) == 0xf and m.read(IO_STACK+0xc) == 0x48 and
              m.read(IO_STACK+0x10) == 0x43073 and m.read(IO_STACK+0x14) == PACKET,
              'wrong generated internal IOCTL or next stack')
        check(m.read(PACKET) == 2 and m.read(PACKET+0x3c) == lba and
              m.read(PACKET+0x40) == MDL and m.read(PACKET+0x44) == length, 'wrong generated data packet')
        for address, size in ((IRP, 0x70), (IO_STACK, 0x28), (PACKET, 0x48)):
            h.uc.mem_write(address, bytes(m.cpu.mem_read(address, size)))
        h.put(IRP+0x60, IO_STACK)  # model advancing to the next stack in IofCallDriver
        h.put(IO_STACK+0x18, PDO)
        h.put(MDL+6, 1, 2)        # MDL_MAPPED_TO_SYSTEM_VA
        h.put(MDL+0xc, buffer_address)
        h.put(MDL+0x10, buffer_address & ~0xfff)
        h.put(MDL+0x14, length)
        h.put(MDL+0x18, buffer_address & 0xfff)
        return m.read(PACKET+0x28, 1)


class RamCard:
    """Only a command register write chooses an LBA. Data can enter or leave through the 32-bit FIFO."""

    def __init__(self, h):
        self.h = h
        self.data = bytearray(hashlib.shake_256(b'Mocha SDHC RAM sectors').digest(192*SECTOR))
        self.commands = []
        self.pos = self.end = self.fifo_words = 0
        self.reading = None
        for address, name in h.stubs.items():
            if name in ('SdPortReadRegisterUlong', 'SdPortWriteRegisterUlong'):
                h.uc.hook_add(UC_HOOK_CODE, self.register, user_data=name.startswith('SdPortRead'),
                              begin=address, end=address)

    def register(self, uc, address, size, reading):
        offset, value = (uc.reg_read(r) for r in ARG_REGS[1:3])
        if offset == 0x0c and not reading:
            check(self.pos == self.end and not self.h.fifo_in, 'previous transfer incomplete')
            opcode, mode = value >> 24, value & 0xffff
            blocks, width = self.h.reg(6, 2), self.h.reg(4, 2)
            lba = self.h.reg(8, 4)
            self.reading = bool(mode & 0x10)
            expected_opcode = {(True, True): 17, (True, False): 18, (False, True): 24, (False, False): 25}
            check(opcode == expected_opcode[self.reading, blocks == 1] and width == SECTOR and blocks > 0,
                  'unexpected SDHCI data command')
            expected_mode = (0x10 if self.reading else 0) | (0x26 if blocks > 1 else 0)
            check(value >> 16 & 0xff == 0x3a and mode == expected_mode,
                  'wrong command response flags, direction or Auto CMD12 mode')
            self.pos = lba*width
            self.end = self.pos + blocks*width
            check(self.end <= len(self.data), 'command exceeds RAM card')
            self.commands.append((opcode, lba, blocks))
            if self.reading:
                self.h.fifo_in.extend(word for word, in struct.iter_unpack('<I', self.data[self.pos:self.end]))
        elif offset == 0x20:
            check(reading is self.reading and self.pos+4 <= self.end, 'FIFO direction or bounds')
            if not reading:
                struct.pack_into('<I', self.data, self.pos, value)
            self.pos += 4
            self.fifo_words += 1


class Port:
    def __init__(self, pe, inf, expected_sha):
        board = BoardPort(pe, PHOTO)
        self.h = h = board.h
        self.base = base = board.base
        sha, has_key, values = inf_policy(inf)
        check(sha == expected_sha, 'unexpected driver INF')
        Loader(board, pe, has_key, values).run()
        h.uc.mem_map(ARENA, ARENA_SIZE)
        h.uc.mem_map(KERNEL, 0x1000)
        h.put(CHILD, 2)
        h.put(CHILD+0x98, 2)
        h.put(PDO+0x28, CHILD)
        h.put(FDO+0x28, CONTROLLER)
        h.put(CONTROLLER+8, FDO)
        h.put(CONTROLLER+0x144, 1, 1)  # controller running
        h.put(CONTROLLER+0x1288, INTERRUPT)
        h.put(CONTROLLER+0x12f4, 1, 1)
        h.put(CONTROLLER+0x12f8, PORT_SLOT)
        h.put(PORT_SLOT+0xb44, 1, 1)  # one available asynchronous request
        h.put(PORT_SLOT+0xb22, SECTOR, 2)
        h.put(PORT_SLOT+0xaf4, 1)     # PIO
        h.put(PORT_SLOT+0xcfc, 7)
        h.put(PORT_SLOT+0xd00, LOG)
        h.put(REQUEST+0x94, PORT_SLOT)
        for head in (PORT_SLOT+0xb3c, PORT_SLOT+0xb60):
            h.put(head, head)
            h.put(head+4, head)
        head, entry = PORT_SLOT+0xb58, REQUEST+0x58
        h.uc.mem_write(head, struct.pack('<II', entry, entry))
        h.uc.mem_write(entry, struct.pack('<II', head, head))
        check(h.get(TABLE+8) == ((h.base+h.manifest['symbols']['SdhcGetSlotCapabilities']) | 1),
              'missing registered capabilities callback')
        h.call('SdhcGetSlotCapabilities', SLOT, PORT_SLOT+0xab0)
        check(h.get(PORT_SLOT+0xac8) == 65536 and h.get(PORT_SLOT+0xad4) == 3 and
              h.get(PORT_SLOT+0xacc) & (1 << 21), 'wrong board PIO or Auto CMD12 capability')
        board_pe = pefile.PE(str(OUT/'mochasd3.sys'))
        complete = next(i for d in board_pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name == b'SdPortCompleteRequest')
        target = next(e for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name == b'SdPortCompleteRequest')
        h.put(complete.address, (base+target.address) | 1)
        self.queue, self.finished, self.locks = deque(), [], {}
        self.clock = 0
        self.timer_pending = False
        self.issues, self.hardware_dpcs, self.phases = [], [], []
        names = ('KeAcquireInStackQueuedSpinLock', 'KeReleaseInStackQueuedSpinLock',
                 'KeAcquireInStackQueuedSpinLockAtDpcLevel', 'KeReleaseInStackQueuedSpinLockFromDpcLevel',
                 'KeClearEvent', 'KeSetEvent', 'KeSetTimer', 'KeCancelTimer', 'KeQueryPerformanceCounter',
                 'KeQueryInterruptTimePrecise', 'KeInsertQueueDpc', 'KeSynchronizeExecution', 'IofCompleteRequest')
        imports = {i.name.decode(): i.address for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
        for idx, name in enumerate(names):
            addr = KERNEL+4*idx
            h.put(imports[name], addr | 1)
            h.uc.mem_write(addr, bytes.fromhex('7047'))
            h.uc.hook_add(UC_HOOK_CODE, self.kernel, user_data=name, begin=addr, end=addr)
        for offset, name in ((0x10, 'MochaIssueRequest'), (0x18, 'MochaRequestDpc'), (0x0c, 'MochaInterrupt')):
            addr = h.get(TABLE+offset) & ~1
            check(addr == h.base+h.manifest['symbols'][name], 'callback table mismatch')
            h.uc.hook_add(UC_HOOK_CODE, self.callback, user_data=name, begin=addr, end=addr)
        h.uc.hook_add(UC_HOOK_CODE, self.after_sync, begin=base+0x4306, end=base+0x4306)
        h.put(EVENT_CONTEXT, PORT_SLOT)
        h.put(EVENT_CONTEXT+0x14, DATA_EVENTS)
        check(self.call(0x4810, EVENT_CONTEXT, irql=3) == 1 and h.get(PORT_SLOT+0xadc) == DATA_EVENTS,
              'port failed to enable the transfer events')
        check(h.reg(0x34, 4) == h.reg(0x38, 4) == (0x23ff0000 | DATA_EVENTS),
              'registered event callback failed to enable controller interrupts')
        self.card = RamCard(h)
        self.storage = Storage()

    def after_sync(self, uc, addr, size, _):
        check(self.h.irql == 3 and uc.reg_read(arm.UC_ARM_REG_R0) == 1, 'synchronized ISR snapshot failed')
        self.h.irql = 2

    def callback(self, uc, addr, size, name):
        h = self.h
        a, b, c, d = (uc.reg_read(r) for r in ARG_REGS)
        caller = (uc.reg_read(arm.UC_ARM_REG_LR) & ~1)-self.base
        check(a == SLOT, 'wrong private extension')
        if name == 'MochaIssueRequest':
            check(caller == 0x2c92 and b == REQUEST, 'request bypassed regular port submission')
            self.issues.append(h.get(b))
        elif name == 'MochaRequestDpc':
            check(caller == 0x4380 and b == REQUEST, 'wrong hardware DPC dispatch')
            self.hardware_dpcs.append((c, d))
        else:
            check(caller == 0x40c2, 'wrong port ISR dispatch')

    def kernel(self, uc, address, size, name):
        h = self.h
        a, b, c, d = (uc.reg_read(r) for r in ARG_REGS)
        result = 0
        if name.startswith('KeAcquireInStack'):
            check(a in (CONTROLLER+0x140, PORT_SLOT+0x10, PORT_SLOT+0xb38, REQUEST+0xf8) and b not in self.locks and
                  a not in (key for key, _ in self.locks.values()), 'unexpected or reentered port lock')
            self.locks[b] = (a, h.irql)
            if name.endswith('AtDpcLevel'):
                check(h.irql == 2, 'AtDpcLevel acquire outside DPC')
            h.irql = 2
        elif name.startswith('KeReleaseInStack'):
            _, previous = self.locks.pop(a)
            h.irql = previous
        elif name == 'KeInsertQueueDpc':
            check(a in (IRQ_DPC, COMPLETE_DPC) and a not in self.queue and c == 0, 'wrong or duplicate KDPC')
            check(b == (REQUEST if a == COMPLETE_DPC else 0), 'wrong DPC argument')
            if a == COMPLETE_DPC:
                self.phases.append(h.get(REQUEST+0x54))
            self.queue.append(a)
            result = 1
        elif name == 'KeSynchronizeExecution':
            check(a == INTERRUPT and b == (self.base+0x4255) and h.get(c) == PORT_SLOT and h.irql == 2,
                  'wrong ISR synchronization')
            h.irql = 3
            uc.reg_write(arm.UC_ARM_REG_R0, c)
            uc.reg_write(arm.UC_ARM_REG_PC, b)  # execute original event snapshot on the single CPU
            return
        elif name in ('KeQueryInterruptTimePrecise', 'KeQueryPerformanceCounter'):
            self.clock += 100
            if a:
                h.put(a, 10_000_000 if name == 'KeQueryPerformanceCounter' else self.clock, 8)
            result = self.clock & 0xffffffff
            uc.reg_write(arm.UC_ARM_REG_R1, self.clock >> 32)
        elif name == 'IofCompleteRequest':
            check(a == IRP and b == 0 and not self.finished, 'duplicate or wrong IRP completion')
            self.finished.append((h.get(a+0x18), h.get(a+0x1c)))
        elif name in ('KeSetTimer', 'KeCancelTimer'):
            check(a == REQUEST+0xa8, 'wrong timer object')
            result = int(self.timer_pending)
            self.timer_pending = name == 'KeSetTimer'
        else:
            check(name in ('KeSetEvent', 'KeClearEvent') and a == PORT_SLOT+0xb48, 'wrong slot event')
        uc.reg_write(arm.UC_ARM_REG_R0, result)

    def call(self, rva, *args, irql=0):
        h = self.h
        check(not self.locks and h.lock is None, 'locks held before new dispatch')
        h.irql = irql
        h.uc.reg_write(arm.UC_ARM_REG_SP, STACK+0xb000)
        h.uc.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        for reg, value in zip(ARG_REGS, args):
            h.uc.reg_write(reg, value)
        h.uc.emu_start((self.base+rva) | 1, STOP, count=1000000)
        check(h.uc.reg_read(arm.UC_ARM_REG_PC) == STOP and h.irql == irql and not self.locks and h.lock is None,
              f'original routine {rva:x} did not return cleanly')
        h.irql = 0
        return h.uc.reg_read(arm.UC_ARM_REG_R0)

    def irq(self, events):
        h = self.h
        check((events & h.reg(0x34, 4) & h.reg(0x38, 4)) == events, 'IRQ is disabled at the controller')
        h.reg(0x30, 4, events)
        check(self.call(0x4060, INTERRUPT, CONTROLLER, irql=3) == 1 and h.reg(0x30, 4) == 0,
              'original ISR did not claim and acknowledge interrupt')
        check(list(self.queue) == [IRQ_DPC], 'missing controller hardware DPC')
        while self.queue:
            which = self.queue.popleft()
            if which == IRQ_DPC:
                self.call(0x42a4, which, FDO, 0, 0, irql=2)
            else:
                self.call(0x2a78, which, PORT_SLOT, REQUEST, 0, irql=2)

    def transfer(self, reading, lba, blocks, cached_wp=0, expected_status=OK):
        h, card = self.h, self.card
        length = blocks*SECTOR
        expected_card = bytearray(card.data)
        region = slice(lba*SECTOR, lba*SECTOR+length)
        data = hashlib.shake_256(f'write at {lba} for {blocks} blocks'.encode()).digest(length)
        buffer = bytes([0xdb])*length if reading else data
        buffer_address = READ_BUFFER if reading else WRITE_BUFFER
        h.uc.mem_write(buffer_address-1, b'\xa5'+buffer+b'\x5a')
        cmd = self.storage.submit(h, reading, lba, length, buffer_address)
        expected_cmd = (17 if reading else 24) if blocks == 1 else (18 if reading else 25)
        check(cmd == expected_cmd, 'SDSTOR selected wrong command')
        self.finished.clear()
        self.phases.clear()
        self.issues.clear()
        self.hardware_dpcs.clear()
        before = len(card.commands)
        start_words = card.fifo_words
        h.put(PORT_SLOT+0xae3, cached_wp, 1)
        status = self.call(0x1a10, PDO, IRP)
        if expected_status == OK:
            check(status == PENDING and h.get(IO_STACK+3,1) & 1 and not self.finished, 'missing pending IRP')
            check(card.commands[before:] == [(cmd, lba, blocks)], 'missing or incorrect SDHCI command')
            ready = 0x20 if reading else 0x10
            self.irq(1 | ready)
            for _ in range(1, blocks):
                self.irq(ready)
            check(not self.finished, 'IRP finished before transfer-complete IRQ')
            self.irq(2)
            check(self.issues == [2]+[3]*blocks and self.phases == [OK]+[MORE]*(blocks-1)+[OK],
                  'wrong issue or phase-completion sequence')
            check(self.hardware_dpcs == [(1 | ready, 0)]+[(ready, 0)]*(blocks-1)+[(2, 0)],
                  'lost, duplicated or altered interrupt')
            check(card.pos == card.end and not h.fifo_in, 'FIFO transfer incomplete')
            if reading:
                buffer = bytes(expected_card[region])
            else:
                expected_card[region] = data
            check(self.finished == [(OK, length)], 'wrong final status or byte count')
        else:
            check(status == expected_status and self.finished == [(status, 0)], 'wrong denied IRP completion')
            check(len(card.commands) == before and not self.issues and not self.phases and not self.hardware_dpcs,
                  'denied IRP reached the controller')
        check(bytes(h.uc.mem_read(buffer_address-1, length+2)) == b'\xa5'+buffer+b'\x5a', 'MDL bytes or guards changed')
        check(card.data == expected_card, 'unintended RAM card changes')
        check(not self.queue and not self.timer_pending, 'DPC or request timer remains active')
        word_count = card.fifo_words - start_words
        check(word_count*4 == self.finished[0][1], 'FIFO count differs from completed IRP length')
        for head in (PORT_SLOT+0xb3c, PORT_SLOT+0xb60):
            check(h.get(head) == head and h.get(head+4) == head, 'IRP or request remains on a busy list')
        head, entry = PORT_SLOT+0xb58, REQUEST+0x58
        check((h.get(head), h.get(head+4), h.get(entry), h.get(entry+4)) == (entry, entry, head, head),
              'private request lost from the free list')
        return {'cmd': cmd, 'lba': lba, 'blocks': blocks, 'cached_wp': cached_wp,
                'dispatch_status': f'0x{status:08X}', 'irp_status': f'0x{self.finished[0][0]:08X}',
                'irp_bytes': self.finished[0][1], 'issue_calls': len(self.issues), 'hardware_dpcs': len(self.hardware_dpcs),
                'more_completions': self.phases.count(MORE), 'fifo_words': word_count,
                'buffer_sha256': digest(buffer)}


def run():
    raw = (ORIGINALS/'sdport.sys').read_bytes()
    check(digest(raw) == PORT_SHA and digest((OUT/'mochasd3.sys').read_bytes()) == BOARD_SHA, 'driver hash mismatch')
    pe = pefile.PE(data=raw)
    old = Port(pe, V1, V1_SHA)
    v1 = [old.transfer(reading, 1, blocks, expected_status=DENIED)
          for reading in (True, False) for blocks in (1, 2)]
    port = Port(pe, V2, V2_INF_SHA256)
    results = [port.transfer(True, 0, 1)]  # independent preexisting data
    for lba, blocks in ((3, 1), (8, 2), (13, 3), (32, 128)):
        written = port.transfer(False, lba, blocks)
        readback = port.transfer(True, lba, blocks)
        check(written['buffer_sha256'] == readback['buffer_sha256'], 'write/read round trip differs')
        results.extend((written, readback))
    for blocks in (1, 2):
        results.append(port.transfer(False, 4, blocks, cached_wp=1, expected_status=PROTECTED))
        results.append(port.transfer(True, 4, blocks, cached_wp=1))
    return {'status': 'PASS', 'inputs_sha256': {'sdstor.sys': stock.HASHES['sdstor.sys'], 'sdport.sys': PORT_SHA,
            'mochasd3.sys': BOARD_SHA, 'v1_inf': V1_SHA, 'v2_inf': V2_INF_SHA256},
            'executed': 'SDSTOR 2bbc/36c4; SDPORT 1a10/1f00/3184/270c/25e0/2fa0/2904/2b18; registered IssueRequest; original 4810 and registered ToggleEvents; original ISR 4060, hardware DPC 42a4, completion DPC 2a78 and final IRP completion.',
            'modeled': 'Block-addressed card, initialized device/slot/IRP/MDL and I/O manager stack handoff; service registry, kernel clock, locks, DPC scheduling and IRQ arrival; 192 in-memory sectors behind the SDHCI registers and FIFO.',
            'scope': 'No physical controller, persistent media, NTFS, PnP installation, Code Integrity or boot is exercised.',
            'enabled_port_events': f'0x{port.h.get(PORT_SLOT+0xadc):04X}',
            'controller_interrupt_enable': f'0x{port.h.reg(0x34, 4):08X}',
            'controller_signal_enable': f'0x{port.h.reg(0x38, 4):08X}',
            'sector_bytes': SECTOR, 'v1_denials': v1, 'v2': results}


if __name__ == '__main__':
    print(json.dumps(run(), indent=2))
