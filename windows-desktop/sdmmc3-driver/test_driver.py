#!/usr/bin/env python3
"""Exercise the linked ARMNT host in Unicorn and board AML in ACPICA's simulated regions."""
import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3

from build import OUT, ROOT, PORT_SHA, target_file, write_file

OK, PENDING, MORE = 0, 0x103, 0xc0000016
INVALID, BUSY, NO_MEDIA = 0xc000000d, 0x80000011, 0xc0000013
UNSUPPORTED, WRITE_PROTECTED, ACCESS_DENIED = 0xc00000bb, 0xc00000a2, 0xc0000022
IO_ERROR, TIMEOUT, CRC, BAD_CONFIG = 0xc0000185, 0xc00000b5, 0xc000003f, 0xc0000182
STACK, STUB, STOP = 0x3000000, 0x1000000, 0x1000f00
MEM = 0x2000000
SLOT, PORT_OBJECT, REQUEST = MEM+0x108, MEM+0x500, MEM+0x800
BUFFER, OTHER, HOST, SCRATCH = MEM+0x2001, MEM+0x4000, MEM+0x5000, MEM+0x6000
ARG_REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
WIDTH = {'Uchar': 1, 'Ushort': 2, 'Ulong': 4}


def check(condition, message):
    if not condition:
        raise AssertionError(message)


class ArmHost:
    def __init__(self, out):
        self.manifest = json.loads((out/'build.json').read_bytes())
        raw = (out/'mochasd3.sys').read_bytes()
        check(hashlib.sha256(raw).hexdigest() == self.manifest['sha256'], 'PE differs from build manifest')
        pe = pefile.PE(data=raw)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        # Windows ARMv7 requires VFPv3-D32/NEON. The linked WDK memcpy uses integer VLD1/VST1.
        self.uc.reg_write(UC_ARM_REG_C1_C0_2, self.uc.reg_read(UC_ARM_REG_C1_C0_2) | (0xf << 20))
        self.uc.reg_write(UC_ARM_REG_FPEXC, 1 << 30)
        self.uc.mem_map(self.base, pe.OPTIONAL_HEADER.SizeOfImage)
        self.uc.mem_write(self.base, pe.get_memory_mapped_image())
        for a, n in [(STUB,0x1000),(MEM,0x10000),(STACK,0x10000)]:
            self.uc.mem_map(a,n)
        self.mmio = bytearray(0x200)
        self.irql = 0
        self.lock = None
        self.remove_after_words = None
        self.remove_on_argument = False
        self.interrupt_due = False
        self.pending_acpi = False
        self.clock_stable = True
        self.self_clear_reset = True
        self.aml = {'MCKH': 48000000, 'MCDS': 1}
        self.writes, self.reads, self.queries, self.completed, self.fifo_out = [], [], [], [], []
        self.fifo_in = deque()
        self.stubs = {}
        for dll in pe.DIRECTORY_ENTRY_IMPORT:
            for ent in dll.imports:
                address = STUB + len(self.stubs)*4
                self.stubs[address] = ent.name.decode()
                self.uc.mem_write(address, bytes.fromhex('7047'))  # bx lr
                self.put(ent.address,address|1)
        self.uc.hook_add(UC_HOOK_CODE,self.external,begin=STUB,end=STUB+0xeff)
        self.put(SLOT-8,PORT_OBJECT)
        self.put(PORT_OBJECT+4,PORT_OBJECT+0x80)
        self.put(PORT_OBJECT+8,0)  # SdBusTypeAcpi
        self.reg(0x40,4,1<<24)
        self.reg(0xfe,2,2)

    def get(self, address, width=4):
        return int.from_bytes(self.uc.mem_read(address,width),'little')

    def put(self, address, value, width=4):
        self.uc.mem_write(address,int(value).to_bytes(width,'little'))

    def reg(self, offset, width, value=None):
        if value is None:
            return int.from_bytes(self.mmio[offset:offset+width],'little')
        self.mmio[offset:offset+width] = value.to_bytes(width,'little')

    def external(self, uc, address, size, _):
        name = self.stubs[address]
        a,b,c,d = (uc.reg_read(x) for x in ARG_REGS)
        sp = uc.reg_read(UC_ARM_REG_SP)
        result = 0
        if name.startswith('SdPortReadRegister'):
            n = WIDTH[name.removeprefix('SdPortReadRegister')]
            check(a == HOST and b+n <= 0x200,'invalid register read')
            self.reads.append((b,n))
            result = self.fifo_in.popleft() if b == 0x20 else self.reg(b,n)
        elif name.startswith('SdPortWriteRegister'):
            n = WIDTH[name.removeprefix('SdPortWriteRegister')]
            check(a == HOST and b+n <= 0x200,'invalid register write')
            self.writes.append((b,n,c))
            if b == 0x20:
                self.fifo_out.append(c)
            elif b == 0x30:
                self.reg(b,n,self.reg(b,n) & ~c)
            else:
                if b == 0x2c and c & 1 and self.clock_stable:
                    c |= 2
                if b == 0x2f and self.self_clear_reset:
                    c = 0
                self.reg(b,n,c)
        elif name == 'SdPortCompleteRequest':
            check(self.lock is None and self.get(a+0x54)==b and self.get(a+0x50)==0,'incomplete or locked callback')
            self.completed.append((a,b))
        elif name == 'KeInitializeSpinLock':
            self.put(a,0)
        elif name == 'KeAcquireSpinLockRaiseToDpc':
            check(self.lock is None and self.irql <= 2,'invalid slot lock acquisition')
            self.lock, result, self.irql = a, self.irql, 2
        elif name == 'KeReleaseSpinLock':
            check(self.lock == a and b <= 2,'invalid slot lock release')
            self.lock, self.irql = None, b
        elif name == 'SdPortInitialize':
            self.registration = bytes(uc.mem_read(c,0x4c))
        elif name == 'KeGetCurrentIrql':
            result = self.irql
        elif name == 'IoGetDeviceAttachmentBaseRef':
            check(a == PORT_OBJECT+0x80,'wrong property device')
            result = PORT_OBJECT+0x90
        elif name == 'IoBuildDeviceIoControlRequest':
            check(b == PORT_OBJECT+0x90 and bytes(uc.mem_read(c,4)) == b'AeiB' and d == 8,'invalid ACPI call')
            self.method = bytes(uc.mem_read(c+4,4)).decode()
            self.queries.append(self.method)
            self.out, capacity, internal, self.event, self.iosb = (self.get(sp+4*i) for i in range(5))
            check(capacity == 20 and internal == 0,'ACPI output shape')
            result = PORT_OBJECT+0xa0
        elif name == 'IofCallDriver':
            value = self.aml[self.method]
            uc.mem_write(self.out,struct.pack('<4sIIHHI',b'AeoB',20,1,0,4,value))
            self.put(self.iosb,0); self.put(self.iosb+4,20)
            result = PENDING if self.pending_acpi else 0
        elif name == 'KeWaitForSingleObject':
            check(self.irql == 0 and a == self.event,'invalid IRQL or wait object')
        elif name not in ('KeInitializeEvent','ObfDereferenceObject','SdPortWait'):
            raise AssertionError('unexpected import '+name)
        uc.reg_write(UC_ARM_REG_R0,result)
        if self.remove_on_argument and name=='SdPortWriteRegisterUlong' and b==8:
            self.remove_on_argument = False
            self.interrupt_due = True
            uc.emu_stop()
        if name in ('SdPortReadRegisterUlong','SdPortWriteRegisterUlong') and b==0x20 and self.remove_after_words is not None:
            self.remove_after_words -= 1
            if self.remove_after_words == 0:
                self.remove_after_words = None
                self.interrupt_due = True
                uc.emu_stop()

    def call(self, name, *args, sp=STACK+0xf000):
        self.uc.reg_write(UC_ARM_REG_SP,sp)
        self.uc.reg_write(UC_ARM_REG_LR,STOP|1)
        for idx, value in enumerate(args):
            if idx < 4:
                self.uc.reg_write(ARG_REGS[idx],value)
            else:
                self.put(sp+4*(idx-4),value)
        address = (self.base+self.manifest['symbols'][name])|1
        self.uc.emu_start(address,STOP,count=2000000)
        if self.interrupt_due:
            # Interrupt a register access at DIRQL on a separate stack. Restore the CPU registers,
            # leaving shared driver state, acknowledged status and the modeled FIFO as the ISR left them.
            self.interrupt_due = False
            saved = self.uc.context_save()
            resume = self.uc.reg_read(UC_ARM_REG_LR)
            old_irql, self.irql = self.irql, 3
            self.reg(0x30,4,0x80)
            check(self.call('MochaInterrupt',SLOT,SCRATCH,SCRATCH+4,SCRATCH+8,SCRATCH+9,SCRATCH+10,sp=STACK+0x7000)==1,'injected removal IRQ')
            self.irql = old_irql
            self.uc.context_restore(saved)
            self.uc.emu_start(resume|1,STOP,count=2000000)
        check(self.uc.reg_read(UC_ARM_REG_PC) == STOP,'instruction budget in '+name)
        return self.uc.reg_read(UC_ARM_REG_R0)

    def init(self, physical=0x700b0400, length=0x200, dump=0):
        # The 64-bit PHYSICAL_ADDRESS is aligned at r2:r3 on ARM32.
        return self.call('MochaInitialize',SLOT,0,physical,0,HOST,length,dump)

    def bus(self, op, value):
        self.put(SCRATCH,op); self.put(SCRATCH+4,value)
        return self.call('MochaBusOperation',SLOT,SCRATCH)

    def request(self, index, direction=0, blocks=1, size=512, response=2, auto12=0, method=1):
        self.uc.mem_write(REQUEST,bytes(0x100))
        self.put(REQUEST,2 if direction else 1)
        cmd = REQUEST+8
        for offset,value in [(0,index),(8,1),(12,response),(16,3 if direction and blocks>1 else 2 if direction else 1),
                             (20,direction),(24,method if direction else 0),(28,0x11223344)]:
            self.put(cmd+offset,value)
        if direction:
            self.put(cmd+32,auto12,1); self.put(cmd+34,size,2); self.put(cmd+36,blocks,2)
            self.put(cmd+40,blocks*size); self.put(cmd+44,BUFFER)
        self.completed.clear(); self.writes.clear()

    def issue(self):
        return self.call('MochaIssueRequest',SLOT,REQUEST)

    def dpc(self, events, errors=0):
        self.call('MochaRequestDpc',SLOT,REQUEST,events,errors)

    def interrupt(self, snapshot):
        self.reg(0x30,4,snapshot)
        ret = self.call('MochaInterrupt',SLOT,SCRATCH,SCRATCH+4,SCRATCH+8,SCRATCH+9,SCRATCH+10)
        return ret, self.get(SCRATCH), self.get(SCRATCH+4), self.get(SCRATCH+8,1)

    def finish_one(self, expected, count=1):
        check(len(self.completed)==count and self.completed[-1]==(REQUEST,expected),'wrong completion '+str(self.completed))

    def issue_error(self, expected, count=1):
        check(self.issue()==PENDING,'accepted error returned without port ownership')
        self.finish_one(expected,count)
        self.dpc(0xffff,2)
        self.finish_one(expected,count)


def exercise(out):
    h = ArmHost(out)
    groups = []
    def done(name):
        groups.append(name)

    check(h.call('DriverEntry',0x11,0x22) == OK,'registration failed')
    fields = struct.unpack_from('<18I',h.registration)
    check(fields[0] == 0x4c and all(fields[1:17]) and fields[17] >= 0x60 and h.registration[72] == 0,'actual ARM registration')
    check((fields[14]&~1) == h.base+h.manifest['symbols']['MochaGetWriteProtectState'],'wrong mechanical callback')
    check(h.call('MochaGetSlotCount',PORT_OBJECT,SCRATCH)==OK and h.get(SCRATCH,1)==1,'ACPI slot')
    h.put(PORT_OBJECT+8,1); check(h.call('MochaGetSlotCount',PORT_OBJECT,SCRATCH)==UNSUPPORTED,'PCI accepted'); h.put(PORT_OBJECT+8,0)
    check(h.init(0x700b0600)==BAD_CONFIG and h.init(length=0x100)==BAD_CONFIG and h.init(dump=1)==BAD_CONFIG,'wrong controller accepted')
    h.pending_acpi = True
    check(h.init()==OK and h.queries==['MCKH','MCDS'],'board probe failed')
    h.call('SdhcGetSlotCapabilities',SLOT,SCRATCH)
    caps=bytes(h.uc.mem_read(SCRATCH,40))
    check(caps[0:2] == bytes([2,1]) and struct.unpack_from('<HH',caps,2)==(512,128) and int.from_bytes(caps[24:28],'little')==65536,'PIO limits')
    check(int.from_bytes(caps[28:32],'little')==(1<<16|1<<21|1<<25) and int.from_bytes(caps[36:40],'little')==3,'unexpected bus capability')
    done('16 callbacks, ARM32 layout, exclusive controller identity and PIO capabilities')

    h.reg(0x24,4,0); before=len(h.reads); check(h.call('MochaGetWriteProtectState',SLOT)==0,'absent pin low')
    h.reg(0x24,4,1<<19); check(h.call('MochaGetWriteProtectState',SLOT)==0 and len(h.reads)==before,'mechanical callback read unwired register')
    h.aml['MCDS']=0; check(h.call('MochaGetCardDetectState',SLOT)==0,'removal')
    h.request(0,response=1); h.issue_error(NO_MEDIA)
    h.aml['MCDS']=2; check(h.call('MochaGetCardDetectState',SLOT)==0,'invalid GPIO')
    h.aml['MCDS']=1; check(h.call('MochaGetCardDetectState',SLOT)==1,'insertion')
    seen=len(h.queries); h.irql=2; check(h.call('MochaGetCardDetectState',SLOT)==0 and len(h.queries)==seen,'AML at elevated IRQL'); h.irql=0
    done('ACPI PDO evaluation, pending IRP, mechanical WP independence, GPIO removal/insertion and PASSIVE guard')

    check(h.bus(2,1)==OK and h.reg(0x2e,1)==0x0e,'reset')
    h.self_clear_reset=False; check(h.bus(2,2)==TIMEOUT,'reset timeout'); h.self_clear_reset=True
    check(h.bus(4,1)==OK and h.reg(0x29,1)==0x0f and h.bus(4,3)==UNSUPPORTED,'3.3V only')
    check(h.bus(6,4)==OK and h.reg(0x28,1)&2 and h.bus(6,8)==UNSUPPORTED,'4-bit width')
    check(h.bus(6,1)==OK and not h.reg(0x28,1)&2,'1-bit width')
    check(h.bus(7,1)==OK and h.bus(7,2)==UNSUPPORTED and h.bus(8,2)==UNSUPPORTED,'speed/voltage policy')
    for khz,div in [(400,120),(25000,2)]:
        check(h.bus(3,khz)==OK,'clock'); clk=h.reg(0x2c,2)
        check(((clk>>8)|((clk&0xc0)<<2))*2==div and clk&7==7,'incorrect SDHCI divisor')
    check(h.bus(3,25001)==UNSUPPORTED,'clock over 25 MHz')
    h.clock_stable=False; check(h.bus(3,400)==TIMEOUT and h.reg(0x2c,2)==0,'clock timeout'); h.clock_stable=True
    done('host/command resets, timeout, 1/4-bit, 3.3 V, normal speed and ceiling-safe divider')

    h.reg(0x24,4,0); h.request(0,response=1); check(h.issue()==PENDING,'CMD0')
    check(h.writes==[(8,4,0x11223344),(0x0c,4,0)],'CMD0 trigger')
    check(h.issue()==BUSY,'concurrent request'); h.dpc(1); h.finish_one(OK)
    h.request(9,response=4); check(h.issue()==PENDING,'CMD9'); h.dpc(1)
    # SDHCI's R2 register representation omits the low eight response bits.
    # CSD[13] and CSD[12] therefore appear at register 0 bits 5 and 4.
    for wp in (0,0x10,0x20,0x30):
        raw=bytes([wp,7,6,5,4,3,2,1,0,9,8,7,6,5,4,3]); h.mmio[0x10:0x20]=raw
        h.call('SdhcSlotGetResponse',SLOT,REQUEST+8,SCRATCH)
        check(bytes(h.uc.mem_read(SCRATCH,16))==raw,'CSD status changed')
    h.mmio[0x10:0x20]=bytes(16)
    done('combined non-data trigger, one outstanding request, complete unmodified CMD9/CSD incl both WP bits')

    for read,cmd,ready,mode in [(True,17,0x20,0x10),(False,24,0x10,0)]:
        h.request(cmd,1 if read else 2,size=7)
        check(h.issue()==PENDING,'issue single'); check(h.writes==[(4,4,0x10007),(8,4,0x11223344),(12,4,((cmd<<8|0x3a)<<16)|mode)],'not one command dword')
        h.dpc(ready); check(not h.completed,'premature command completion'); h.dpc(1); h.finish_one(OK)
        data=bytes([10,11,12,13,14,15,16]); h.uc.mem_write(BUFFER-1,bytes([0xaa])+data+bytes([0xbb])); h.fifo_out.clear()
        if read:
            h.uc.mem_write(BUFFER,bytes(7)); h.fifo_in.extend([0x0d0c0b0a,0xff100f0e])
        h.put(REQUEST,3); check(h.issue()==PENDING,'single PIO'); h.dpc(2); h.finish_one(OK,2)
        check(bytes(h.uc.mem_read(BUFFER-1,9))==bytes([0xaa])+data+bytes([0xbb]),'unaligned FIFO overrun')
        if not read: check(h.fifo_out==[0x0d0c0b0a,0x00100f0e],'tail word write')
    done('CMD17/CMD24 actual word-wide transfer, IRQ ordering, unaligned 7-byte FIFO data and guard bytes')

    for direction,cmd,ready in [(1,18,0x20),(2,25,0x10)]:
        h.request(cmd,direction,blocks=2,size=512,auto12=1)
        h.fifo_in.extend(([0x11223344]*256) if direction==1 else []); h.fifo_out.clear()
        check(h.issue()==PENDING,'multiblock command')
        mode=0x26|(0x10 if direction==1 else 0)
        check(h.writes[-1]==(12,4,((cmd<<8|0x3a)<<16)|mode),'CMD18/25 trigger')
        h.dpc(1|ready|2); h.finish_one(OK); h.put(REQUEST,3)
        check(h.issue()==PENDING,'first PIO block'); h.dpc(ready); h.finish_one(MORE,2)
        check(h.issue()==PENDING,'last PIO ownership'); h.finish_one(OK,3)
        h.dpc(2); h.finish_one(OK,3)
        check((bytes(h.uc.mem_read(BUFFER,1024))==bytes.fromhex('44332211')*256) if direction==1 else len(h.fifo_out)==256,'two block data')
    done('CMD18/CMD25 two 512-byte blocks, AutoCMD12 and early TC completed exactly once')

    for status,expected in [(1<<26,WRITE_PROTECTED),(1<<15,WRITE_PROTECTED),(1<<25,ACCESS_DENIED),(1<<22,IO_ERROR),(8,IO_ERROR)]:
        h.request(24,2); check(h.issue()==PENDING,'R1 issue'); h.reg(0x10,4,status)
        h.dpc(1|0x10); h.finish_one(expected); check(not any(x[0]==0x20 for x in h.writes),'write after R1 fail')
    h.reg(0x10,4,0); h.request(24,2); check(h.issue()==PENDING,'timeout issue'); h.dpc(0x8000,1); h.finish_one(TIMEOUT)
    h.request(17,1); check(h.issue()==PENDING,'crc issue'); h.dpc(0x8000,2); h.finish_one(CRC)
    h.request(17,1,method=2); h.issue_error(UNSUPPORTED)
    h.request(17,1,blocks=129); h.issue_error(INVALID)
    h.reg(0x24,4,1); h.request(0,response=1); h.issue_error(BUSY)
    check(not h.writes,'inhibited command triggered'); h.reg(0x24,4,0)
    done('real card WP/lock/illegal-command/AKE errors, controller timeout/CRC, range and inhibit errors')

    h.call('MochaToggleEvents',SLOT,0xffff,1); check(h.reg(0x34,4)==h.reg(0x38,4) and h.reg(0x34,4)&0x30==0x30,'enabled IRQs')
    check(h.interrupt(0)==(0,0,0,0),'spurious irq'); check(h.interrupt(0xffffffff)==(0,0,0,0),'inaccessible controller')
    h.request(24,2); check(h.issue()==PENDING,'removal in progress'); ret,ev,err,chg=h.interrupt(0x80)
    check(ret==1 and chg==1 and ev&0x8000 and err and h.reg(0x30,4)==0,'removal IRQ propagation'); h.dpc(ev,err)
    check(h.completed and h.completed[-1][1]&0x80000000,'removed operation succeeded'); h.request(0,response=1); h.issue_error(NO_MEDIA)
    check(h.call('MochaGetCardDetectState',SLOT)==1,'passive rescan')
    h.request(24,2); check(h.issue()==PENDING,'command before edge'); h.dpc(1|0x10); h.finish_one(OK)
    h.interrupt(0x80); check(h.call('MochaGetCardDetectState',SLOT)==1,'replacement card rescan')
    h.put(REQUEST,3); h.issue_error(NO_MEDIA,2)
    check(not any(w[0]==0x20 for w in h.writes),'old PIO reached replacement')
    h.request(0,response=1); check(h.issue()==PENDING,'new media can start fresh'); h.dpc(1); h.finish_one(OK)
    ret,ev,err,chg=h.interrupt(0x20001|0x8000)
    check(ret and not chg and err==2 and ev==0x8001 and h.reg(0x30,4)==0,'W1C status');
    done('IRQ enables, W1C, physical-removal reporting, fail-closed pending transfer and passive rescan')
    for direction,ready,cmd in [(1,0x20,17),(2,0x10,24)]:
        # Exercise both the in-loop and final post-FIFO media-generation guards.
        for stop_word in (1, 2):
            h.request(cmd,direction,size=8)
            check(h.issue()==PENDING,'loss command'); h.dpc(1|ready); h.finish_one(OK)
            h.put(REQUEST,3); h.fifo_in=deque([0x11223344,0x55667788]); h.fifo_out.clear()
            h.remove_after_words=stop_word; h.issue_error(NO_MEDIA,2)
            words = 2-len(h.fifo_in) if direction==1 else len(h.fifo_out)
            check(words==stop_word,'FIFO after removal')
            check(h.issue()==BUSY,'stale Type 3 reclaimed'); h.finish_one(NO_MEDIA,2)
            check(h.call('MochaGetCardDetectState',SLOT)==1,'rescan after FIFO removal')
    done('removal ISR during read/write FIFO and immediately after final word, unique NO_MEDIA completion')

    h.request(24,2); check(h.issue()==PENDING,'foreign owner setup')
    h.uc.mem_write(OTHER,bytes(h.uc.mem_read(REQUEST,0x100))); h.put(OTHER+0x54,0x13572468)
    foreign=bytes(h.uc.mem_read(OTHER,0x100))
    check(h.call('MochaIssueRequest',SLOT,OTHER)==BUSY,'foreign active submission accepted')
    h.call('MochaRequestDpc',SLOT,OTHER,0xffff,2)
    check(not h.completed and bytes(h.uc.mem_read(OTHER,0x100))==foreign,'foreign request completed or changed')
    h.dpc(1|0x10); h.finish_one(OK); h.put(OTHER,3); h.put(REQUEST,3)
    check(h.call('MochaIssueRequest',SLOT,OTHER)==BUSY,'foreign continuation accepted')
    h.call('MochaRequestDpc',SLOT,OTHER,0x8000,1)
    h.dpc(0x8000,2); h.dpc(0x8000,1); h.finish_one(OK)
    h.issue_error(CRC,2); check(not any(w[0]==0x20 for w in h.writes),'FIFO after inter-phase error')
    h.request(24,2); check(h.issue()==PENDING,'new request blocked after inter-phase failure')
    h.dpc(1|0x10); h.put(REQUEST,3); h.put(REQUEST+8+34,7,2); h.issue_error(INVALID,2)
    h.request(0,response=1); check(h.issue()==PENDING,'request after rejected PIO'); h.dpc(1); h.finish_one(OK)
    done('foreign submission/DPC isolation, first inter-phase CRC retained, malformed owned PIO and fresh retry')

    for reset_ok,expected in [(True,0xc0000120),(False,TIMEOUT)]:
        h.self_clear_reset=reset_ok
        h.request(24,2); check(h.issue()==PENDING,'reset active command')
        check(h.bus(2,3)==(OK if reset_ok else TIMEOUT),'active reset status')
        h.finish_one(expected); h.dpc(0xffff,1); h.finish_one(expected)
        h.request(24,2); check(h.issue()==PENDING,'reset between phases')
        h.dpc(1|0x10); h.finish_one(OK); h.bus(2,3); h.finish_one(OK)
        h.put(REQUEST,3); h.issue_error(expected,2)
        check(not any(w[0]==0x20 for w in h.writes),'FIFO after reset')
    done('reset of an outstanding command or queued PIO, cancellation/timeout completed exactly once')

    for direction,cmd,ready in [(0,0,0),(1,17,0x20),(2,24,0x10)]:
        h.request(cmd,direction,size=8,response=2 if direction else 1)
        h.remove_on_argument=True; h.issue_error(NO_MEDIA)
        check(not any(w[0] in (0x0c,0x20) for w in h.writes),'command triggered after removal during argument write')
        check(h.call('MochaGetCardDetectState',SLOT)==1,'rescan after argument IRQ')
        h.request(cmd,direction,size=8,response=2 if direction else 1); check(h.issue()==PENDING,'late IRQ setup')
        if direction:
            h.fifo_in=deque([0,0]); h.dpc(1|ready); h.put(REQUEST,3); check(h.issue()==PENDING,'waiting for final TC')
        h.aml['MCDS']=0; check(h.call('MochaGetCardDetectState',SLOT)==0,'passive removal before late IRQ')
        h.aml['MCDS']=1; check(h.call('MochaGetCardDetectState',SLOT)==1,'passive reinsertion before late IRQ')
        h.dpc(2 if direction else 1); h.finish_one(NO_MEDIA,2 if direction else 1)
    done('removal during command programming, late command and transfer IRQ after passive media replacement')
    return groups


def joint_15035_tests(out):
    """Run the linked miniport and 15035's completion, redispatch and error forwarding on the same ARM CPU."""
    raw = target_file('System32/drivers/sdport.sys')
    check(hashlib.sha256(raw).hexdigest()==PORT_SHA,'wrong target SDPORT')
    port = pefile.PE(data=raw)
    base = port.OPTIONAL_HEADER.ImageBase
    native = pefile.PE(str(out/'mochasd3.sys'))
    complete = next(s for m in native.DIRECTORY_ENTRY_IMPORT for s in m.imports if s.name==b'SdPortCompleteRequest')
    entry = next(s.address for s in port.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'SdPortCompleteRequest')
    host, table, log, slot = MEM+0x8000, MEM+0x8400, MEM+0x8600, MEM+0xa000
    cases = [('removal/reinsertion', NO_MEDIA), ('error between phases', CRC),
             ('invalid continuation', INVALID), ('early terminal count', OK),
             ('reset between phases', 0xc0000120), ('reset timeout between phases', TIMEOUT),
             ('late terminal count after passive replacement', NO_MEDIA)]
    for case, expected in cases:
        h = ArmHost(out)
        check(h.init()==OK,'joint host initialization')
        uc = h.uc
        uc.mem_map(base,port.OPTIONAL_HEADER.SizeOfImage)
        uc.mem_write(base,port.get_memory_mapped_image())
        h.put(complete.address,(base+entry)|1)
        h.put(slot+8,host); h.put(host+8,host+0x180)
        h.put(host+0x9c,table); h.put(host+0xbc,SLOT-8)
        h.put(table+0x10,(h.base+h.manifest['symbols']['MochaIssueRequest'])|1)
        h.put(slot+0xcfc,3); h.put(slot+0xd00,log)
        queued, recovered, finished, submit_returns = deque(), [], [], []
        port_lock = []
        names = ('KeSetTimer','KeAcquireInStackQueuedSpinLock','KeReleaseInStackQueuedSpinLock',
                 'KeInsertQueueDpc','KeQueryInterruptTimePrecise')
        imports = {s.name.decode():s.address for m in port.DIRECTORY_ENTRY_IMPORT for s in m.imports if s.name}
        thunk = STUB+0xf40
        for idx,name in enumerate(names):
            addr = thunk+4*idx
            h.put(imports[name],addr|1)
            uc.mem_write(addr,bytes.fromhex('7047'))

        def kernel(machine, address, size, unused):
            name = names[(address-thunk)//4]
            a,b,c,d = (machine.reg_read(reg) for reg in ARG_REGS)
            result = 0
            if name=='KeInsertQueueDpc':
                check(a==slot+0xb6c and b==REQUEST and c==0 and h.lock is None,'bad queued completion')
                check(not queued,'second completion queued on the same KDPC')
                queued.append(b); h.completed.append((b,h.get(b+0x54))); result = 1
            elif name=='KeAcquireInStackQueuedSpinLock':
                check(not port_lock and a==REQUEST+0xf8,'wrong SDPORT request lock')
                port_lock.append((b,h.irql)); h.irql=2
            elif name=='KeReleaseInStackQueuedSpinLock':
                handle,h.irql = port_lock.pop(); check(a==handle,'wrong SDPORT lock handle')
            elif name=='KeSetTimer':
                check(a==REQUEST+0xa8,'wrong port timer')
            else:
                h.put(a,0,8); machine.reg_write(UC_ARM_REG_R1,0)
            machine.reg_write(UC_ARM_REG_R0,result)
        uc.hook_add(UC_HOOK_CODE,kernel,begin=thunk,end=thunk+4*(len(names)-1))

        def boundary(machine, address, size, unused):
            request = machine.reg_read(UC_ARM_REG_R0)
            if address==base+0x2b10:
                submit_returns.append(request)  # 15035 branches away here without inspecting R0.
                return
            if address==base+0xa9dc:
                request = h.get(machine.reg_read(UC_ARM_REG_SP))
                check(machine.reg_read(UC_ARM_REG_R2)==base+0x9e11 and request==REQUEST,'wrong recovery work item')
                check(h.get(slot+0x1d38)==expected,'15035 saved wrong recovery status')
                recovered.append(h.get(request+0x54))
            else:
                check(request==REQUEST,'wrong normal finalizer request')
                finished.append(h.get(request+0x54))
            machine.reg_write(UC_ARM_REG_PC,machine.reg_read(UC_ARM_REG_LR))
        for address in (base+0x2b10,base+0xa9dc,base+0x2dac):
            uc.hook_add(UC_HOOK_CODE,boundary,begin=address,end=address)

        def run_completion():
            check(len(queued)==1,'port completion DPC missing')
            args=(slot+0xb6c,slot,queued.popleft(),0)
            for reg,value in zip(ARG_REGS,args): uc.reg_write(reg,value)
            uc.reg_write(UC_ARM_REG_SP,STACK+0xb000); uc.reg_write(UC_ARM_REG_LR,STOP|1)
            h.irql=2
            uc.emu_start((base+0x2a78)|1,STOP,count=200000)
            check(uc.reg_read(UC_ARM_REG_PC)==STOP and not port_lock,'target completion did not return')
            h.irql=0

        h.request(24,2,size=8); h.put(REQUEST+0x94,slot)
        check(h.issue()==PENDING,'joint command submit')
        h.dpc(1|0x10|(2 if expected==OK else 0)); h.finish_one(OK)
        late = case=='late terminal count after passive replacement'
        if case=='removal/reinsertion':
            h.interrupt(0x80); check(h.call('MochaGetCardDetectState',SLOT)==1,'joint reinsertion')
        elif expected==CRC:
            h.dpc(0x8000,2)
        elif expected==INVALID:
            h.put(REQUEST+8+34,7,2)
        elif case.startswith('reset'):
            h.self_clear_reset = expected!=TIMEOUT
            check(h.bus(2,3)==(OK if h.self_clear_reset else TIMEOUT),'joint reset status')
        # Even a fresh data command or CMD12 cannot displace the original port's queued phase.
        uc.mem_write(OTHER,bytes(uc.mem_read(REQUEST,0x100)))
        for typ,index in [(2,24),(1,12)]:
            h.put(OTHER,typ); h.put(OTHER+8,index)
            check(h.call('MochaIssueRequest',SLOT,OTHER)==BUSY,'queued transfer owner replaced')
            check(h.completed==[(REQUEST,OK)] and len(queued)==1,'interposed submission queued a completion')
        run_completion()  # actual 0x2a78 -> change Type to 3 -> 0x2b18 -> actual miniport
        check(submit_returns==[PENDING] and h.get(REQUEST)==3,'real target did not redispatch the same request')
        if late:
            check(not queued and len(h.fifo_out)==2,'did not reach pending final TC')
            h.aml['MCDS']=0; check(h.call('MochaGetCardDetectState',SLOT)==0,'joint passive removal')
            h.aml['MCDS']=1; check(h.call('MochaGetCardDetectState',SLOT)==1,'joint passive reinsertion')
            h.dpc(2)
        h.finish_one(expected,2)
        h.dpc(0xffff,1); h.finish_one(expected,2)
        run_completion()  # the actual negative branch records status and dispatches recovery work
        check(not queued and len(recovered)+len(finished)==1,'target terminal dispatch count')
        check((recovered if expected!=OK else finished)==[expected],'wrong target terminal path')
        check(len(h.fifo_out)==(2 if expected==OK or late else 0),'unexpected FIFO traffic')
    return {'port_sha256':PORT_SHA,'cases':[name for name,_ in cases],
            'scope':'Original SdPortCompleteRequest, completion DPC 0x2a78, Type 3 submit 0x2b18 and 0x2d0c executed. Kernel DPC queue, timer, locks, clock and terminal worker/finalizer are modeled.'}


def aml_tests(out):
    acpi=ROOT/'.deps/acpica/usr/bin'
    fixture=r'''DefinitionBlock ("", "SSDT", 2, "MOCHA", "TESTONLY", 1) {
    External (_SB.SDC3.GCNF, FieldUnitObj) External (_SB.SDC3.GOEN, FieldUnitObj)
    External (_SB.SDC3.GINP, FieldUnitObj) External (_SB.SDC3.S3CK, FieldUnitObj)
    External (_SB.SDC3.MCDS, MethodObj) External (_SB.SDC3.MCKH, MethodObj)
    Method (TCDS, 3) { \_SB.SDC3.GCNF = Arg0  \_SB.SDC3.GOEN = Arg1  \_SB.SDC3.GINP = Arg2
                         Return (\_SB.SDC3.MCDS ()) }
    Method (TCLK, 1) { \_SB.SDC3.S3CK = Arg0  Return (\_SB.SDC3.MCKH ()) }
}'''
    cases=[('TCDS 4 0 4',1),('TCDS 4 0 0',0),('TCDS 0 0 4',2),('TCDS 4 4 4',2),
           ('TCLK 0',408000000),('TCLK 0xF',48000000),('TCLK 0x20000000',0)]
    with tempfile.TemporaryDirectory() as td:
        d=Path(td); (d/'test.asl').write_text(fixture)
        subprocess.run([acpi/'iasl','-p',d/'fixture',d/'test.asl'],check=True,capture_output=True)
        cmd=';'.join('evaluate '+s for s,_ in cases)
        result=subprocess.run([acpi/'acpiexec','-b',cmd,out/'SDC3.aml',d/'fixture.aml'],check=True,capture_output=True,text=True)
        found=[int(s,16) for s in re.findall(r'\[Integer\] = ([0-9A-Fa-f]+)',result.stdout)]
        check(found==[expect for _,expect in cases],'actual board AML results '+str(found)+' '+result.stdout[-3200:])
    return len(cases)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=OUT,help='Directory containing build.json and the linked PE/AML')
    out=parser.parse_args().output.resolve()
    groups=exercise(out)
    target=joint_15035_tests(out)
    n=aml_tests(out)
    report={'sha256':hashlib.sha256((out/'mochasd3.sys').read_bytes()).hexdigest(),'arm_callback_groups':groups,'aml_cases':n,'joint_15035':target,
            'environment':'Unicorn ARM Thumb with modeled SDPORT/kernel/MMIO; ACPICA simulated SystemMemory'}
    write_file(out/'functional.json',(json.dumps(report,indent=2)+'\n').encode())
    print(json.dumps(report,indent=2))
